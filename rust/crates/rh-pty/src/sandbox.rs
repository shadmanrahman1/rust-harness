//! OS sandbox adapters and strict containment separation per ADR-006.
//!
//! Mirrors `omnigent/inner/sandbox.py`, `omnigent/inner/bwrap_sandbox.py`,
//! `omnigent/inner/_seccomp.py`, `omnigent/inner/_cwd_scan.py`,
//! `omnigent/inner/seatbelt_sandbox.py`, and `omnigent/inner/windows_jobobject_sandbox.py`.

use std::collections::{BTreeSet, HashSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Once;

use rh_core::platform::{home_dir, is_darwin, is_linux, is_windows, is_wsl, which};
use rh_core::spec::{OsEnvSandboxSpec, OsEnvSpec};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, warn};

const MAX_SEATBELT_PROFILE_BYTES: usize = 256 * 1024;
const DEFAULT_CWD_ALLOW_HIDDEN: &[&str] = &[".venv"];
const DEFAULT_DEPRIORITIZED_DIRS: &[&str] = &["node_modules", ".venv", ".mypy_cache", ".codex-tmp"];
const MAX_UNFINISHED_DIRS_REPORTED: usize = 10;

const DEFAULT_BWRAP_RO_DIRS: &[&str] = &["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"];
const DEFAULT_BWRAP_ETC_FILES: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
];
const DEFAULT_BWRAP_ETC_DIRS: &[&str] = &[
    "/etc/ld.so.conf.d",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/alternatives",
];

const DEFAULT_SEATBELT_READ_SUBPATHS: &[&str] = &[
    "/usr",
    "/System",
    "/Library",
    "/bin",
    "/sbin",
    "/opt",
    "/private/etc",
    "/private/var/db/timezone",
    "/private/var/db/mds",
    "/private/var/db/dyld",
    "/dev",
];
const DEFAULT_SEATBELT_READ_LITERALS: &[&str] = &["/", "/etc", "/var", "/tmp"];

/// Shared Kubernetes/containerd-derived baseline syscall denylist for Linux seccomp-bpf.
pub const BASELINE_DENYLIST_SYSCALLS: &[&str] = &[
    "init_module",
    "finit_module",
    "delete_module",
    "create_module",
    "query_module",
    "get_kernel_syms",
    "mount",
    "umount",
    "umount2",
    "pivot_root",
    "chroot",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
    "open_by_handle_at",
    "nfsservctl",
    "sysfs",
    "_sysctl",
    "ustat",
    "uselib",
    "quotactl",
    "quotactl_fd",
    "unshare",
    "setns",
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "kcmp",
    "lookup_dcookie",
    "fanotify_init",
    "clock_settime",
    "clock_settime64",
    "settimeofday",
    "stime",
    "reboot",
    "kexec_load",
    "kexec_file_load",
    "syslog",
    "swapon",
    "swapoff",
    "acct",
    "mbind",
    "migrate_pages",
    "move_pages",
    "set_mempolicy",
    "get_mempolicy",
    "set_mempolicy_home_node",
    "ioperm",
    "iopl",
    "vm86",
    "vm86old",
    "sethostname",
    "setdomainname",
    "vhangup",
    "pidfd_getfd",
    "process_madvise",
    "add_key",
    "request_key",
    "keyctl",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
];

/// Linux `CLONE_NEW*` flags blocked in arg 0 of `clone()`.
pub const CLONE_NEW_FLAG_BITS: &[u64] = &[
    0x0002_0000, // CLONE_NEWNS
    0x0200_0000, // CLONE_NEWCGROUP
    0x0400_0000, // CLONE_NEWUTS
    0x0800_0000, // CLONE_NEWIPC
    0x1000_0000, // CLONE_NEWUSER
    0x2000_0000, // CLONE_NEWPID
    0x4000_0000, // CLONE_NEWNET
];

/// Socket families allowed by the hardened bwrap seccomp filter (`AF_UNIX`, `AF_INET`, `AF_INET6`).
pub const ALLOWED_SOCKET_FAMILIES: &[u64] = &[1, 2, 10];

static WINDOWS_CONTAINMENT_WARN_ONCE: Once = Once::new();

/// Errors returned by sandbox resolution, validation, and profile generation.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum SandboxError {
    #[error(
        "strict filesystem/network confinement requested ({requirements}) on backend {backend:?}, \
         which lacks OS-enforced isolation; refusing unconfined execution (route through WSL or run on Linux/macOS)"
    )]
    StrictConfinementUnsupported {
        backend: String,
        requirements: String,
    },

    #[error("sandbox backend {requested:?} is unavailable on this host: {reason}")]
    BackendUnavailable { requested: String, reason: String },

    #[error("invalid sandbox configuration: {0}")]
    InvalidConfig(String),

    #[error(
        "dotfile scan overflowed ({visited} entries > limit {max_entries}) under {root:?}: {unfinished}"
    )]
    ScanOverflow {
        root: PathBuf,
        visited: usize,
        max_entries: usize,
        unfinished: String,
    },

    #[error(
        "credential source path {source_path:?} would be exposed inside sandbox mount {mount_source:?}"
    )]
    CredentialExposure {
        source_path: PathBuf,
        mount_source: PathBuf,
    },

    #[error("generated Seatbelt profile ({bytes} bytes) exceeds {max_bytes}-byte kernel limit")]
    SeatbeltProfileTooLarge { bytes: usize, max_bytes: usize },

    #[error("relative sandbox path grant {grant:?} escapes working directory")]
    RelativeGrantEscape { grant: String },

    #[error("failed to write sandbox profile tempfile: {0}")]
    ProfileIo(String),
}

/// Level of isolation guaranteed by the active containment backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationLevel {
    /// No OS-level containment.
    None,
    /// Process-tree teardown and resource limits only (Windows Job Object).
    ProcessTreeOnly,
    /// Kernel-enforced filesystem, namespace/capability, and network isolation.
    OsEnforced,
}

/// Supported sandbox backend identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackendKind {
    LinuxBwrap,
    DarwinSeatbelt,
    WindowsJobObject,
    None,
}

impl SandboxBackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxBwrap => "linux_bwrap",
            Self::DarwinSeatbelt => "darwin_seatbelt",
            Self::WindowsJobObject => "windows_jobobject",
            Self::None => "none",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "linux_bwrap" | "bwrap" => Some(Self::LinuxBwrap),
            "darwin_seatbelt" | "seatbelt" => Some(Self::DarwinSeatbelt),
            "windows_jobobject" | "jobobject" => Some(Self::WindowsJobObject),
            "none" | "off" | "disabled" => Some(Self::None),
            _ => None,
        }
    }
}

/// Explicit capability report separating process containment from OS-enforced FS/network sandboxing (ADR-006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentCapability {
    pub backend: SandboxBackendKind,
    pub isolation_level: IsolationLevel,
    pub filesystem_isolation: bool,
    pub network_isolation: bool,
    pub syscall_filtering: bool,
    pub process_tree_containment: bool,
    pub running_under_wsl: bool,
    pub wsl_route_supported: bool,
    pub warning: Option<String>,
}

impl ContainmentCapability {
    /// Detect containment capabilities on the current host.
    pub fn current() -> Self {
        let has_bwrap = is_linux() && which("bwrap").is_some();
        let has_sandbox_exec = is_darwin()
            && (which("sandbox-exec").is_some() || Path::new("/usr/bin/sandbox-exec").exists());
        let wsl_cli = is_windows() && which("wsl").is_some();
        Self::detect(
            is_linux(),
            is_darwin(),
            is_windows(),
            is_wsl(),
            has_bwrap,
            has_sandbox_exec,
            wsl_cli,
        )
    }

    /// Testable capability constructor for any platform combination.
    pub fn detect(
        linux: bool,
        darwin: bool,
        windows: bool,
        under_wsl: bool,
        has_bwrap: bool,
        has_sandbox_exec: bool,
        wsl_route_supported: bool,
    ) -> Self {
        if linux && has_bwrap {
            return Self {
                backend: SandboxBackendKind::LinuxBwrap,
                isolation_level: IsolationLevel::OsEnforced,
                filesystem_isolation: true,
                network_isolation: true,
                syscall_filtering: true,
                process_tree_containment: true,
                running_under_wsl: under_wsl,
                wsl_route_supported: false,
                warning: None,
            };
        }
        if darwin && has_sandbox_exec {
            return Self {
                backend: SandboxBackendKind::DarwinSeatbelt,
                isolation_level: IsolationLevel::OsEnforced,
                filesystem_isolation: true,
                network_isolation: true,
                syscall_filtering: false,
                process_tree_containment: true,
                running_under_wsl: false,
                wsl_route_supported: false,
                warning: None,
            };
        }
        if windows {
            return Self {
                backend: SandboxBackendKind::WindowsJobObject,
                isolation_level: IsolationLevel::ProcessTreeOnly,
                filesystem_isolation: false,
                network_isolation: false,
                syscall_filtering: false,
                process_tree_containment: true,
                running_under_wsl: false,
                wsl_route_supported,
                warning: Some(
                    "windows_jobobject provides process-tree containment and resource limits only; \
                     read_paths, write_paths, and allow_network in os_env.sandbox are NOT OS-enforced \
                     on native Windows. Use Linux, macOS, or the WSL execution route for full sandboxing."
                        .to_string(),
                ),
            };
        }
        Self {
            backend: SandboxBackendKind::None,
            isolation_level: IsolationLevel::None,
            filesystem_isolation: false,
            network_isolation: false,
            syscall_filtering: false,
            process_tree_containment: false,
            running_under_wsl: under_wsl,
            wsl_route_supported: false,
            warning: Some(
                "No OS sandbox binary (bwrap / sandbox-exec) available; filesystem and network isolation are NOT enforced."
                    .to_string(),
            ),
        }
    }

    /// Whether this capability enforces both filesystem and network confinement at the OS level.
    pub const fn supports_strict_confinement(&self) -> bool {
        self.isolation_level as u8 == IsolationLevel::OsEnforced as u8
            && self.filesystem_isolation
            && self.network_isolation
    }

    /// Emit the ADR-006 one-time warning when running with non-OS-enforced containment.
    pub fn emit_warning_once(&self) {
        if let Some(msg) = &self.warning {
            if self.backend == SandboxBackendKind::WindowsJobObject {
                WINDOWS_CONTAINMENT_WARN_ONCE.call_once(|| {
                    warn!("{msg}");
                });
            } else {
                warn!("{msg}");
            }
        }
    }
}

/// Detect containment capabilities on the current host.
pub fn detect_containment_capability() -> ContainmentCapability {
    ContainmentCapability::current()
}

/// How the dotfile scanner behaves when `cwd_hidden_scan_max_entries` is exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanOverflowMode {
    Warn,
    Error,
    Unlimited,
}

impl ScanOverflowMode {
    pub fn parse(raw: &str) -> Result<Self, SandboxError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            "unlimited" => Ok(Self::Unlimited),
            other => Err(SandboxError::InvalidConfig(format!(
                "invalid cwd_hidden_scan_overflow {other:?}; expected warn, error, or unlimited"
            ))),
        }
    }
}

/// Entry kind discovered by the dotfile / escaping-symlink walker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskKind {
    File,
    Dir,
}

/// A path hidden from the sandboxed child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedEntry {
    pub path: PathBuf,
    pub kind: MaskKind,
}

/// Seccomp argument comparison operator mirroring `<seccomp.h>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeccompCompareOp {
    Eq,
    Ge,
    MaskedEq,
}

/// Single argument comparator for a seccomp rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompArgFilter {
    pub arg: u32,
    pub op: SeccompCompareOp,
    pub datum_a: u64,
    pub datum_b: u64,
}

/// Seccomp rule specification for Linux Bubblewrap activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompRule {
    pub syscall: String,
    pub errno_action: i32,
    pub arg_filters: Vec<SeccompArgFilter>,
}

/// Build the Linux bwrap seccomp rule set (`clone(CLONE_NEW*) -> EPERM`, `clone3 -> ENOSYS`,
/// `socket` allowlist `{AF_UNIX, AF_INET, AF_INET6}`, plus [`BASELINE_DENYLIST_SYSCALLS`]).
pub fn bwrap_seccomp_rules() -> Vec<SeccompRule> {
    const EPERM: i32 = 1;
    const ENOSYS: i32 = 38;

    let mut rules: Vec<SeccompRule> = BASELINE_DENYLIST_SYSCALLS
        .iter()
        .map(|&syscall| SeccompRule {
            syscall: syscall.to_string(),
            errno_action: EPERM,
            arg_filters: Vec::new(),
        })
        .collect();

    for &bit in CLONE_NEW_FLAG_BITS {
        rules.push(SeccompRule {
            syscall: "clone".to_string(),
            errno_action: EPERM,
            arg_filters: vec![SeccompArgFilter {
                arg: 0,
                op: SeccompCompareOp::MaskedEq,
                datum_a: bit,
                datum_b: bit,
            }],
        });
    }

    // Return ENOSYS for clone3 so glibc pthread_create falls back to arg-filtered clone.
    rules.push(SeccompRule {
        syscall: "clone3".to_string(),
        errno_action: ENOSYS,
        arg_filters: Vec::new(),
    });

    // Deny AF_UNSPEC (0), 3..=9, and >= 11 so only AF_UNIX (1), AF_INET (2), AF_INET6 (10) pass.
    rules.push(SeccompRule {
        syscall: "socket".to_string(),
        errno_action: EPERM,
        arg_filters: vec![SeccompArgFilter {
            arg: 0,
            op: SeccompCompareOp::Eq,
            datum_a: 0,
            datum_b: 0,
        }],
    });
    for family in 3u64..=9 {
        rules.push(SeccompRule {
            syscall: "socket".to_string(),
            errno_action: EPERM,
            arg_filters: vec![SeccompArgFilter {
                arg: 0,
                op: SeccompCompareOp::Eq,
                datum_a: family,
                datum_b: 0,
            }],
        });
    }
    rules.push(SeccompRule {
        syscall: "socket".to_string(),
        errno_action: EPERM,
        arg_filters: vec![SeccompArgFilter {
            arg: 0,
            op: SeccompCompareOp::Ge,
            datum_a: 11,
            datum_b: 0,
        }],
    });

    rules
}

/// Resolved sandbox policy translated from `rh_core::spec::OsEnvSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub backend_type: SandboxBackendKind,
    pub active: bool,
    pub read_roots: Option<Vec<PathBuf>>,
    pub write_roots: Vec<PathBuf>,
    pub write_files: Vec<PathBuf>,
    pub allow_network: bool,
    pub cwd_allow_hidden: Vec<String>,
    pub cwd_hidden_scan_max_entries: usize,
    pub cwd_hidden_scan_overflow: ScanOverflowMode,
    pub cwd_hidden_scan_recursive: bool,
    pub mask_paths: Vec<PathBuf>,
    pub env_passthrough: Option<Vec<String>>,
    pub bind_host_proc: bool,
    pub private_tmpdir: Option<PathBuf>,
    pub egress_relay_port: Option<u16>,
    pub egress_socket_path: Option<PathBuf>,
    pub git_ssh_socket_path: Option<PathBuf>,
    pub tcp_egress_socket_path: Option<PathBuf>,
    pub deny_unix_socket_paths: Vec<PathBuf>,
    pub credential_source_paths: Vec<PathBuf>,
    pub mask_scan_skip_roots: Vec<PathBuf>,
    pub has_egress_rules: bool,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            backend_type: SandboxBackendKind::None,
            active: false,
            read_roots: None,
            write_roots: Vec::new(),
            write_files: Vec::new(),
            allow_network: true,
            cwd_allow_hidden: DEFAULT_CWD_ALLOW_HIDDEN
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            cwd_hidden_scan_max_entries: 50_000,
            cwd_hidden_scan_overflow: ScanOverflowMode::Warn,
            cwd_hidden_scan_recursive: false,
            mask_paths: Vec::new(),
            env_passthrough: None,
            bind_host_proc: false,
            private_tmpdir: None,
            egress_relay_port: None,
            egress_socket_path: None,
            git_ssh_socket_path: None,
            tcp_egress_socket_path: None,
            deny_unix_socket_paths: Vec::new(),
            credential_source_paths: Vec::new(),
            mask_scan_skip_roots: Vec::new(),
            has_egress_rules: false,
        }
    }
}

impl SandboxPolicy {
    /// Resolve a [`SandboxPolicy`] from an [`OsEnvSandboxSpec`] and effective working directory.
    pub fn from_spec(
        spec: &OsEnvSandboxSpec,
        cwd: &Path,
        capability: &ContainmentCapability,
    ) -> Result<Self, SandboxError> {
        let backend_type = if spec.r#type.trim().is_empty() || spec.r#type == "auto" {
            capability.backend
        } else {
            SandboxBackendKind::from_name(&spec.r#type).ok_or_else(|| {
                SandboxError::InvalidConfig(format!("unknown sandbox type {:?}", spec.r#type))
            })?
        };

        if let Some(write_paths) = &spec.write_paths
            && write_paths.iter().any(|w| w.copy_on_write)
            && backend_type != SandboxBackendKind::LinuxBwrap
        {
            return Err(SandboxError::InvalidConfig(
                "copy_on_write requires sandbox.type=linux_bwrap".to_string(),
            ));
        }

        let read_roots = match &spec.read_paths {
            Some(paths) => Some(
                paths
                    .iter()
                    .map(|p| resolve_grant_root(cwd, p))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            None => None,
        };

        let write_roots = match &spec.write_paths {
            Some(paths) => paths
                .iter()
                .map(|w| resolve_grant_root(cwd, &w.path))
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };

        let write_files = match &spec.write_files {
            Some(paths) => paths
                .iter()
                .map(|p| resolve_grant_root(cwd, p))
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };

        let mask_paths = match &spec.mask_paths {
            Some(paths) => paths
                .iter()
                .map(|p| resolve_root_no_containment(cwd, p))
                .collect(),
            None => Vec::new(),
        };

        let cwd_allow_hidden = spec.cwd_allow_hidden.clone().unwrap_or_else(|| {
            DEFAULT_CWD_ALLOW_HIDDEN
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        });

        let overflow = ScanOverflowMode::parse(&spec.cwd_hidden_scan_overflow)?;
        let active = backend_type != SandboxBackendKind::None;

        Ok(Self {
            backend_type,
            active,
            read_roots,
            write_roots,
            write_files,
            allow_network: spec.allow_network,
            cwd_allow_hidden,
            cwd_hidden_scan_max_entries: spec.cwd_hidden_scan_max_entries as usize,
            cwd_hidden_scan_overflow: overflow,
            cwd_hidden_scan_recursive: spec.cwd_hidden_scan_recursive,
            mask_paths,
            env_passthrough: spec.env_passthrough.clone(),
            bind_host_proc: env::var("OMNIGENT_HOST_SANDBOX_BACKEND")
                .ok()
                .is_some_and(|v| !v.trim().is_empty()),
            private_tmpdir: None,
            egress_relay_port: None,
            egress_socket_path: None,
            git_ssh_socket_path: None,
            tcp_egress_socket_path: None,
            deny_unix_socket_paths: Vec::new(),
            credential_source_paths: Vec::new(),
            mask_scan_skip_roots: Vec::new(),
            has_egress_rules: spec
                .egress_rules
                .as_ref()
                .is_some_and(|rules| !rules.is_empty()),
        })
    }

    /// Return whether this policy demands OS-enforced filesystem or network confinement.
    pub fn requires_strict_confinement(&self) -> bool {
        !self.allow_network
            || self.has_egress_rules
            || self.read_roots.is_some()
            || !self.write_roots.is_empty()
            || !self.write_files.is_empty()
            || !self.mask_paths.is_empty()
            || matches!(
                self.backend_type,
                SandboxBackendKind::LinuxBwrap | SandboxBackendKind::DarwinSeatbelt
            )
    }
}

/// Enforce ADR-006 strict sandbox separation before spawning a worker.
///
/// Explicitly refuses startup when `os_env.sandbox` requests filesystem or
/// network confinement (`read_paths`, `write_paths`, `write_files`, `mask_paths`,
/// `allow_network: false`, `egress_rules`, or explicit `linux_bwrap`/`darwin_seatbelt`)
/// on a platform lacking OS-enforced isolation (such as native Windows
/// `windows_jobobject`), unless `wsl_route` is selected for Linux `bwrap`.
pub fn enforce_sandbox_or_refuse(
    spec: Option<&OsEnvSandboxSpec>,
    capability: &ContainmentCapability,
    wsl_route: bool,
) -> Result<(), SandboxError> {
    let Some(sandbox_spec) = spec else {
        return Ok(());
    };

    let explicit_kind = if sandbox_spec.r#type.trim().is_empty() || sandbox_spec.r#type == "auto" {
        None
    } else {
        Some(
            SandboxBackendKind::from_name(&sandbox_spec.r#type).ok_or_else(|| {
                SandboxError::InvalidConfig(format!(
                    "unknown sandbox type {:?}",
                    sandbox_spec.r#type
                ))
            })?,
        )
    };

    if explicit_kind == Some(SandboxBackendKind::None) {
        return Ok(());
    }

    let mut unmet = Vec::new();
    if sandbox_spec.read_paths.is_some() {
        unmet.push("read_paths");
    }
    if sandbox_spec
        .write_paths
        .as_ref()
        .is_some_and(|p| !p.is_empty())
    {
        unmet.push("write_paths");
    }
    if sandbox_spec
        .write_files
        .as_ref()
        .is_some_and(|p| !p.is_empty())
    {
        unmet.push("write_files");
    }
    if sandbox_spec
        .mask_paths
        .as_ref()
        .is_some_and(|p| !p.is_empty())
    {
        unmet.push("mask_paths");
    }
    if !sandbox_spec.allow_network {
        unmet.push("allow_network=false");
    }
    if sandbox_spec
        .egress_rules
        .as_ref()
        .is_some_and(|r| !r.is_empty())
    {
        unmet.push("egress_rules");
    }

    if let Some(kind) = explicit_kind {
        match kind {
            SandboxBackendKind::LinuxBwrap => {
                if wsl_route && capability.wsl_route_supported {
                    return Ok(());
                }
                if capability.backend != SandboxBackendKind::LinuxBwrap {
                    return Err(SandboxError::BackendUnavailable {
                        requested: kind.as_str().to_string(),
                        reason: "linux_bwrap requires Linux/WSL with bwrap on PATH".to_string(),
                    });
                }
            }
            SandboxBackendKind::DarwinSeatbelt => {
                if capability.backend != SandboxBackendKind::DarwinSeatbelt {
                    return Err(SandboxError::BackendUnavailable {
                        requested: kind.as_str().to_string(),
                        reason: "darwin_seatbelt requires macOS with sandbox-exec".to_string(),
                    });
                }
            }
            SandboxBackendKind::WindowsJobObject => {
                if capability.backend != SandboxBackendKind::WindowsJobObject {
                    return Err(SandboxError::BackendUnavailable {
                        requested: kind.as_str().to_string(),
                        reason: "windows_jobobject is only available on Windows".to_string(),
                    });
                }
            }
            SandboxBackendKind::None => return Ok(()),
        }
    }

    if !unmet.is_empty() && !capability.supports_strict_confinement() {
        if wsl_route && capability.wsl_route_supported {
            return Ok(());
        }
        return Err(SandboxError::StrictConfinementUnsupported {
            backend: capability.backend.as_str().to_string(),
            requirements: unmet.join(", "),
        });
    }

    capability.emit_warning_once();
    Ok(())
}

/// Seccomp file descriptors passed to `bwrap` in request-init mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BwrapSeccompFds {
    pub info_fd: i32,
    pub baseline_fd: i32,
    pub hardening_fd: i32,
}

/// Inputs for [`build_bwrap_args`].
#[derive(Debug, Clone)]
pub struct BwrapOptions<'a> {
    pub argv: &'a [String],
    pub policy: &'a SandboxPolicy,
    pub cwd: &'a Path,
    pub chdir: Option<&'a Path>,
    pub target: Option<&'a Path>,
    pub seccomp_fds: Option<BwrapSeccompFds>,
}

/// Build the Bubblewrap (`bwrap`) command-line arguments for Linux/WSL mount-namespace isolation.
///
/// - Binds system toolchains (`/usr`, `/lib*`, `/bin`, `/sbin`) and minimal `/etc` files read-only.
/// - Never mounts `$HOME`, `/root`, or `/var`.
/// - Binds `cwd` read-only by default, or read-write when `write_roots` covers `cwd`.
/// - Binds private `$TMPDIR` read-write and injects `TMPDIR`/`TMP`/`TEMP`/`TEMPDIR`.
/// - Masks dotfiles under `cwd` and granted `read_roots`/`write_roots` via `--tmpfs` (dirs)
///   and `--bind-try /dev/null` (files) AFTER broad mounts so deny-wins holds.
/// - Applies `--unshare-net` when `allow_network` is `false` or egress sockets are active,
///   plus `--unshare-pid --unshare-uts --unshare-ipc --die-with-parent --new-session`.
pub fn build_bwrap_args(opts: &BwrapOptions<'_>) -> Result<Vec<String>, SandboxError> {
    if opts.argv.is_empty() {
        return Err(SandboxError::InvalidConfig(
            "bwrap target argv cannot be empty".to_string(),
        ));
    }
    if opts.policy.tcp_egress_socket_path.is_some() && opts.policy.egress_socket_path.is_none() {
        debug!("bwrap tcp_egress socket configured");
    }

    let cwd_resolved = normalize_path(opts.cwd);
    let chdir_target = opts
        .chdir
        .map(normalize_path)
        .unwrap_or_else(|| cwd_resolved.clone());

    let mut args = vec!["bwrap".to_string()];

    for &ro in DEFAULT_BWRAP_RO_DIRS
        .iter()
        .chain(DEFAULT_BWRAP_ETC_FILES.iter())
        .chain(DEFAULT_BWRAP_ETC_DIRS.iter())
    {
        args.push("--ro-bind-try".to_string());
        args.push(ro.to_string());
        args.push(ro.to_string());
    }

    if opts.policy.bind_host_proc {
        args.push("--bind".to_string());
        args.push("/proc".to_string());
        args.push("/proc".to_string());
    } else {
        args.push("--proc".to_string());
        args.push("/proc".to_string());
    }
    args.push("--dev".to_string());
    args.push("/dev".to_string());
    args.push("--tmpfs".to_string());
    args.push("/tmp".to_string());

    // Ensure helper executable/target outside default mounts is visible read-only.
    let mut covered: Vec<PathBuf> = DEFAULT_BWRAP_RO_DIRS.iter().map(PathBuf::from).collect();
    covered.push(cwd_resolved.clone());
    args.extend(executable_visibility_binds(
        Path::new(&opts.argv[0]),
        &covered,
    ));
    if let Some(target) = opts.target {
        args.extend(executable_visibility_binds(target, &covered));
    }

    // Extra read roots (precede write roots so later write mounts win on overlaps).
    if let Some(read_roots) = &opts.policy.read_roots {
        for root in read_roots {
            if is_same_path(root, &cwd_resolved)
                || opts
                    .policy
                    .write_roots
                    .iter()
                    .any(|wr| is_same_path(root, wr))
            {
                continue;
            }
            let r_str = root.to_string_lossy().into_owned();
            args.push("--ro-bind-try".to_string());
            args.push(r_str.clone());
            args.push(r_str);
        }
    }

    // Workspace cwd: read-only by default, read-write only when write_roots includes cwd.
    let cwd_writable = opts
        .policy
        .write_roots
        .iter()
        .any(|wr| is_same_path(wr, &cwd_resolved));
    let cwd_str = cwd_resolved.to_string_lossy().into_owned();
    args.push(if cwd_writable { "--bind" } else { "--ro-bind" }.to_string());
    args.push(cwd_str.clone());
    args.push(cwd_str);

    // Additional write roots (excluding cwd).
    for root in &opts.policy.write_roots {
        if is_same_path(root, &cwd_resolved) {
            continue;
        }
        let r_str = root.to_string_lossy().into_owned();
        args.push("--bind-try".to_string());
        args.push(r_str.clone());
        args.push(r_str);
    }

    // Per-file write grants.
    for fpath in &opts.policy.write_files {
        let f_str = fpath.to_string_lossy().into_owned();
        args.push("--bind-try".to_string());
        args.push(f_str.clone());
        args.push(f_str);
    }

    // Private $TMPDIR bind & env injection.
    let scratch_tmpdir = resolve_scratch_tmpdir(opts.policy);
    if let Some(scratch) = &scratch_tmpdir {
        let already_bound = opts
            .policy
            .write_roots
            .iter()
            .any(|wr| is_same_path(wr, scratch));
        let scratch_str = scratch.to_string_lossy().into_owned();
        if !already_bound {
            args.push("--bind-try".to_string());
            args.push(scratch_str.clone());
            args.push(scratch_str.clone());
        }
        for var in ["TMPDIR", "TMP", "TEMP", "TEMPDIR"] {
            args.push("--setenv".to_string());
            args.push(var.to_string());
            args.push(scratch_str.clone());
        }
    }

    // Dotfile and escaping-symlink masks MUST come AFTER cwd/read/write binds (deny-wins).
    let mask_entries =
        collect_all_mask_entries(&cwd_resolved, opts.policy, opts.argv, opts.target)?;
    let mut masked_dirs = Vec::new();
    for entry in &mask_entries {
        if is_symlink_lstat(&entry.path) {
            continue;
        }
        if !path_exists_lstat(&entry.path) {
            continue;
        }
        let p_str = entry.path.to_string_lossy().into_owned();
        match entry.kind {
            MaskKind::Dir => {
                masked_dirs.push(entry.path.clone());
                args.push("--tmpfs".to_string());
                args.push(p_str);
            }
            MaskKind::File => {
                args.push("--bind-try".to_string());
                args.push("/dev/null".to_string());
                args.push(p_str);
            }
        }
    }

    // Re-expose executable chains if a masked dot-dir (e.g. ~/.local) hid them.
    if !masked_dirs.is_empty() {
        let default_covered: Vec<PathBuf> =
            DEFAULT_BWRAP_RO_DIRS.iter().map(PathBuf::from).collect();
        let mut candidates =
            executable_visibility_binds(Path::new(&opts.argv[0]), &default_covered);
        if let Some(target) = opts.target {
            candidates.extend(executable_visibility_binds(target, &default_covered));
        }
        let mut seen_reexpose = HashSet::new();
        for chunk in candidates.as_chunks::<3>().0 {
            let dst = Path::new(&chunk[2]);
            let strictly_inside_masked = masked_dirs
                .iter()
                .any(|m| is_within(dst, m, false) && !is_within(m, dst, false));
            if strictly_inside_masked && seen_reexpose.insert((chunk[1].clone(), chunk[2].clone()))
            {
                args.extend_from_slice(chunk);
            }
        }
    }

    // AF_UNIX control-socket masks.
    for sock in &opts.policy.deny_unix_socket_paths {
        args.push("--bind-try".to_string());
        args.push("/dev/null".to_string());
        args.push(sock.to_string_lossy().into_owned());
    }

    // Network namespace isolation when disabled or egress relay/brokers active.
    if !opts.policy.allow_network
        || opts.policy.egress_relay_port.is_some()
        || opts.policy.git_ssh_socket_path.is_some()
        || opts.policy.tcp_egress_socket_path.is_some()
    {
        args.push("--unshare-net".to_string());
    }

    if let Some(fds) = opts.seccomp_fds {
        args.push("--as-pid-1".to_string());
        args.push("--info-fd".to_string());
        args.push(fds.info_fd.to_string());
        args.push("--add-seccomp-fd".to_string());
        args.push(fds.baseline_fd.to_string());
        args.push("--add-seccomp-fd".to_string());
        args.push(fds.hardening_fd.to_string());
    }

    args.extend([
        "--unshare-pid".to_string(),
        "--unshare-uts".to_string(),
        "--unshare-ipc".to_string(),
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
        "--chdir".to_string(),
        chdir_target.to_string_lossy().into_owned(),
        "--".to_string(),
    ]);

    // Verify credential source paths are never exposed inside any mounted source.
    if !opts.policy.credential_source_paths.is_empty() {
        check_credential_exposure(&args, &opts.policy.credential_source_paths)?;
    }

    args.extend(opts.argv.iter().cloned());
    Ok(args)
}

/// Inputs for [`build_seatbelt_profile`].
#[derive(Debug, Clone)]
pub struct SeatbeltOptions<'a> {
    pub argv: &'a [String],
    pub policy: &'a SandboxPolicy,
    pub cwd: &'a Path,
    pub home_override: Option<&'a Path>,
}

/// Build the macOS Seatbelt SBPL profile string for `sandbox-exec -f <file>`.
pub fn build_seatbelt_profile(opts: &SeatbeltOptions<'_>) -> Result<String, SandboxError> {
    let cwd_resolved = normalize_path(opts.cwd);
    let cwd_writable = opts
        .policy
        .write_roots
        .iter()
        .any(|wr| is_same_path(wr, &cwd_resolved));
    let scratch = resolve_scratch_tmpdir(opts.policy);

    let mut lines = vec![
        "(version 1)".to_string(),
        "(deny default (with no-log))".to_string(),
        String::new(),
        ";; Process and minimal Mach/sysctl baseline".to_string(),
        "(allow process-fork)".to_string(),
        "(allow process-exec*)".to_string(),
        "(allow process-info* (target self))".to_string(),
        "(deny process-info-pidinfo (require-not (target self)))".to_string(),
        "(allow signal (target self))".to_string(),
        "(allow mach-lookup)".to_string(),
        "(allow ipc-posix-shm)".to_string(),
        "(allow ipc-posix-sem)".to_string(),
        "(allow sysctl-read)".to_string(),
        "(deny sysctl-read (sysctl-name-prefix \"kern.procargs\"))".to_string(),
        "(allow file-ioctl)".to_string(),
        "(allow file-read-metadata)".to_string(),
        String::new(),
        ";; /dev read-only with narrow device-node writes".to_string(),
        "(allow file-read* (subpath \"/dev\"))".to_string(),
        "(allow file-write* (literal \"/dev/null\"))".to_string(),
        "(allow file-write* (literal \"/dev/tty\"))".to_string(),
        "(allow file-write* (literal \"/dev/dtracehelper\"))".to_string(),
        String::new(),
        ";; Read-only system roots".to_string(),
    ];

    for &subpath in DEFAULT_SEATBELT_READ_SUBPATHS {
        lines.push(format!(
            "(allow file-read* (subpath {}))",
            sbpl_quote(subpath)
        ));
    }
    for &lit in DEFAULT_SEATBELT_READ_LITERALS {
        lines.push(format!("(allow file-read* (literal {}))", sbpl_quote(lit)));
    }

    lines.push(String::new());
    lines.push(";; Workspace (cwd)".to_string());
    lines.push(format!(
        "(allow file-read* (subpath {}))",
        sbpl_quote(&cwd_resolved.to_string_lossy())
    ));
    if cwd_writable {
        lines.push(format!(
            "(allow file-write* (subpath {}))",
            sbpl_quote(&cwd_resolved.to_string_lossy())
        ));
    }

    if let Some(scratch_dir) = &scratch {
        let canonical_scratch = normalize_path(scratch_dir);
        let q = sbpl_quote(&canonical_scratch.to_string_lossy());
        lines.push(String::new());
        lines.push(";; Per-helper scratch tmpdir (RW)".to_string());
        lines.push(format!("(allow file-read* (subpath {q}))"));
        lines.push(format!("(allow file-write* (subpath {q}))"));
    }

    if let Some(read_roots) = &opts.policy.read_roots
        && !read_roots.is_empty()
    {
        lines.push(String::new());
        lines.push(";; Spec-supplied extra read roots".to_string());
        for root in read_roots {
            lines.push(format!(
                "(allow file-read* (subpath {}))",
                sbpl_quote(&root.to_string_lossy())
            ));
        }
    }

    let extra_write_roots: Vec<&PathBuf> = opts
        .policy
        .write_roots
        .iter()
        .filter(|wr| {
            !is_same_path(wr, &cwd_resolved)
                && scratch.as_ref().is_none_or(|s| !is_same_path(wr, s))
        })
        .collect();
    if !extra_write_roots.is_empty() {
        lines.push(String::new());
        lines.push(";; Spec-supplied extra write roots".to_string());
        for root in extra_write_roots {
            let q = sbpl_quote(&root.to_string_lossy());
            lines.push(format!("(allow file-read* (subpath {q}))"));
            lines.push(format!("(allow file-write* (subpath {q}))"));
        }
    }

    if !opts.policy.write_files.is_empty() {
        lines.push(String::new());
        lines.push(";; Spec-supplied per-file write grants".to_string());
        for fpath in &opts.policy.write_files {
            let q = sbpl_quote(&fpath.to_string_lossy());
            lines.push(format!("(allow file-read* (literal {q}))"));
            lines.push(format!("(allow file-write* (literal {q}))"));
        }
    }

    // Ancestor stat-only traversal literals for paths outside default RO subpaths.
    let ancestors = collect_seatbelt_ancestors(&cwd_resolved, scratch.as_deref(), opts.policy);
    if !ancestors.is_empty() {
        lines.push(String::new());
        lines.push(";; Ancestor traversal (stat-only) for realpath()/lstat()".to_string());
        for anc in ancestors {
            lines.push(format!(
                "(allow file-read-metadata (literal {}))",
                sbpl_quote(&anc.to_string_lossy())
            ));
        }
    }

    // Dotfile / escaping-symlink / explicit masks.
    let mask_entries = collect_all_mask_entries(&cwd_resolved, opts.policy, opts.argv, None)?;
    if !mask_entries.is_empty() {
        lines.push(String::new());
        lines.push(";; Dotfile / escaping-symlink mask".to_string());
        for entry in &mask_entries {
            let q = sbpl_quote(&entry.path.to_string_lossy());
            match entry.kind {
                MaskKind::Dir => lines.push(format!("(deny file-read* file-write* (subpath {q}))")),
                MaskKind::File => {
                    lines.push(format!("(deny file-read* file-write* (literal {q}))"))
                }
            }
        }
    }

    // $HOME/Library default deny on macOS unless explicitly opted in via read_roots.
    let resolved_home = opts.home_override.map(PathBuf::from).or_else(home_dir);
    if let Some(home) = resolved_home {
        let library = normalize_path(&home.join("Library"));
        let opted_in = opts
            .policy
            .read_roots
            .as_ref()
            .is_some_and(|roots| roots.iter().any(|r| is_within(r, &library, true)));
        if !opted_in {
            lines.push(String::new());
            lines.push(";; HOME-anchored sensitive subpath denial".to_string());
            lines.push(format!(
                "(deny file-read* file-write* (subpath {}))",
                sbpl_quote(&library.to_string_lossy())
            ));
        }
    }

    lines.push(String::new());
    lines.push(";; Network policy".to_string());
    if let (Some(sock), Some(port)) = (
        opts.policy.egress_socket_path.as_ref(),
        opts.policy.egress_relay_port,
    ) {
        let canonical_sock = normalize_path(sock);
        lines.push(format!(
            "(allow network-bind (local ip \"localhost:{port}\"))"
        ));
        lines.push(format!(
            "(allow network-inbound (local ip \"localhost:{port}\"))"
        ));
        lines.push(format!(
            "(allow network-outbound (remote ip \"localhost:{port}\"))"
        ));
        lines.push(format!(
            "(allow network-outbound (remote unix-socket (path-literal {})))",
            sbpl_quote(&canonical_sock.to_string_lossy())
        ));
    } else if opts.policy.git_ssh_socket_path.is_some()
        || opts.policy.tcp_egress_socket_path.is_some()
    {
        lines.push(";; Parent-owned network brokers active".to_string());
    } else if opts.policy.allow_network {
        lines.push("(allow network*)".to_string());
    } else {
        lines.push(";; allow_network=false — covered by (deny default)".to_string());
    }

    if let Some(git_sock) = &opts.policy.git_ssh_socket_path {
        let canonical = normalize_path(git_sock);
        lines.push(format!(
            "(allow network-outbound (remote unix-socket (path-literal {})))",
            sbpl_quote(&canonical.to_string_lossy())
        ));
    }
    if let Some(tcp_sock) = &opts.policy.tcp_egress_socket_path {
        let canonical = normalize_path(tcp_sock);
        lines.push(format!(
            "(allow network-outbound (remote unix-socket (path-literal {})))",
            sbpl_quote(&canonical.to_string_lossy())
        ));
    }

    if !opts.policy.deny_unix_socket_paths.is_empty() {
        lines.push(String::new());
        lines.push(";; AF_UNIX control-socket denials (last-match-wins)".to_string());
        for sock in &opts.policy.deny_unix_socket_paths {
            let canonical = normalize_path(sock);
            lines.push(format!(
                "(deny network-outbound (remote unix-socket (path-literal {})))",
                sbpl_quote(&canonical.to_string_lossy())
            ));
        }
    }

    if !opts.policy.credential_source_paths.is_empty() {
        lines.push(String::new());
        lines.push(";; Protected credential source denials".to_string());
        for source_path in &opts.policy.credential_source_paths {
            let canonical = normalize_path(source_path);
            let q = sbpl_quote(&canonical.to_string_lossy());
            lines.push(format!("(deny file-read* file-write* (subpath {q}))"));
            lines.push(format!(
                "(deny network-outbound (remote unix-socket (path-literal {q})))"
            ));
        }
        lines.push(
            "(deny mach-lookup (global-name \"com.apple.SecurityServer\") (global-name-regex #\".*(securityd|secd|keychain).*\"))"
                .to_string(),
        );
    }

    let profile = format!("{}\n", lines.join("\n"));
    if profile.len() > MAX_SEATBELT_PROFILE_BYTES {
        return Err(SandboxError::SeatbeltProfileTooLarge {
            bytes: profile.len(),
            max_bytes: MAX_SEATBELT_PROFILE_BYTES,
        });
    }
    Ok(profile)
}

/// Prepared launch command produced by [`SandboxLauncher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSandboxLaunch {
    pub backend: SandboxBackendKind,
    pub capability: ContainmentCapability,
    pub argv: Vec<String>,
    pub tempdir_profile_file: Option<PathBuf>,
}

/// High-level sandbox launcher coordinating capability checks, strict refusal,
/// Bubblewrap/Seatbelt wrapping, and Windows Job Object containment.
#[derive(Debug, Clone)]
pub struct SandboxLauncher {
    pub capability: ContainmentCapability,
    pub wsl_route: bool,
}

impl Default for SandboxLauncher {
    fn default() -> Self {
        Self::new(ContainmentCapability::current(), false)
    }
}

impl SandboxLauncher {
    pub fn new(capability: ContainmentCapability, wsl_route: bool) -> Self {
        Self {
            capability,
            wsl_route,
        }
    }

    /// Validate `spec` against host capabilities and resolve a [`SandboxPolicy`].
    pub fn resolve_and_enforce(
        &self,
        os_env: Option<&OsEnvSpec>,
        cwd: &Path,
    ) -> Result<SandboxPolicy, SandboxError> {
        let sandbox_spec = os_env.and_then(|o| o.sandbox.as_ref());
        enforce_sandbox_or_refuse(sandbox_spec, &self.capability, self.wsl_route)?;
        match sandbox_spec {
            Some(spec) => SandboxPolicy::from_spec(spec, cwd, &self.capability),
            None => Ok(SandboxPolicy::default()),
        }
    }

    /// Wrap `argv` for the resolved `policy` (`bwrap`, `sandbox-exec -f`, or pass-through for
    /// `windows_jobobject` / `none`).
    pub fn prepare_launch(
        &self,
        argv: &[String],
        policy: &SandboxPolicy,
        cwd: &Path,
        chdir: Option<&Path>,
        target: Option<&Path>,
    ) -> Result<PreparedSandboxLaunch, SandboxError> {
        if argv.is_empty() {
            return Err(SandboxError::InvalidConfig(
                "launch argv cannot be empty".to_string(),
            ));
        }
        match policy.backend_type {
            SandboxBackendKind::LinuxBwrap if policy.active => {
                let wrapped = build_bwrap_args(&BwrapOptions {
                    argv,
                    policy,
                    cwd,
                    chdir,
                    target,
                    seccomp_fds: None,
                })?;
                Ok(PreparedSandboxLaunch {
                    backend: SandboxBackendKind::LinuxBwrap,
                    capability: self.capability.clone(),
                    argv: wrapped,
                    tempdir_profile_file: None,
                })
            }
            SandboxBackendKind::DarwinSeatbelt if policy.active => {
                let profile = build_seatbelt_profile(&SeatbeltOptions {
                    argv,
                    policy,
                    cwd,
                    home_override: None,
                })?;
                let profile_path = write_seatbelt_profile_tempfile(&profile)?;
                let sandbox_exec = which("sandbox-exec")
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "/usr/bin/sandbox-exec".to_string());
                let mut wrapped = vec![
                    sandbox_exec,
                    "-f".to_string(),
                    profile_path.to_string_lossy().into_owned(),
                ];
                wrapped.extend(argv.iter().cloned());
                Ok(PreparedSandboxLaunch {
                    backend: SandboxBackendKind::DarwinSeatbelt,
                    capability: self.capability.clone(),
                    argv: wrapped,
                    tempdir_profile_file: Some(profile_path),
                })
            }
            SandboxBackendKind::WindowsJobObject => {
                self.capability.emit_warning_once();
                Ok(PreparedSandboxLaunch {
                    backend: SandboxBackendKind::WindowsJobObject,
                    capability: self.capability.clone(),
                    argv: argv.to_vec(),
                    tempdir_profile_file: None,
                })
            }
            SandboxBackendKind::None
            | SandboxBackendKind::LinuxBwrap
            | SandboxBackendKind::DarwinSeatbelt => Ok(PreparedSandboxLaunch {
                backend: policy.backend_type,
                capability: self.capability.clone(),
                argv: argv.to_vec(),
                tempdir_profile_file: None,
            }),
        }
    }
}

/// Scan `cwd` (and policy read/write roots) for dotfiles and escaping symlinks to mask.
pub fn scan_cwd_mask_entries(
    cwd: &Path,
    allow_hidden: &[String],
    safe_roots: &[PathBuf],
    max_entries: usize,
    overflow: ScanOverflowMode,
    recursive: bool,
) -> Result<Vec<MaskedEntry>, SandboxError> {
    let mut entries = Vec::new();
    if !cwd.is_dir() {
        return Ok(entries);
    }

    let allow: HashSet<&str> = allow_hidden.iter().map(String::as_str).collect();
    let allow_all_hidden = allow.contains("*");
    let deprioritize: HashSet<&str> = DEFAULT_DEPRIORITIZED_DIRS.iter().copied().collect();

    let mut seen = HashSet::<PathBuf>::new();
    let mut stack = vec![cwd.to_path_buf()];
    let mut deferred = Vec::<PathBuf>::new();
    let mut visited = 0usize;
    let cap_enabled = overflow != ScanOverflowMode::Unlimited;

    while !stack.is_empty() || !deferred.is_empty() {
        if stack.is_empty() {
            stack = std::mem::take(&mut deferred);
        }
        let current = stack.pop().expect("non-empty stack");
        let Ok(read_dir) = fs::read_dir(&current) else {
            continue;
        };
        let mut children: Vec<_> = read_dir.filter_map(Result::ok).collect();
        children.sort_by_key(|e| e.file_name());

        for child in children {
            visited += 1;
            if cap_enabled && visited > max_entries {
                if overflow == ScanOverflowMode::Error {
                    let mut unfinished = Vec::new();
                    unfinished.push(format!("{} (partially scanned)", current.display()));
                    for dir in stack
                        .iter()
                        .chain(deferred.iter())
                        .take(MAX_UNFINISHED_DIRS_REPORTED - 1)
                    {
                        unfinished.push(format!("{} (not scanned)", dir.display()));
                    }
                    return Err(SandboxError::ScanOverflow {
                        root: cwd.to_path_buf(),
                        visited,
                        max_entries,
                        unfinished: unfinished.join("; "),
                    });
                }
                warn!(
                    visited,
                    max_entries,
                    masks_emitted = entries.len(),
                    "dotfile scan hit entry limit; remaining dotfiles are unmasked"
                );
                return Ok(entries);
            }

            let file_name = child.file_name();
            let name_str = file_name.to_string_lossy();
            let child_path = child.path();

            let Ok(meta) = fs::symlink_metadata(&child_path) else {
                continue;
            };
            let is_symlink = meta.file_type().is_symlink();

            let mut should_mask = name_str.starts_with('.')
                && !allow_all_hidden
                && !allow.contains(name_str.as_ref());
            if !should_mask && is_symlink {
                let target = normalize_path(&child_path);
                if !safe_roots.iter().any(|root| is_within(&target, root, true)) {
                    should_mask = true;
                }
            }

            if should_mask {
                if seen.insert(child_path.clone()) {
                    let kind = if child_path.is_dir() {
                        MaskKind::Dir
                    } else {
                        MaskKind::File
                    };
                    entries.push(MaskedEntry {
                        path: child_path,
                        kind,
                    });
                }
                continue;
            }

            if recursive && !is_symlink && meta.is_dir() {
                if deprioritize.contains(name_str.as_ref()) {
                    deferred.push(child_path);
                } else {
                    stack.push(child_path);
                }
            }
        }
    }

    Ok(entries)
}

fn collect_all_mask_entries(
    cwd_resolved: &Path,
    policy: &SandboxPolicy,
    argv: &[String],
    target: Option<&Path>,
) -> Result<Vec<MaskedEntry>, SandboxError> {
    let mut safe_roots = vec![cwd_resolved.to_path_buf()];
    safe_roots.extend(DEFAULT_BWRAP_RO_DIRS.iter().map(PathBuf::from));
    safe_roots.push(PathBuf::from("/proc"));
    safe_roots.push(PathBuf::from("/dev"));
    if let Some(scratch) = resolve_scratch_tmpdir(policy) {
        safe_roots.push(normalize_path(&scratch));
    }
    if let Some(rr) = &policy.read_roots {
        safe_roots.extend(rr.iter().cloned());
    }
    safe_roots.extend(policy.write_roots.iter().cloned());
    if let Some(exe) = argv.first() {
        add_exe_safe_roots(Path::new(exe), &mut safe_roots);
    }
    if let Some(tgt) = target {
        add_exe_safe_roots(tgt, &mut safe_roots);
    }

    let mut entries = scan_cwd_mask_entries(
        cwd_resolved,
        &policy.cwd_allow_hidden,
        &safe_roots,
        policy.cwd_hidden_scan_max_entries,
        policy.cwd_hidden_scan_overflow,
        policy.cwd_hidden_scan_recursive,
    )?;
    let mut seen: HashSet<PathBuf> = entries.iter().map(|e| e.path.clone()).collect();

    for root in merge_scan_roots(cwd_resolved, policy) {
        let extra = scan_cwd_mask_entries(
            &root,
            &policy.cwd_allow_hidden,
            &safe_roots,
            policy.cwd_hidden_scan_max_entries,
            policy.cwd_hidden_scan_overflow,
            policy.cwd_hidden_scan_recursive,
        )?;
        for entry in extra {
            if seen.insert(entry.path.clone()) {
                entries.push(entry);
            }
        }
    }

    for mask_path in &policy.mask_paths {
        if seen.insert(mask_path.clone()) {
            let kind = if mask_path.is_dir() {
                MaskKind::Dir
            } else {
                MaskKind::File
            };
            entries.push(MaskedEntry {
                path: mask_path.clone(),
                kind,
            });
        }
    }

    Ok(entries)
}

fn add_exe_safe_roots(exe: &Path, safe_roots: &mut Vec<PathBuf>) {
    let resolved = normalize_path(exe);
    for candidate in [exe, resolved.as_path()] {
        if let Some(parent) = candidate.parent() {
            if parent != Path::new("/") && !parent.as_os_str().is_empty() {
                safe_roots.push(parent.to_path_buf());
            }
            if let Some(gp) = parent.parent()
                && gp != Path::new("/")
                && !gp.as_os_str().is_empty()
            {
                safe_roots.push(gp.to_path_buf());
            }
        }
    }
}

fn merge_scan_roots(cwd: &Path, policy: &SandboxPolicy) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(rr) = &policy.read_roots {
        candidates.extend(rr.iter().cloned());
    }
    candidates.extend(policy.write_roots.iter().cloned());

    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for root in candidates {
        let norm = normalize_path(&root);
        if is_within(&norm, cwd, true) {
            continue;
        }
        if policy
            .mask_scan_skip_roots
            .iter()
            .any(|skip| is_within(&norm, skip, true))
        {
            continue;
        }
        if seen.insert(norm.clone()) {
            unique.push(norm);
        }
    }
    unique.sort();
    unique
}

fn executable_visibility_binds(exe: &Path, covered: &[PathBuf]) -> Vec<String> {
    let mut extra = Vec::new();
    let mut seen_dst = HashSet::new();
    let mut current = if exe.is_absolute() {
        exe.to_path_buf()
    } else {
        return extra;
    };

    for _ in 0..40 {
        if let Some(parent_lit) = current.parent()
            && !covered.iter().any(|root| is_within(&current, root, false))
        {
            let parent_real = normalize_path(parent_lit);
            push_ro_bind(&mut extra, &mut seen_dst, &parent_real, parent_lit, covered);
            if let Some(gp_lit) = parent_lit.parent()
                && gp_lit != parent_lit
            {
                let gp_real = normalize_path(gp_lit);
                push_ro_bind(&mut extra, &mut seen_dst, &gp_real, gp_lit, covered);
            }
        }
        match fs::read_link(&current) {
            Ok(link) => {
                current = if link.is_absolute() {
                    link
                } else if let Some(parent) = current.parent() {
                    lexical_clean(&parent.join(link))
                } else {
                    break;
                };
            }
            Err(_) => break,
        }
    }
    extra
}

fn push_ro_bind(
    extra: &mut Vec<String>,
    seen: &mut HashSet<PathBuf>,
    src: &Path,
    dst: &Path,
    covered: &[PathBuf],
) {
    if dst.parent().is_none() || src.parent().is_none() {
        return;
    }
    if covered.iter().any(|root| is_within(dst, root, false)) {
        return;
    }
    if seen.insert(dst.to_path_buf()) {
        extra.push("--ro-bind-try".to_string());
        extra.push(src.to_string_lossy().into_owned());
        extra.push(dst.to_string_lossy().into_owned());
    }
}

fn resolve_scratch_tmpdir(policy: &SandboxPolicy) -> Option<PathBuf> {
    if let Some(tmp) = &policy.private_tmpdir {
        return Some(normalize_path(tmp));
    }
    let sys_tmp = normalize_path(&env::temp_dir());
    policy
        .write_roots
        .iter()
        .find(|wr| is_within(wr, &sys_tmp, true))
        .map(|wr| normalize_path(wr))
}

fn collect_seatbelt_ancestors(
    cwd: &Path,
    scratch: Option<&Path>,
    policy: &SandboxPolicy,
) -> Vec<PathBuf> {
    let covered: Vec<PathBuf> = DEFAULT_SEATBELT_READ_SUBPATHS
        .iter()
        .map(PathBuf::from)
        .collect();
    let mut allowed = vec![cwd.to_path_buf()];
    if let Some(s) = scratch {
        allowed.push(s.to_path_buf());
    }
    if let Some(rr) = &policy.read_roots {
        allowed.extend(rr.iter().cloned());
    }
    allowed.extend(policy.write_roots.iter().cloned());
    allowed.extend(policy.write_files.iter().cloned());

    let mut ancestors = BTreeSet::new();
    for path in allowed {
        let mut cur = path.parent();
        while let Some(parent) = cur {
            if parent == Path::new("/") {
                break;
            }
            if !covered.iter().any(|c| is_within(parent, c, false)) {
                ancestors.insert(parent.to_path_buf());
            }
            cur = parent.parent();
        }
    }
    ancestors.into_iter().collect()
}

fn check_credential_exposure(args: &[String], sources: &[PathBuf]) -> Result<(), SandboxError> {
    let normalized_sources: Vec<PathBuf> = sources.iter().map(|p| normalize_path(p)).collect();
    let mut i = 0usize;
    while i + 2 < args.len() {
        let token = args[i].as_str();
        if matches!(
            token,
            "--bind" | "--bind-try" | "--ro-bind" | "--ro-bind-try"
        ) {
            let mount_src = normalize_path(Path::new(&args[i + 1]));
            for cred in &normalized_sources {
                if is_within(cred, &mount_src, false) {
                    return Err(SandboxError::CredentialExposure {
                        source_path: cred.clone(),
                        mount_source: mount_src,
                    });
                }
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn write_seatbelt_profile_tempfile(profile: &str) -> Result<PathBuf, SandboxError> {
    let dir = env::temp_dir().join("rh-seatbelt-profiles");
    fs::create_dir_all(&dir).map_err(|e| SandboxError::ProfileIo(e.to_string()))?;
    let path = dir.join(format!("profile-{}.sb", uuid::Uuid::new_v4()));
    fs::write(&path, profile.as_bytes()).map_err(|e| SandboxError::ProfileIo(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

fn sbpl_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn resolve_root_no_containment(cwd: &Path, raw: &str) -> PathBuf {
    if raw.contains('$') {
        warn!(
            grant = raw,
            "sandbox path contains '$' which is not expanded against parent environment"
        );
    }
    let expanded = expand_tilde(raw);
    let path = PathBuf::from(&expanded);
    if path.is_absolute() {
        normalize_path(&path)
    } else {
        normalize_path(&cwd.join(path))
    }
}

fn resolve_grant_root(cwd: &Path, raw: &str) -> Result<PathBuf, SandboxError> {
    if raw.contains('$') {
        warn!(
            grant = raw,
            "sandbox grant contains '$' which is not expanded against parent environment"
        );
    }
    let expanded = expand_tilde(raw);
    let candidate = Path::new(&expanded);
    let has_parent_dir = Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir));
    if candidate.is_absolute() || has_parent_dir {
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            cwd.join(candidate)
        };
        return Ok(normalize_path(&joined));
    }

    let base = normalize_path(cwd);
    let joined = normalize_path(&base.join(candidate));
    if !is_within(&joined, &base, false) {
        return Err(SandboxError::RelativeGrantEscape {
            grant: raw.to_string(),
        });
    }
    Ok(joined)
}

fn expand_tilde(raw: &str) -> String {
    if raw == "~" {
        if let Some(h) = home_dir() {
            return h.to_string_lossy().into_owned();
        }
    } else if let Some(rest) = raw.strip_prefix("~/")
        && let Some(h) = home_dir()
    {
        return h.join(rest).to_string_lossy().into_owned();
    }
    raw.to_string()
}

fn normalize_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| lexical_clean(path))
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn is_same_path(a: &Path, b: &Path) -> bool {
    normalize_path(a) == normalize_path(b)
}

fn is_within(path: &Path, root: &Path, resolve: bool) -> bool {
    let (p, r) = if resolve {
        (normalize_path(path), normalize_path(root))
    } else {
        (lexical_clean(path), lexical_clean(root))
    };
    p.starts_with(r)
}

fn is_symlink_lstat(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn path_exists_lstat(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rh_core::spec::WritePathSpec;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = env::temp_dir().join(format!("rh-pty-sandbox-{label}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn capability_reports_strict_separation_per_platform() {
        let linux_cap =
            ContainmentCapability::detect(true, false, false, false, true, false, false);
        assert_eq!(linux_cap.backend, SandboxBackendKind::LinuxBwrap);
        assert_eq!(linux_cap.isolation_level, IsolationLevel::OsEnforced);
        assert!(linux_cap.supports_strict_confinement());
        assert!(linux_cap.warning.is_none());

        let mac_cap = ContainmentCapability::detect(false, true, false, false, false, true, false);
        assert_eq!(mac_cap.backend, SandboxBackendKind::DarwinSeatbelt);
        assert!(mac_cap.supports_strict_confinement());

        let win_cap = ContainmentCapability::detect(false, false, true, false, false, false, true);
        assert_eq!(win_cap.backend, SandboxBackendKind::WindowsJobObject);
        assert_eq!(win_cap.isolation_level, IsolationLevel::ProcessTreeOnly);
        assert!(!win_cap.filesystem_isolation);
        assert!(!win_cap.network_isolation);
        assert!(win_cap.process_tree_containment);
        assert!(!win_cap.supports_strict_confinement());
        assert!(
            win_cap
                .warning
                .as_deref()
                .unwrap()
                .contains("NOT OS-enforced")
        );
    }

    #[test]
    fn enforce_sandbox_or_refuse_blocks_strict_requirements_on_windows_native_unless_wsl() {
        let win_cap = ContainmentCapability::detect(false, false, true, false, false, false, true);

        // FS/network confinement refused on native Windows.
        let strict_spec = OsEnvSandboxSpec {
            r#type: "windows_jobobject".to_string(),
            allow_network: false,
            write_paths: Some(vec![WritePathSpec {
                path: ".".to_string(),
                copy_on_write: false,
            }]),
            ..OsEnvSandboxSpec::default()
        };
        let err = enforce_sandbox_or_refuse(Some(&strict_spec), &win_cap, false)
            .expect_err("must refuse strict FS/net sandbox on native Windows");
        assert!(matches!(
            err,
            SandboxError::StrictConfinementUnsupported { .. }
        ));
        let msg = err.to_string();
        assert!(msg.contains("write_paths"));
        assert!(msg.contains("allow_network=false"));

        // Explicit linux_bwrap refused on native Windows without WSL route, allowed with WSL route.
        let bwrap_spec = OsEnvSandboxSpec {
            r#type: "linux_bwrap".to_string(),
            allow_network: false,
            ..OsEnvSandboxSpec::default()
        };
        assert!(enforce_sandbox_or_refuse(Some(&bwrap_spec), &win_cap, false).is_err());
        assert!(enforce_sandbox_or_refuse(Some(&bwrap_spec), &win_cap, true).is_ok());

        // Process-tree-only Job Object without strict FS/net constraints is permitted with warning.
        let permissive_win = OsEnvSandboxSpec {
            r#type: "windows_jobobject".to_string(),
            allow_network: true,
            ..OsEnvSandboxSpec::default()
        };
        assert!(enforce_sandbox_or_refuse(Some(&permissive_win), &win_cap, false).is_ok());
    }

    #[test]
    fn bwrap_args_enforce_ro_cwd_dotfile_masking_private_tmpdir_and_never_mount_home() {
        let dir = make_temp_dir("bwrap");
        let cwd = dir.join("workspace");
        let scratch = dir.join("scratch");
        fs::create_dir_all(cwd.join(".git")).unwrap();
        fs::create_dir_all(cwd.join(".venv")).unwrap();
        fs::write(cwd.join(".env"), "SECRET=1\n").unwrap();
        fs::create_dir_all(&scratch).unwrap();

        let mut policy = SandboxPolicy {
            backend_type: SandboxBackendKind::LinuxBwrap,
            active: true,
            allow_network: false,
            private_tmpdir: Some(scratch.clone()),
            ..SandboxPolicy::default()
        };
        policy.cwd_allow_hidden = vec![".venv".to_string()];

        let argv = vec![
            "/usr/bin/python3".to_string(),
            "-c".to_string(),
            "pass".to_string(),
        ];
        let args = build_bwrap_args(&BwrapOptions {
            argv: &argv,
            policy: &policy,
            cwd: &cwd,
            chdir: None,
            target: None,
            seccomp_fds: None,
        })
        .expect("build bwrap args");

        let cwd_canon = normalize_path(&cwd).to_string_lossy().into_owned();
        let scratch_canon = normalize_path(&scratch).to_string_lossy().into_owned();
        let git_canon = normalize_path(&cwd.join(".git"))
            .to_string_lossy()
            .into_owned();
        let env_canon = normalize_path(&cwd.join(".env"))
            .to_string_lossy()
            .into_owned();
        let venv_canon = normalize_path(&cwd.join(".venv"))
            .to_string_lossy()
            .into_owned();

        // System ro-binds + ro cwd (since write_roots doesn't include cwd).
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind-try", "/usr", "/usr"])
        );
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind", &cwd_canon, &cwd_canon])
        );

        // Private $TMPDIR bound RW and exported.
        assert!(
            args.windows(3)
                .any(|w| w == ["--bind-try", &scratch_canon, &scratch_canon])
        );
        assert!(
            args.windows(3)
                .any(|w| w == ["--setenv", "TMPDIR", &scratch_canon])
        );

        // Dotfile masks: .git dir -> --tmpfs, .env file -> --bind-try /dev/null, .venv allowed.
        let cwd_bind_pos = args
            .windows(3)
            .position(|w| w == ["--ro-bind", &cwd_canon, &cwd_canon])
            .unwrap();
        let git_mask_pos = args
            .windows(2)
            .position(|w| w == ["--tmpfs", &git_canon])
            .expect(".git must be tmpfs-masked");
        let env_mask_pos = args
            .windows(3)
            .position(|w| w == ["--bind-try", "/dev/null", &env_canon])
            .expect(".env must be /dev/null-masked");
        assert!(git_mask_pos > cwd_bind_pos, "mask must follow cwd bind");
        assert!(env_mask_pos > cwd_bind_pos, "mask must follow cwd bind");
        assert!(
            !args.iter().any(|a| a == &venv_canon),
            ".venv must not be masked"
        );

        // Network unshared & never mounts $HOME.
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"--unshare-pid".to_string()));
        assert!(args.contains(&"--die-with-parent".to_string()));
        if let Some(home) = home_dir() {
            let home_str = normalize_path(&home).to_string_lossy().into_owned();
            assert!(!args.windows(3).any(|w| {
                matches!(
                    w[0].as_str(),
                    "--bind" | "--bind-try" | "--ro-bind" | "--ro-bind-try"
                ) && w[1] == home_str
            }));
        }

        // Flipping write_roots to include cwd switches cwd bind to RW `--bind`.
        let mut rw_policy = policy.clone();
        rw_policy.write_roots = vec![cwd.clone()];
        let rw_args = build_bwrap_args(&BwrapOptions {
            argv: &argv,
            policy: &rw_policy,
            cwd: &cwd,
            chdir: None,
            target: None,
            seccomp_fds: None,
        })
        .unwrap();
        assert!(
            rw_args
                .windows(3)
                .any(|w| w == ["--bind", &cwd_canon, &cwd_canon])
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn seatbelt_profile_builder_generates_valid_sbpl_with_masks_and_egress() {
        let dir = make_temp_dir("seatbelt");
        let cwd = dir.join("proj");
        let scratch = dir.join("scratch");
        fs::create_dir_all(cwd.join(".aws")).unwrap();
        fs::write(cwd.join(".env"), "TOKEN=abc\n").unwrap();
        fs::create_dir_all(&scratch).unwrap();

        let policy = SandboxPolicy {
            backend_type: SandboxBackendKind::DarwinSeatbelt,
            active: true,
            allow_network: false,
            private_tmpdir: Some(scratch.clone()),
            egress_relay_port: Some(41234),
            egress_socket_path: Some(scratch.join(".egress.sock")),
            deny_unix_socket_paths: vec![scratch.join("tmux.sock")],
            ..SandboxPolicy::default()
        };

        let argv = vec!["/usr/bin/python3".to_string()];
        let fake_home = dir.join("fake-home");
        let profile = build_seatbelt_profile(&SeatbeltOptions {
            argv: &argv,
            policy: &policy,
            cwd: &cwd,
            home_override: Some(&fake_home),
        })
        .expect("build sbpl");

        assert!(profile.starts_with("(version 1)\n(deny default (with no-log))"));
        assert!(!profile.contains("mach-priv-host-port"));
        assert!(!profile.contains("iokit-open"));
        assert!(profile.contains("(deny file-read* file-write* (subpath"));
        assert!(profile.contains("(deny file-read* file-write* (literal"));
        assert!(profile.contains("(allow network-bind (local ip \"localhost:41234\"))"));
        assert!(profile.contains("(allow network-outbound (remote unix-socket (path-literal"));
        assert!(profile.contains("(deny network-outbound (remote unix-socket (path-literal"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bwrap_seccomp_rules_cover_baseline_clone_clone3_and_sockets() {
        let rules = bwrap_seccomp_rules();
        assert!(
            rules
                .iter()
                .any(|r| r.syscall == "ptrace" && r.errno_action == 1)
        );
        assert!(
            rules
                .iter()
                .any(|r| r.syscall == "clone3" && r.errno_action == 38)
        );
        assert!(rules.iter().filter(|r| r.syscall == "clone").count() == CLONE_NEW_FLAG_BITS.len());
        assert!(
            rules
                .iter()
                .any(|r| r.syscall == "socket" && r.arg_filters[0].op == SeccompCompareOp::Ge)
        );
    }

    #[cfg(unix)]
    #[test]
    fn escaping_symlink_is_masked_in_seatbelt_and_skipped_as_bwrap_mount_target() {
        use std::os::unix::fs::symlink;

        let dir = make_temp_dir("symlink");
        let cwd = dir.join("cwd");
        let outside = dir.join("outside");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "secret").unwrap();
        symlink(outside.join("secret.txt"), cwd.join("escape_link")).unwrap();

        let policy = SandboxPolicy {
            backend_type: SandboxBackendKind::DarwinSeatbelt,
            active: true,
            ..SandboxPolicy::default()
        };
        let argv = vec!["/usr/bin/python3".to_string()];
        let sbpl = build_seatbelt_profile(&SeatbeltOptions {
            argv: &argv,
            policy: &policy,
            cwd: &cwd,
            home_override: None,
        })
        .unwrap();
        assert!(sbpl.contains("escape_link"));

        let bwrap_policy = SandboxPolicy {
            backend_type: SandboxBackendKind::LinuxBwrap,
            active: true,
            ..SandboxPolicy::default()
        };
        let bwrap_args = build_bwrap_args(&BwrapOptions {
            argv: &argv,
            policy: &bwrap_policy,
            cwd: &cwd,
            chdir: None,
            target: None,
            seccomp_fds: None,
        })
        .unwrap();
        assert!(!bwrap_args.iter().any(|a| a.ends_with("escape_link")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sandbox_launcher_wraps_bwrap_and_refuses_strict_windows() {
        let dir = make_temp_dir("launcher");
        let linux_cap =
            ContainmentCapability::detect(true, false, false, false, true, false, false);
        let launcher = SandboxLauncher::new(linux_cap, false);
        let os_env = OsEnvSpec {
            sandbox: Some(OsEnvSandboxSpec {
                r#type: "linux_bwrap".to_string(),
                allow_network: false,
                ..OsEnvSandboxSpec::default()
            }),
            ..OsEnvSpec::default()
        };
        let policy = launcher.resolve_and_enforce(Some(&os_env), &dir).unwrap();
        let prep = launcher
            .prepare_launch(&["/bin/sh".to_string()], &policy, &dir, None, None)
            .unwrap();
        assert_eq!(prep.backend, SandboxBackendKind::LinuxBwrap);
        assert_eq!(prep.argv.first().map(String::as_str), Some("bwrap"));

        let win_cap = ContainmentCapability::detect(false, false, true, false, false, false, false);
        let win_launcher = SandboxLauncher::new(win_cap, false);
        assert!(
            win_launcher
                .resolve_and_enforce(Some(&os_env), &dir)
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

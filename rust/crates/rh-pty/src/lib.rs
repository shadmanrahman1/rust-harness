//! Cross-platform process-tree containment, PTY/ConPTY, and OS sandbox adapters.

pub mod egress;
pub mod process;
pub mod sandbox;
pub mod terminal;

pub use egress::{
    CA_ENV_KEYS, EgressConfigError, EgressProxyConfig, EgressRule, LoopbackClientPolicy,
    is_dns_safe_host, is_loopback_url, resolve_ca_bundle, validate_outbound_server_proxy_setting,
};
pub use process::{
    IsolatedOutput, ProcessError, ProcessSpawnOptions, ProcessTreeGuard, TreeSignalOutcome,
    kill_tree, malloc_tuning_env, process_alive, run_isolated, terminate_tree,
};
pub use sandbox::{
    ALLOWED_SOCKET_FAMILIES, BASELINE_DENYLIST_SYSCALLS, BwrapOptions, BwrapSeccompFds,
    CLONE_NEW_FLAG_BITS, ContainmentCapability, IsolationLevel, MaskKind, MaskedEntry,
    PreparedSandboxLaunch, SandboxBackendKind, SandboxError, SandboxLauncher, SandboxPolicy,
    ScanOverflowMode, SeatbeltOptions, SeccompArgFilter, SeccompCompareOp, SeccompRule,
    build_bwrap_args, build_seatbelt_profile, bwrap_seccomp_rules, detect_containment_capability,
    enforce_sandbox_or_refuse, scan_cwd_mask_entries,
};
pub use terminal::{
    ELIGIBLE_SHELLS, NATIVE_PANE_TERMINAL_NAMES, NativePaneReaper, PaneActivity, PaneRef,
    PtySessionConfig, ScrollbackRingBuffer, ShellInspection, ShellState, TerminalEntryInfo,
    TerminalError, TerminalExitStatus, TerminalKey, TerminalOutputChunk, TerminalRegistry,
    TerminalSession, coalesce_limit_after_input, inspect_shell, resolve_native_pane_idle_timeout,
    resolve_sub_agent_pane_idle_timeout, sanitize_command_name, unescape_tmux_control_output,
};

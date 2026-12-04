//! Central, dependency-light platform flags and OS-portability helpers.
//!
//! Mirrors `omnigent/_platform.py`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Non-sensitive Windows environment variables a spawned subprocess needs.
pub const WINDOWS_ENV_PASSTHROUGH: &[&str] = &[
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
];

/// Interactive shells honored from `$SHELL` for a user terminal.
const KNOWN_INTERACTIVE_SHELLS: &[&str] = &["bash", "zsh", "fish", "sh", "dash", "ksh", "tcsh"];

/// Mainstream interactive shells offered in display order.
const OFFERED_INTERACTIVE_SHELLS: &[&str] = &["bash", "zsh", "fish"];

/// Standard absolute locations for interactive shells when `PATH` is stripped.
const INTERACTIVE_SHELL_DIRS: &[&str] =
    &["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"];

/// True on native Windows (cmd/PowerShell). False under WSL.
pub const fn is_windows() -> bool {
    cfg!(target_os = "windows")
}

/// True on any POSIX host (Linux, macOS, BSD, WSL).
pub const fn is_posix() -> bool {
    cfg!(unix)
}

/// True on Linux (including WSL).
pub const fn is_linux() -> bool {
    cfg!(target_os = "linux")
}

/// True on macOS.
pub const fn is_darwin() -> bool {
    cfg!(target_os = "macos")
}

/// Check whether a Linux kernel identity string represents WSL.
pub fn is_wsl_kernel_identity(kernel_identity: &str) -> bool {
    let lower = kernel_identity.to_ascii_lowercase();
    lower.contains("microsoft") || lower.contains("wsl")
}

/// Return whether this Linux process is running under Windows Subsystem for Linux.
pub fn is_wsl() -> bool {
    if !is_linux() {
        return false;
    }
    if let Ok(version) = fs::read_to_string("/proc/version")
        && is_wsl_kernel_identity(&version)
    {
        return true;
    }
    if let Ok(osrelease) = fs::read_to_string("/proc/sys/kernel/osrelease")
        && is_wsl_kernel_identity(&osrelease)
    {
        return true;
    }
    env::var_os("WSL_DISTRO_NAME").is_some() || env::var_os("WSL_INTEROP").is_some()
}

/// Parse an nvm version directory name (e.g. `"v20.5.0"`) into a sortable numeric tuple.
pub fn parse_node_version(name: &str) -> Vec<u64> {
    let trimmed = name.trim_start_matches('v');
    let mut parts = Vec::new();
    for segment in trimmed.split('.') {
        match segment.parse::<u64>() {
            Ok(num) => parts.push(num),
            Err(_) => return Vec::new(),
        }
    }
    parts
}

/// Resolve the current user's home directory from environment variables.
pub fn home_dir() -> Option<PathBuf> {
    if is_windows() {
        env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                let drive = env::var_os("HOMEDRIVE")?;
                let path = env::var_os("HOMEPATH")?;
                let mut combined = PathBuf::from(drive);
                combined.push(path);
                Some(combined)
            })
            .or_else(|| {
                env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
    } else {
        env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

/// Return global install dirs to probe when a CLI isn't on `PATH`.
pub fn cli_fallback_dirs() -> Vec<PathBuf> {
    cli_fallback_dirs_for_home(home_dir().as_deref())
}

fn cli_fallback_dirs_for_home(home: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(h) = home {
        dirs.push(h.join(".local").join("bin"));
    }
    dirs.push(PathBuf::from("/usr/local/bin"));
    dirs.push(PathBuf::from("/opt/homebrew/bin"));
    if let Some(h) = home {
        dirs.push(h.join(".npm-global").join("bin"));
        let nvm_versions = h.join(".nvm").join("versions").join("node");
        if let Ok(entries) = fs::read_dir(&nvm_versions) {
            let mut version_dirs: Vec<(Vec<u64>, PathBuf)> = entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .map(|p| {
                    let ver = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(parse_node_version)
                        .unwrap_or_default();
                    (ver, p)
                })
                .collect();
            version_dirs.sort_by(|a, b| b.0.cmp(&a.0));
            for (_, p) in version_dirs {
                dirs.push(p.join("bin"));
            }
        }
    }
    dirs
}

/// Return whether `path` is a regular executable file.
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Look up a command on a `PATH` string.
pub fn which_in_path(name: &str, path_var: Option<&str>, pathext: Option<&str>) -> Option<PathBuf> {
    let candidate = Path::new(name);
    if candidate.components().count() > 1 || candidate.is_absolute() {
        return resolve_windows_or_posix_executable(candidate, pathext);
    }
    let path_str = path_var?;
    for dir in env::split_paths(path_str) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let joined = dir.join(name);
        if let Some(found) = resolve_windows_or_posix_executable(&joined, pathext) {
            return Some(found);
        }
    }
    None
}

fn resolve_windows_or_posix_executable(path: &Path, pathext: Option<&str>) -> Option<PathBuf> {
    if is_executable_file(path) {
        return Some(path.to_path_buf());
    }
    if is_windows() && path.extension().is_none() {
        let exts = pathext.unwrap_or(".COM;.EXE;.BAT;.CMD");
        for ext in exts.split(';').filter(|e| !e.is_empty()) {
            let ext_trimmed = ext.trim_start_matches('.');
            let with_ext = path.with_extension(ext_trimmed);
            if is_executable_file(&with_ext) {
                return Some(with_ext);
            }
        }
    }
    None
}

/// Lookup a command on the process `PATH`.
pub fn which(name: &str) -> Option<PathBuf> {
    let path_var = env::var("PATH").ok();
    let pathext = env::var("PATHEXT").ok();
    which_in_path(name, path_var.as_deref(), pathext.as_deref())
}

/// Resolve a CLI binary that may live off the process `PATH`.
///
/// Checks an optional `env_var` override first, then `PATH`, then global install
/// fallback directories (matching `omnigent/_platform.py::resolve_cli_binary`).
pub fn resolve_cli_binary(name: &str, env_var: Option<&str>) -> Option<PathBuf> {
    let override_val = env_var.and_then(|var| env::var(var).ok());
    let fallback_dirs = cli_fallback_dirs();
    resolve_cli_binary_with(name, override_val.as_deref(), which, &fallback_dirs)
}

/// Testable core for [`resolve_cli_binary`].
pub fn resolve_cli_binary_with<F>(
    name: &str,
    override_value: Option<&str>,
    mut which_fn: F,
    fallback_dirs: &[PathBuf],
) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<PathBuf>,
{
    if let Some(raw_override) = override_value {
        let trimmed = raw_override.trim();
        if !trimmed.is_empty() {
            if let Some(resolved) = which_fn(trimmed) {
                return Some(resolved);
            }
            let override_path = Path::new(trimmed);
            if is_executable_file(override_path) {
                return Some(override_path.to_path_buf());
            }
        }
    }
    if let Some(on_path) = which_fn(name) {
        return Some(on_path);
    }
    for dir in fallback_dirs {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Follow a Git symlink stub that a no-symlink Windows checkout left as a text file.
///
/// No-op off Windows.
pub fn resolve_repo_symlink(path: &Path) -> PathBuf {
    resolve_repo_symlink_with_platform(path, is_windows())
}

/// Testable core for [`resolve_repo_symlink`].
pub fn resolve_repo_symlink_with_platform(path: &Path, windows_mode: bool) -> PathBuf {
    if !windows_mode {
        return path.to_path_buf();
    }
    let Ok(meta) = fs::metadata(path) else {
        return path.to_path_buf();
    };
    if !meta.is_file() || meta.len() > 4096 {
        return path.to_path_buf();
    }
    let Ok(body) = fs::read_to_string(path) else {
        return path.to_path_buf();
    };
    let target = body.trim();
    if target.is_empty() || target.contains('\n') {
        return path.to_path_buf();
    }
    let Some(parent) = path.parent() else {
        return path.to_path_buf();
    };
    let candidate = parent.join(target);
    if candidate.exists() {
        fs::canonicalize(&candidate).unwrap_or(candidate)
    } else {
        path.to_path_buf()
    }
}

/// Build the argv to run `command` through the host's default shell.
pub fn default_shell_argv(command: &str) -> Vec<String> {
    if is_windows() {
        let comspec = env::var("COMSPEC")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "cmd.exe".to_string());
        return vec![comspec, "/c".to_string(), command.to_string()];
    }
    if let Some(bash) = which("bash") {
        return vec![
            bash.to_string_lossy().into_owned(),
            "--noprofile".to_string(),
            "--norc".to_string(),
            "-c".to_string(),
            command.to_string(),
        ];
    }
    let sh = which("sh")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/bin/sh".to_string());
    vec![sh, "-c".to_string(), command.to_string()]
}

/// Return supported interactive shell basenames in input order, without duplicates.
pub fn normalize_interactive_shells(shells: &[&str]) -> Vec<String> {
    let mut normalized = Vec::new();
    for &shell in shells {
        if KNOWN_INTERACTIVE_SHELLS.contains(&shell)
            && !normalized.iter().any(|existing: &String| existing == shell)
        {
            normalized.push(shell.to_string());
        }
    }
    normalized
}

fn resolve_interactive_shell(name: &str) -> Option<PathBuf> {
    if !KNOWN_INTERACTIVE_SHELLS.contains(&name)
        || Path::new(name).file_name().and_then(|n| n.to_str()) != Some(name)
    {
        return None;
    }
    if let Ok(login_shell) = env::var("SHELL") {
        let trimmed = login_shell.trim();
        let login_path = Path::new(trimmed);
        if login_path.is_absolute()
            && login_path.file_name().and_then(|n| n.to_str()) == Some(name)
            && is_executable_file(login_path)
        {
            return Some(login_path.to_path_buf());
        }
    }
    if let Some(on_path) = which(name) {
        return Some(on_path);
    }
    for dir in INTERACTIVE_SHELL_DIRS {
        let candidate = Path::new(dir).join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Basename of the user's login shell for an interactive terminal.
pub fn default_interactive_shell() -> String {
    if is_windows() {
        return "bash".to_string();
    }
    if let Ok(shell) = env::var("SHELL") {
        let trimmed = shell.trim();
        let shell_path = Path::new(trimmed);
        if let Some(name) = shell_path.file_name().and_then(|n| n.to_str())
            && KNOWN_INTERACTIVE_SHELLS.contains(&name)
        {
            if shell_path.is_absolute() && is_executable_file(shell_path) {
                return name.to_string();
            }
            if resolve_interactive_shell(name).is_some() {
                return name.to_string();
            }
        }
    }
    "bash".to_string()
}

/// Ordered, deduped shell basenames to offer for a new interactive terminal.
pub fn installed_interactive_shells() -> Vec<String> {
    let mut ordered = vec![default_interactive_shell()];
    if is_windows() {
        return ordered;
    }
    for &name in OFFERED_INTERACTIVE_SHELLS {
        if !ordered.iter().any(|existing| existing == name)
            && resolve_interactive_shell(name).is_some()
        {
            ordered.push(name.to_string());
        }
    }
    ordered
}

/// A stable, filesystem-safe token identifying the current OS user.
pub fn stable_user_id() -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::metadata("/proc/self") {
            return meta.uid().to_string();
        }
        if let Some(home) = home_dir()
            && let Ok(meta) = fs::metadata(home)
        {
            return meta.uid().to_string();
        }
    }
    let name = env::var("USERNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("USER").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "user".to_string());
    stable_user_id_from_name(&name)
}

/// Derive a 12-hex-char SHA-256 digest from a login name (used on Windows).
pub fn stable_user_id_from_name(name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let encoded = hex::encode(digest);
    encoded[..12].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let dir = env::temp_dir().join(format!("rh-core-platform-{label}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn node_version_parses_numeric_tuples() {
        assert!(parse_node_version("v20.11.1") > parse_node_version("v9.9.0"));
        assert!(parse_node_version("v10.0.0") > parse_node_version("v9.99.99"));
        assert!(parse_node_version("weird").is_empty());
    }

    #[test]
    fn windows_passthrough_contains_systemroot_and_userprofile() {
        assert!(WINDOWS_ENV_PASSTHROUGH.contains(&"SYSTEMROOT"));
        assert!(WINDOWS_ENV_PASSTHROUGH.contains(&"USERPROFILE"));
        assert_eq!(WINDOWS_ENV_PASSTHROUGH.len(), 15);
    }

    #[test]
    fn resolve_cli_binary_prefers_override_then_path_then_fallback() {
        let dir = make_temp_dir("resolve-cli");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("create bin dir");
        let fallback_bin = bin_dir.join("codex");
        fs::write(&fallback_bin, "#!/bin/sh\n").expect("write dummy bin");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&fallback_bin).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&fallback_bin, perms).unwrap();
        }

        // Override path wins when executable.
        let override_bin = dir.join("custom-codex");
        fs::write(&override_bin, "#!/bin/sh\n").expect("write override bin");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&override_bin).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&override_bin, perms).unwrap();
        }

        let resolved = resolve_cli_binary_with(
            "codex",
            Some(override_bin.to_str().unwrap()),
            |_| None,
            std::slice::from_ref(&bin_dir),
        );
        assert_eq!(resolved.as_deref(), Some(override_bin.as_path()));

        // Falls back to fallback dir when not on PATH.
        let resolved_fallback =
            resolve_cli_binary_with("codex", None, |_| None, std::slice::from_ref(&bin_dir));
        assert_eq!(resolved_fallback.as_deref(), Some(fallback_bin.as_path()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_repo_symlink_dereferences_git_stub_on_windows() {
        let dir = make_temp_dir("repo-symlink");
        let target_dir = dir.join("examples").join("polly");
        fs::create_dir_all(&target_dir).expect("create target");
        let resources_dir = dir.join("omnigent").join("resources").join("examples");
        fs::create_dir_all(&resources_dir).expect("create resources");
        let stub = resources_dir.join("polly");
        fs::write(&stub, "../../../examples/polly\n").expect("write stub");

        let resolved_win = resolve_repo_symlink_with_platform(&stub, true);
        assert_eq!(resolved_win, fs::canonicalize(&target_dir).unwrap());

        let unchanged_posix = resolve_repo_symlink_with_platform(&stub, false);
        assert_eq!(unchanged_posix, stub);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wsl_detection_checks_kernel_identity() {
        assert!(is_wsl_kernel_identity(
            "Linux version 5.15.153.1-microsoft-standard-WSL2"
        ));
        assert!(!is_wsl_kernel_identity("Linux version 6.8.0-generic"));
    }

    #[test]
    fn normalize_shells_preserves_order_and_dedupes() {
        assert_eq!(
            normalize_interactive_shells(&["zsh", "unknown", "bash", "zsh", "fish"]),
            vec!["zsh", "bash", "fish"]
        );
    }

    #[test]
    fn stable_user_id_is_deterministic_and_safe() {
        let id = stable_user_id();
        assert!(!id.is_empty());
        assert!(!id.contains('/'));
        assert!(!id.contains('\\'));
        assert_eq!(
            stable_user_id_from_name("alice"),
            stable_user_id_from_name("alice")
        );
        assert_eq!(stable_user_id_from_name("alice").len(), 12);
    }
}

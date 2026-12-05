//! Cross-platform child process-tree spawning and deterministic teardown.
//!
//! Mirrors `omnigent/inner/_proc.py` and `omnigent/inner/_subprocess_lifecycle.py`,
//! plus Windows Job Object containment from `omnigent/inner/windows_jobobject_sandbox.py`.

use std::collections::BTreeMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use thiserror::Error;
use tracing::debug;
#[cfg(windows)]
use tracing::warn;

#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};

const DEFAULT_MALLOC_ARENA_MAX: &str = "2";
const DEFAULT_MALLOC_TRIM_THRESHOLD: &str = "134217728"; // 128 MiB
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Errors produced by process-tree management operations.
#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("failed to spawn process {program}: {source}")]
    SpawnFailed {
        program: String,
        #[source]
        source: io::Error,
    },

    #[error("process execution timed out after {timeout:?}")]
    TimedOut {
        timeout: Duration,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },

    #[error("failed to wait on process: {0}")]
    WaitFailed(#[source] io::Error),

    #[error("failed to terminate process tree: {0}")]
    TerminateFailed(#[source] io::Error),

    #[error("Windows Job Object failure during {stage}: {source}")]
    JobObjectFailed {
        stage: &'static str,
        #[source]
        source: io::Error,
    },
}

/// Resource and containment options for spawning an isolated process tree.
#[derive(Debug, Clone, Default)]
pub struct ProcessSpawnOptions {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub clear_env: bool,
    pub kill_on_drop: bool,
    /// Optional per-job memory limit in bytes (enforced on Windows Job Objects).
    pub job_memory_limit_bytes: Option<usize>,
    /// Optional per-process memory limit in bytes (enforced on Windows Job Objects).
    pub process_memory_limit_bytes: Option<usize>,
    /// Optional active process count cap (enforced on Windows Job Objects).
    pub active_process_limit: Option<u32>,
    /// Require Job Object assignment to succeed on Windows rather than degrading.
    pub require_job_object: bool,
    /// Hide console window on Windows (`CREATE_NO_WINDOW`).
    pub create_no_window: bool,
}

impl ProcessSpawnOptions {
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
            kill_on_drop: true,
            ..Self::default()
        }
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn envs<I, K, V>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in vars {
            self.env.insert(k.into(), v.into());
        }
        self
    }

    pub fn kill_on_drop(mut self, enabled: bool) -> Self {
        self.kill_on_drop = enabled;
        self
    }
}

/// Outcome of a `terminate_tree` or `kill_tree` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeSignalOutcome {
    /// Process tree was already exited/reaped.
    AlreadyExited,
    /// Graceful termination succeeded within the grace window.
    GracefulExit,
    /// Process tree required forced kill (SIGKILL / TerminateJobObject).
    ForcedKill,
}

/// Result returned by [`run_isolated`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedOutput {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl IsolatedOutput {
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

/// Return glibc allocator tuning variables for spawned Linux children.
///
/// Mirrors `omnigent/inner/_proc.py::malloc_tuning_env`. Returns an empty map
/// off Linux. Honors `OMNIGENT_RUNNER_MALLOC_ARENA_MAX` (`"0"` disables the cap)
/// and `OMNIGENT_RUNNER_MALLOC_TRIM_THRESHOLD`.
pub fn malloc_tuning_env() -> BTreeMap<String, String> {
    malloc_tuning_env_with(|key| env::var(key).ok())
}

/// Testable core for [`malloc_tuning_env`].
pub fn malloc_tuning_env_with<F>(env_lookup: F) -> BTreeMap<String, String>
where
    F: Fn(&str) -> Option<String>,
{
    if !cfg!(target_os = "linux") {
        return BTreeMap::new();
    }
    let mut out = BTreeMap::new();
    let arena_max = env_lookup("OMNIGENT_RUNNER_MALLOC_ARENA_MAX")
        .unwrap_or_else(|| DEFAULT_MALLOC_ARENA_MAX.to_string());
    let arena_trimmed = arena_max.trim();
    if !arena_trimmed.is_empty() && arena_trimmed != "0" {
        out.insert("MALLOC_ARENA_MAX".to_string(), arena_trimmed.to_string());
    }
    let trim = env_lookup("OMNIGENT_RUNNER_MALLOC_TRIM_THRESHOLD")
        .unwrap_or_else(|| DEFAULT_MALLOC_TRIM_THRESHOLD.to_string());
    let trim_trimmed = trim.trim();
    if !trim_trimmed.is_empty() {
        out.insert(
            "MALLOC_TRIM_THRESHOLD_".to_string(),
            trim_trimmed.to_string(),
        );
    }
    out
}

/// Return whether `pid` names a live, non-zombie OS process.
pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        unix_impl::process_alive(pid)
    }
    #[cfg(windows)]
    {
        windows_impl::process_alive(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Cross-platform RAII guard owning an isolated child process tree.
///
/// - On Unix: spawns the child in its own session (`setsid` so `pid == pgid`),
///   tears down the full process group via `SIGTERM -> grace -> SIGKILL`, and
///   refuses to signal `pgid <= 1` or our own process group.
/// - On Windows: creates a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
///   spawns the child with `CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP`,
///   assigns it to the Job Object, and calls `ResumeThread` so no descendant
///   can escape containment during startup.
#[derive(Debug)]
pub struct ProcessTreeGuard {
    pid: u32,
    kill_on_drop: bool,
    reaped: bool,
    #[cfg(unix)]
    inner: unix_impl::UnixProcessTree,
    #[cfg(windows)]
    inner: windows_impl::WindowsProcessTree,
}

impl ProcessTreeGuard {
    /// Spawn a child process under process-tree isolation using `options`.
    pub fn spawn(options: &ProcessSpawnOptions) -> Result<Self, ProcessError> {
        #[cfg(unix)]
        {
            unix_impl::spawn_tree(options, false)
        }
        #[cfg(windows)]
        {
            windows_impl::spawn_tree(options, false)
        }
    }

    /// Spawn a child process with captured `stdout` and `stderr` pipes.
    pub fn spawn_piped(options: &ProcessSpawnOptions) -> Result<Self, ProcessError> {
        #[cfg(unix)]
        {
            unix_impl::spawn_tree(options, true)
        }
        #[cfg(windows)]
        {
            windows_impl::spawn_tree(options, true)
        }
    }

    /// Wrap an already-spawned [`std::process::Child`].
    ///
    /// Prefer [`ProcessTreeGuard::spawn`] so session/Job Object setup happens
    /// atomically before the child executes user code.
    pub fn from_child(child: Child, kill_on_drop: bool) -> Self {
        let pid = child.id();
        #[cfg(unix)]
        {
            Self {
                pid,
                kill_on_drop,
                reaped: false,
                inner: unix_impl::from_existing_child(child),
            }
        }
        #[cfg(windows)]
        {
            Self {
                pid,
                kill_on_drop,
                reaped: false,
                inner: windows_impl::from_existing_child(child),
            }
        }
    }

    /// OS process id of the tree leader.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Whether drop will automatically tear down the process tree.
    pub fn kill_on_drop(&self) -> bool {
        self.kill_on_drop
    }

    /// Disable or enable automatic teardown on drop.
    pub fn set_kill_on_drop(&mut self, enabled: bool) {
        self.kill_on_drop = enabled;
    }

    /// Owned POSIX process group id, if this guard owns a distinct group.
    #[cfg(unix)]
    pub fn owned_pgid(&self) -> Option<i32> {
        self.inner.owned_pgid
    }

    /// Whether a Windows Job Object handle is attached to this process tree.
    #[cfg(windows)]
    pub fn has_job_object(&self) -> bool {
        self.inner.has_job_object()
    }

    /// Take piped `stdout` reader if spawned with [`ProcessTreeGuard::spawn_piped`].
    pub fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.inner.take_stdout()
    }

    /// Take piped `stderr` reader if spawned with [`ProcessTreeGuard::spawn_piped`].
    pub fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        self.inner.take_stderr()
    }

    /// Non-blocking check for leader exit.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, ProcessError> {
        if self.reaped {
            return Ok(None);
        }
        let status = self.inner.try_wait().map_err(ProcessError::WaitFailed)?;
        if status.is_some() {
            self.reaped = true;
        }
        Ok(status)
    }

    /// Block until the leader exits and reap it.
    pub fn wait(&mut self) -> Result<ExitStatus, ProcessError> {
        let status = self.inner.wait().map_err(ProcessError::WaitFailed)?;
        self.reaped = true;
        Ok(status)
    }

    /// Gracefully stop the process tree, escalating to a forced kill after `grace`.
    pub fn terminate_tree(&mut self, grace: Duration) -> Result<TreeSignalOutcome, ProcessError> {
        let outcome = self.inner.terminate_tree(grace, self.reaped)?;
        if matches!(
            outcome,
            TreeSignalOutcome::GracefulExit | TreeSignalOutcome::ForcedKill
        ) {
            self.reaped = true;
        }
        Ok(outcome)
    }

    /// Forcibly kill the process tree and reap the leader.
    pub fn kill_tree(&mut self) -> Result<TreeSignalOutcome, ProcessError> {
        let outcome = self.inner.kill_tree(self.reaped)?;
        self.reaped = true;
        Ok(outcome)
    }
}

impl Drop for ProcessTreeGuard {
    fn drop(&mut self) {
        if self.kill_on_drop
            && !self.reaped
            && let Err(err) = self.kill_tree()
        {
            debug!(pid = self.pid, error = %err, "ProcessTreeGuard drop kill_tree failed");
        }
    }
}

/// Gracefully stop `guard` and all of its descendants, escalating to forced kill after `grace`.
pub fn terminate_tree(
    guard: &mut ProcessTreeGuard,
    grace: Duration,
) -> Result<TreeSignalOutcome, ProcessError> {
    guard.terminate_tree(grace)
}

/// Forcibly kill `guard` and all of its descendants.
pub fn kill_tree(guard: &mut ProcessTreeGuard) -> Result<TreeSignalOutcome, ProcessError> {
    guard.kill_tree()
}

/// Run a command in an isolated process tree, killing the entire tree on timeout.
pub fn run_isolated(
    options: &ProcessSpawnOptions,
    timeout: Option<Duration>,
) -> Result<IsolatedOutput, ProcessError> {
    let mut guard = ProcessTreeGuard::spawn_piped(options)?;

    let stdout_handle = guard.take_stdout().map(|mut reader| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = reader.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = guard.take_stderr().map(|mut reader| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = reader.read_to_end(&mut buf);
            buf
        })
    });

    let start = Instant::now();
    let status = loop {
        if let Some(status) = guard.try_wait()? {
            break status;
        }
        if let Some(limit) = timeout
            && start.elapsed() >= limit
        {
            let _ = guard.kill_tree();
            let stdout = stdout_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            let stderr = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            return Err(ProcessError::TimedOut {
                timeout: limit,
                stdout,
                stderr,
            });
        }
        std::thread::sleep(POLL_INTERVAL);
    };

    // Ensure any surviving descendants in the process group / job are also terminated.
    let _ = guard.kill_tree();

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    #[cfg(unix)]
    let signal = status.signal();
    #[cfg(not(unix))]
    let signal = None;

    Ok(IsolatedOutput {
        exit_code: status.code(),
        signal,
        stdout,
        stderr,
    })
}

/// Build a properly quoted UTF-16 Windows command line for `CreateProcessW`.
///
/// Implements Microsoft C/C++ command-line argument escaping rules so paths and
/// arguments with spaces or quotes round-trip cleanly.
pub fn build_windows_command_line(program: &OsStr, args: &[OsString]) -> Vec<u16> {
    let mut cmd = String::new();
    append_windows_quoted(&mut cmd, &program.to_string_lossy());
    for arg in args {
        cmd.push(' ');
        append_windows_quoted(&mut cmd, &arg.to_string_lossy());
    }
    let mut wide: Vec<u16> = cmd.encode_utf16().collect();
    wide.push(0);
    wide
}

fn append_windows_quoted(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty() || arg.bytes().any(|b| b == b' ' || b == b'\t' || b == b'"');
    if !needs_quotes {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

#[cfg(unix)]
mod unix_impl {
    use super::*;

    #[derive(Debug)]
    pub(super) struct UnixProcessTree {
        pub(super) child: Child,
        pub(super) owned_pgid: Option<i32>,
    }

    impl UnixProcessTree {
        pub(super) fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
            self.child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>)
        }

        pub(super) fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
            self.child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>)
        }

        pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            self.child.try_wait()
        }

        pub(super) fn wait(&mut self) -> io::Result<ExitStatus> {
            self.child.wait()
        }

        pub(super) fn terminate_tree(
            &mut self,
            grace: Duration,
            already_reaped: bool,
        ) -> Result<TreeSignalOutcome, ProcessError> {
            let leader_alive = !already_reaped
                && self
                    .child
                    .try_wait()
                    .map_err(ProcessError::WaitFailed)?
                    .is_none();

            if !leader_alive && self.owned_pgid.is_none() {
                return Ok(TreeSignalOutcome::AlreadyExited);
            }

            if !send_group_signal(self.owned_pgid, libc::SIGTERM) && leader_alive {
                let _ = send_pid_signal(self.child.id(), libc::SIGTERM);
            }

            if !grace.is_zero() {
                let deadline = Instant::now() + grace;
                loop {
                    if !already_reaped {
                        if let Some(_status) =
                            self.child.try_wait().map_err(ProcessError::WaitFailed)?
                        {
                            // Leader exited gracefully; send final SIGKILL sweep to any detached
                            // descendants still inside the owned process group.
                            let _ = send_group_signal(self.owned_pgid, libc::SIGKILL);
                            self.owned_pgid = None;
                            return Ok(TreeSignalOutcome::GracefulExit);
                        }
                    } else if let Some(pgid) = self.owned_pgid
                        && !pgid_has_members(pgid)
                    {
                        self.owned_pgid = None;
                        return Ok(TreeSignalOutcome::GracefulExit);
                    }

                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
            }

            if !already_reaped
                && self
                    .child
                    .try_wait()
                    .map_err(ProcessError::WaitFailed)?
                    .is_some()
            {
                let _ = send_group_signal(self.owned_pgid, libc::SIGKILL);
                self.owned_pgid = None;
                return Ok(TreeSignalOutcome::GracefulExit);
            }

            self.kill_tree(already_reaped)?;
            Ok(TreeSignalOutcome::ForcedKill)
        }

        pub(super) fn kill_tree(
            &mut self,
            already_reaped: bool,
        ) -> Result<TreeSignalOutcome, ProcessError> {
            let leader_alive = if already_reaped {
                false
            } else {
                self.child
                    .try_wait()
                    .map_err(ProcessError::WaitFailed)?
                    .is_none()
            };

            if !leader_alive && self.owned_pgid.is_none() {
                return Ok(TreeSignalOutcome::AlreadyExited);
            }

            let group_signaled = send_group_signal(self.owned_pgid.take(), libc::SIGKILL);
            if leader_alive {
                if !group_signaled {
                    let _ = self.child.kill();
                }
                let _ = self.child.wait();
                Ok(TreeSignalOutcome::ForcedKill)
            } else {
                Ok(if group_signaled {
                    TreeSignalOutcome::ForcedKill
                } else {
                    TreeSignalOutcome::AlreadyExited
                })
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn spawn_tree(
        options: &ProcessSpawnOptions,
        piped: bool,
    ) -> Result<ProcessTreeGuard, ProcessError> {
        let mut cmd = Command::new(&options.program);
        cmd.args(&options.args);
        if let Some(cwd) = &options.cwd {
            cmd.current_dir(cwd);
        }
        if options.clear_env {
            cmd.env_clear();
        }
        if !options.env.is_empty() {
            cmd.envs(&options.env);
        }
        if let Some(cwd) = &options.cwd
            && !options.env.contains_key("PWD")
        {
            cmd.env("PWD", cwd);
        }
        if piped {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }

        // SAFETY: `setsid()` is async-signal-safe and places the spawned child into
        // its own session and process group (`pid == pgid`), matching `start_new_session=True`.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd.spawn().map_err(|source| ProcessError::SpawnFailed {
            program: options.program.to_string_lossy().into_owned(),
            source,
        })?;
        let pid = child.id();
        let owned_pgid = verify_owned_pgid(pid);

        Ok(ProcessTreeGuard {
            pid,
            kill_on_drop: options.kill_on_drop,
            reaped: false,
            inner: UnixProcessTree { child, owned_pgid },
        })
    }

    pub(super) fn from_existing_child(child: Child) -> UnixProcessTree {
        let owned_pgid = verify_owned_pgid(child.id());
        UnixProcessTree { child, owned_pgid }
    }

    #[allow(unsafe_code)]
    fn verify_owned_pgid(pid: u32) -> Option<i32> {
        if pid <= 1 || pid > i32::MAX as u32 {
            return None;
        }
        let pid_i32 = pid as libc::pid_t;
        // SAFETY: `getpgid` is a read-only syscall on valid positive PIDs.
        unsafe {
            let child_pgid = libc::getpgid(pid_i32);
            let self_pgid = libc::getpgid(0);
            if child_pgid > 1 && child_pgid == pid_i32 && child_pgid != self_pgid {
                Some(child_pgid)
            } else {
                None
            }
        }
    }

    #[allow(unsafe_code)]
    fn send_group_signal(owned_pgid: Option<i32>, sig: libc::c_int) -> bool {
        let Some(pgid) = owned_pgid else {
            return false;
        };
        if pgid <= 1 {
            return false;
        }
        // SAFETY: Never signal `pgid <= 1` or our own process group (`getpgid(0)`).
        unsafe {
            let self_pgid = libc::getpgid(0);
            if pgid == self_pgid {
                return false;
            }
            libc::killpg(pgid, sig) == 0
        }
    }

    #[allow(unsafe_code)]
    fn send_pid_signal(pid: u32, sig: libc::c_int) -> bool {
        if pid <= 1 || pid > i32::MAX as u32 {
            return false;
        }
        // SAFETY: Validated positive PID > 1.
        unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
    }

    #[allow(unsafe_code)]
    fn pgid_has_members(pgid: i32) -> bool {
        if pgid <= 1 {
            return false;
        }
        // SAFETY: Signal 0 only probes process group existence.
        unsafe { libc::killpg(pgid, 0) == 0 || last_errno() == libc::EPERM }
    }

    #[allow(unsafe_code)]
    pub(super) fn process_alive(pid: u32) -> bool {
        if pid == 0 || pid > i32::MAX as u32 {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                && let Some(rparen) = stat.rfind(')')
            {
                let rest = stat[rparen + 1..].trim_start();
                if let Some(state) = rest.chars().next()
                    && state == 'Z'
                {
                    return false;
                }
            }
        }
        // SAFETY: `kill(pid, 0)` probes process existence without sending a signal.
        unsafe {
            if libc::kill(pid as libc::pid_t, 0) == 0 {
                true
            } else {
                last_errno() == libc::EPERM
            }
        }
    }

    fn last_errno() -> i32 {
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or_default()
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::ExitStatusExt;
    use std::ptr::null;

    use windows_sys::Win32::Foundation::{
        CloseHandle, FALSE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
        CreateProcessW, GetExitCodeProcess, INFINITE, OpenProcess, PROCESS_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, ResumeThread, STARTUPINFOW, TerminateProcess,
        WaitForSingleObject,
    };

    const STILL_ACTIVE_CODE: u32 = 259;

    #[derive(Debug)]
    struct OwnedWinHandle(HANDLE);

    // SAFETY: Win32 kernel handles for jobs and processes are thread-safe to transfer and close.
    #[allow(unsafe_code)]
    unsafe impl Send for OwnedWinHandle {}
    // SAFETY: Win32 kernel handles can be queried/closed synchronously under `&mut` or `&`.
    #[allow(unsafe_code)]
    unsafe impl Sync for OwnedWinHandle {}

    impl Drop for OwnedWinHandle {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned Win32 HANDLE.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub(super) struct WindowsProcessTree {
        child: Option<Child>,
        process_handle: Option<OwnedWinHandle>,
        job_handle: Option<OwnedWinHandle>,
        stdout_pipe: Option<Box<dyn Read + Send>>,
        stderr_pipe: Option<Box<dyn Read + Send>>,
        cached_exit: Option<ExitStatus>,
    }

    impl std::fmt::Debug for WindowsProcessTree {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WindowsProcessTree")
                .field("has_child", &self.child.is_some())
                .field("has_process_handle", &self.process_handle.is_some())
                .field("has_job_handle", &self.job_handle.is_some())
                .field("has_stdout_pipe", &self.stdout_pipe.is_some())
                .field("has_stderr_pipe", &self.stderr_pipe.is_some())
                .field("cached_exit", &self.cached_exit)
                .finish()
        }
    }

    impl WindowsProcessTree {
        pub(super) fn has_job_object(&self) -> bool {
            self.job_handle.is_some()
        }

        pub(super) fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
            if let Some(pipe) = self.stdout_pipe.take() {
                return Some(pipe);
            }
            self.child
                .as_mut()
                .and_then(|c| c.stdout.take())
                .map(|s| Box::new(s) as Box<dyn Read + Send>)
        }

        pub(super) fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
            if let Some(pipe) = self.stderr_pipe.take() {
                return Some(pipe);
            }
            self.child
                .as_mut()
                .and_then(|c| c.stderr.take())
                .map(|s| Box::new(s) as Box<dyn Read + Send>)
        }

        #[allow(unsafe_code)]
        pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            if let Some(status) = self.cached_exit {
                return Ok(Some(status));
            }
            if let Some(child) = &mut self.child {
                let res = child.try_wait()?;
                if res.is_some() {
                    self.cached_exit = res;
                }
                return Ok(res);
            }
            let Some(proc_handle) = &self.process_handle else {
                return Ok(None);
            };
            // SAFETY: Valid owned process handle queried with zero wait.
            unsafe {
                let wait = WaitForSingleObject(proc_handle.0, 0);
                if wait == WAIT_OBJECT_0 {
                    let mut code: u32 = 0;
                    if GetExitCodeProcess(proc_handle.0, &mut code) == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let status = ExitStatus::from_raw(code);
                    self.cached_exit = Some(status);
                    Ok(Some(status))
                } else {
                    Ok(None)
                }
            }
        }

        #[allow(unsafe_code)]
        pub(super) fn wait(&mut self) -> io::Result<ExitStatus> {
            if let Some(status) = self.cached_exit {
                return Ok(status);
            }
            if let Some(child) = &mut self.child {
                let status = child.wait()?;
                self.cached_exit = Some(status);
                return Ok(status);
            }
            let Some(proc_handle) = &self.process_handle else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing Windows process handle",
                ));
            };
            // SAFETY: Valid owned process handle waited with INFINITE.
            unsafe {
                let wait = WaitForSingleObject(proc_handle.0, INFINITE);
                if wait != WAIT_OBJECT_0 {
                    return Err(io::Error::last_os_error());
                }
                let mut code: u32 = 0;
                if GetExitCodeProcess(proc_handle.0, &mut code) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let status = ExitStatus::from_raw(code);
                self.cached_exit = Some(status);
                Ok(status)
            }
        }

        pub(super) fn terminate_tree(
            &mut self,
            grace: Duration,
            already_reaped: bool,
        ) -> Result<TreeSignalOutcome, ProcessError> {
            if already_reaped && self.job_handle.is_none() {
                return Ok(TreeSignalOutcome::AlreadyExited);
            }
            if !already_reaped && self.try_wait().map_err(ProcessError::WaitFailed)?.is_some() {
                self.job_handle.take();
                return Ok(TreeSignalOutcome::AlreadyExited);
            }

            if !grace.is_zero() {
                let deadline = Instant::now() + grace;
                while Instant::now() < deadline {
                    if self.try_wait().map_err(ProcessError::WaitFailed)?.is_some() {
                        self.job_handle.take();
                        return Ok(TreeSignalOutcome::GracefulExit);
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
            }

            self.kill_tree(already_reaped)
        }

        #[allow(unsafe_code)]
        pub(super) fn kill_tree(
            &mut self,
            already_reaped: bool,
        ) -> Result<TreeSignalOutcome, ProcessError> {
            if already_reaped && self.job_handle.is_none() {
                return Ok(TreeSignalOutcome::AlreadyExited);
            }
            if let Some(job) = self.job_handle.take() {
                // SAFETY: `job.0` is an owned Job Object handle; terminating it kills all members.
                unsafe {
                    if TerminateJobObject(job.0, 1) == 0 {
                        let err = io::Error::last_os_error();
                        debug!(error = %err, "TerminateJobObject returned error; falling back to TerminateProcess");
                    }
                }
                drop(job);
            }
            if !already_reaped {
                if let Some(child) = &mut self.child {
                    let _ = child.kill();
                    let _ = child.wait();
                } else if let Some(proc_handle) = &self.process_handle {
                    // SAFETY: `proc_handle.0` is an owned process handle.
                    unsafe {
                        let _ = TerminateProcess(proc_handle.0, 1);
                        let _ = WaitForSingleObject(proc_handle.0, 2000);
                    }
                }
            }
            Ok(TreeSignalOutcome::ForcedKill)
        }
    }

    #[allow(unsafe_code)]
    fn create_configured_job(
        options: &ProcessSpawnOptions,
    ) -> Result<OwnedWinHandle, ProcessError> {
        // SAFETY: Anonymous Job Object creation and extended limit setup.
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err(ProcessError::JobObjectFailed {
                    stage: "CreateJobObjectW",
                    source: io::Error::last_os_error(),
                });
            }
            let owned = OwnedWinHandle(job);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(job_mem) = options.job_memory_limit_bytes {
                flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                info.JobMemoryLimit = job_mem;
            }
            if let Some(proc_mem) = options.process_memory_limit_bytes {
                flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                info.ProcessMemoryLimit = proc_mem;
            }
            if let Some(active) = options.active_process_limit {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = active;
            }
            info.BasicLimitInformation.LimitFlags = flags;
            let ok = SetInformationJobObject(
                owned.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<c_void>(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                return Err(ProcessError::JobObjectFailed {
                    stage: "SetInformationJobObject",
                    source: io::Error::last_os_error(),
                });
            }
            Ok(owned)
        }
    }

    fn build_environment_block(options: &ProcessSpawnOptions) -> Option<Vec<u16>> {
        if !options.clear_env && options.env.is_empty() {
            return None;
        }
        let mut merged = BTreeMap::<String, String>::new();
        if !options.clear_env {
            for (k, v) in env::vars() {
                merged.insert(k, v);
            }
        }
        for (k, v) in &options.env {
            merged.insert(k.clone(), v.clone());
        }
        let mut block = Vec::new();
        for (k, v) in merged {
            block.extend(format!("{k}={v}").encode_utf16());
            block.push(0);
        }
        block.push(0);
        Some(block)
    }

    #[allow(unsafe_code)]
    pub(super) fn spawn_tree(
        options: &ProcessSpawnOptions,
        piped: bool,
    ) -> Result<ProcessTreeGuard, ProcessError> {
        let job_handle = match create_configured_job(options) {
            Ok(job) => Some(job),
            Err(err) if !options.require_job_object => {
                warn!(error = %err, "Windows Job Object setup failed; continuing without Job containment");
                None
            }
            Err(err) => return Err(err),
        };

        if piped {
            return spawn_piped_fallback(options, job_handle);
        }

        let mut cmdline = build_windows_command_line(&options.program, &options.args);
        let cwd_wide: Option<Vec<u16>> = options.cwd.as_ref().map(|p| {
            p.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        });
        let env_block = build_environment_block(options);

        let mut creation_flags = CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP;
        if options.create_no_window {
            creation_flags |= CREATE_NO_WINDOW;
        }
        if env_block.is_some() {
            creation_flags |= CREATE_UNICODE_ENVIRONMENT;
        }

        // SAFETY: `CreateProcessW` with `CREATE_SUSPENDED` -> `AssignProcessToJobObject` -> `ResumeThread`.
        unsafe {
            let mut startup: STARTUPINFOW = std::mem::zeroed();
            startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut proc_info: PROCESS_INFORMATION = std::mem::zeroed();

            let ok = CreateProcessW(
                null(),
                cmdline.as_mut_ptr(),
                null::<SECURITY_ATTRIBUTES>(),
                null::<SECURITY_ATTRIBUTES>(),
                FALSE,
                creation_flags,
                env_block
                    .as_ref()
                    .map_or(null(), |b| b.as_ptr().cast::<c_void>()),
                cwd_wide.as_ref().map_or(null(), |c| c.as_ptr()),
                &raw const startup,
                &raw mut proc_info,
            );
            if ok == 0 {
                return Err(ProcessError::SpawnFailed {
                    program: options.program.to_string_lossy().into_owned(),
                    source: io::Error::last_os_error(),
                });
            }

            let proc_owned = OwnedWinHandle(proc_info.hProcess);
            let thread_owned = OwnedWinHandle(proc_info.hThread);
            let pid = proc_info.dwProcessId;

            let attached_job = if let Some(job) = job_handle {
                if AssignProcessToJobObject(job.0, proc_owned.0) == 0 {
                    let err = io::Error::last_os_error();
                    if options.require_job_object {
                        let _ = TerminateProcess(proc_owned.0, 1);
                        return Err(ProcessError::JobObjectFailed {
                            stage: "AssignProcessToJobObject",
                            source: err,
                        });
                    }
                    warn!(pid, error = %err, "AssignProcessToJobObject failed; process may already reside in a non-nestable job");
                    None
                } else {
                    Some(job)
                }
            } else {
                None
            };

            if ResumeThread(thread_owned.0) == u32::MAX {
                let err = io::Error::last_os_error();
                let _ = TerminateProcess(proc_owned.0, 1);
                return Err(ProcessError::SpawnFailed {
                    program: options.program.to_string_lossy().into_owned(),
                    source: err,
                });
            }
            drop(thread_owned);

            Ok(ProcessTreeGuard {
                pid,
                kill_on_drop: options.kill_on_drop,
                reaped: false,
                inner: WindowsProcessTree {
                    child: None,
                    process_handle: Some(proc_owned),
                    job_handle: attached_job,
                    stdout_pipe: None,
                    stderr_pipe: None,
                    cached_exit: None,
                },
            })
        }
    }

    #[allow(unsafe_code)]
    fn spawn_piped_fallback(
        options: &ProcessSpawnOptions,
        job_handle: Option<OwnedWinHandle>,
    ) -> Result<ProcessTreeGuard, ProcessError> {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(&options.program);
        cmd.args(&options.args);
        if let Some(cwd) = &options.cwd {
            cmd.current_dir(cwd);
        }
        if options.clear_env {
            cmd.env_clear();
        }
        if !options.env.is_empty() {
            cmd.envs(&options.env);
        }
        if let Some(cwd) = &options.cwd
            && !options.env.contains_key("PWD")
        {
            cmd.env("PWD", cwd);
        }
        let mut flags = CREATE_NEW_PROCESS_GROUP;
        if options.create_no_window {
            flags |= CREATE_NO_WINDOW;
        }
        cmd.creation_flags(flags);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn().map_err(|source| ProcessError::SpawnFailed {
            program: options.program.to_string_lossy().into_owned(),
            source,
        })?;
        let pid = child.id();
        let raw_proc = child.as_raw_handle() as HANDLE;

        let attached_job = if let Some(job) = job_handle {
            // SAFETY: `raw_proc` is the live `Child`'s Win32 process handle.
            unsafe {
                if AssignProcessToJobObject(job.0, raw_proc) == 0 {
                    let err = io::Error::last_os_error();
                    if options.require_job_object {
                        drop(child);
                        return Err(ProcessError::JobObjectFailed {
                            stage: "AssignProcessToJobObject",
                            source: err,
                        });
                    }
                    warn!(pid, error = %err, "AssignProcessToJobObject failed for piped child");
                    None
                } else {
                    Some(job)
                }
            }
        } else {
            None
        };

        Ok(ProcessTreeGuard {
            pid,
            kill_on_drop: options.kill_on_drop,
            reaped: false,
            inner: WindowsProcessTree {
                child: Some(child),
                process_handle: None,
                job_handle: attached_job,
                stdout_pipe: None,
                stderr_pipe: None,
                cached_exit: None,
            },
        })
    }

    pub(super) fn from_existing_child(child: Child) -> WindowsProcessTree {
        WindowsProcessTree {
            child: Some(child),
            process_handle: None,
            job_handle: None,
            stdout_pipe: None,
            stderr_pipe: None,
            cached_exit: None,
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn process_alive(pid: u32) -> bool {
        // SAFETY: Read-only query handle check.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if handle.is_null() {
                return false;
            }
            let _owned = OwnedWinHandle(handle);
            let mut code: u32 = 0;
            if GetExitCodeProcess(handle, &mut code) == 0 {
                return false;
            }
            code == STILL_ACTIVE_CODE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malloc_tuning_env_honors_platform_and_overrides() {
        let defaults = malloc_tuning_env_with(|_| None);
        if cfg!(target_os = "linux") {
            assert_eq!(
                defaults.get("MALLOC_ARENA_MAX").map(String::as_str),
                Some("2")
            );
            assert_eq!(
                defaults.get("MALLOC_TRIM_THRESHOLD_").map(String::as_str),
                Some("134217728")
            );
        } else {
            assert!(defaults.is_empty());
        }

        let disabled = malloc_tuning_env_with(|k| match k {
            "OMNIGENT_RUNNER_MALLOC_ARENA_MAX" => Some("0".to_string()),
            "OMNIGENT_RUNNER_MALLOC_TRIM_THRESHOLD" => Some("65536".to_string()),
            _ => None,
        });
        if cfg!(target_os = "linux") {
            assert!(!disabled.contains_key("MALLOC_ARENA_MAX"));
            assert_eq!(
                disabled.get("MALLOC_TRIM_THRESHOLD_").map(String::as_str),
                Some("65536")
            );
        }
    }

    #[test]
    fn windows_command_line_quoting_handles_spaces_and_quotes() {
        let wide = build_windows_command_line(
            OsStr::new(r"C:\Program Files\tool.exe"),
            &[
                OsString::from("simple"),
                OsString::from("two words"),
                OsString::from(r#"say "hi""#),
                OsString::from(""),
            ],
        );
        let decoded = String::from_utf16(&wide[..wide.len() - 1]).expect("valid utf16");
        assert_eq!(
            decoded,
            r#""C:\Program Files\tool.exe" simple "two words" "say \"hi\"" """#
        );
    }

    #[test]
    fn process_alive_reports_self_alive_and_zero_dead() {
        assert!(!process_alive(0));
        assert!(process_alive(std::process::id()));
    }

    #[cfg(unix)]
    #[test]
    fn unix_process_tree_spawn_and_graceful_terminate_kills_descendants() {
        let opts = ProcessSpawnOptions::new("/bin/sh")
            .arg("-c")
            .arg("sleep 30 & wait");
        let mut guard = ProcessTreeGuard::spawn(&opts).expect("spawn sh");
        let pid = guard.pid();
        assert!(guard.owned_pgid().is_some());
        assert!(process_alive(pid));

        let outcome = terminate_tree(&mut guard, Duration::from_millis(300)).expect("terminate");
        assert!(matches!(
            outcome,
            TreeSignalOutcome::GracefulExit | TreeSignalOutcome::ForcedKill
        ));
        assert!(!process_alive(pid));
    }

    #[cfg(unix)]
    #[test]
    fn unix_run_isolated_kills_tree_on_timeout() {
        let opts = ProcessSpawnOptions::new("/bin/sh")
            .arg("-c")
            .arg("echo hello; sleep 30");
        let err =
            run_isolated(&opts, Some(Duration::from_millis(120))).expect_err("should timeout");
        assert!(matches!(err, ProcessError::TimedOut { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn unix_run_isolated_returns_output() {
        let opts = ProcessSpawnOptions::new("/bin/sh")
            .arg("-c")
            .arg("printf 'ok-stdout'; printf 'ok-stderr' >&2");
        let out = run_isolated(&opts, Some(Duration::from_secs(5))).expect("run ok");
        assert!(out.success());
        assert_eq!(out.stdout, b"ok-stdout");
        assert_eq!(out.stderr, b"ok-stderr");
    }

    #[cfg(unix)]
    #[test]
    fn unix_process_tree_guard_kills_child_on_drop() {
        let opts = ProcessSpawnOptions::new("/bin/sh")
            .arg("-c")
            .arg("sleep 30");
        let guard = ProcessTreeGuard::spawn(&opts).expect("spawn");
        let pid = guard.pid();
        assert!(process_alive(pid));
        drop(guard);
        assert!(!process_alive(pid));
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_object_spawn_and_teardown_kills_process_tree() {
        let mut opts =
            ProcessSpawnOptions::new("cmd.exe").args(["/c", "ping -n 30 127.0.0.1 >nul"]);
        opts.create_no_window = true;
        opts.require_job_object = true;
        let mut guard =
            ProcessTreeGuard::spawn(&opts).expect("spawn suspended + assign job + resume");
        assert!(guard.has_job_object());
        let pid = guard.pid();
        assert!(process_alive(pid));

        let outcome = kill_tree(&mut guard).expect("kill job tree");
        assert_eq!(outcome, TreeSignalOutcome::ForcedKill);
        assert!(!process_alive(pid));
    }
}

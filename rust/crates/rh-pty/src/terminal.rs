//! Thread-safe PTY terminal registry, scrollback ring buffer, broadcast stream,
//! idle pane reaper, and shell inspection helpers.
//!
//! Mirrors `omnigent/terminals/registry.py`, `omnigent/terminals/pane_reaper.py`,
//! `omnigent/terminals/shell_inspection.py`, `omnigent/terminals/control_bridge.py`,
//! and `omnigent/terminals/ws_common.py`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;
use tokio::sync::broadcast;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::egress::{EgressConfigError, EgressProxyConfig};

/// Default scrollback ring buffer byte capacity (1 MiB).
pub const DEFAULT_SCROLLBACK_BYTES: usize = 1024 * 1024;
/// Default scrollback history line limit matching `TerminalEnvSpec.scrollback`.
pub const DEFAULT_SCROLLBACK_LINES: u32 = 10_000;
/// Default broadcast channel capacity for attached WebSocket viewers.
pub const DEFAULT_BROADCAST_CAPACITY: usize = 256;
/// Maximum sanitized command name length reported by shell inspection.
pub const MAX_COMMAND_NAME_LENGTH: usize = 32;
/// Interactive WebSocket coalescing byte cap within the post-input echo window.
pub const INTERACTIVE_WS_COALESCE_MAX_BYTES: usize = 2048;
/// Bulk WebSocket coalescing byte cap outside the interactive echo window.
pub const WS_COALESCE_MAX_BYTES: usize = 64 * 1024;
/// Post-input echo window used by WebSocket frame coalescing.
pub const INTERACTIVE_ECHO_WINDOW: Duration = Duration::from_millis(750);
/// Pane output/input recency window considered busy by the idle reaper.
pub const PANE_OUTPUT_BUSY_WINDOW: Duration = Duration::from_secs(120);
/// Default idle timeout before an unused native pane is reaped (1 hour).
pub const DEFAULT_NATIVE_PANE_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

/// Interactive shells eligible for idle-close inspection.
pub const ELIGIBLE_SHELLS: &[&str] = &[
    "bash", "zsh", "sh", "dash", "ksh", "mksh", "fish", "tcsh", "csh",
];

/// Native-harness terminal names eligible for idle pane reaping (`"kimi"` is
/// deliberately excluded because it records no resumable session id).
pub const NATIVE_PANE_TERMINAL_NAMES: &[&str] = &[
    "claude",
    "codex",
    "cursor",
    "devin",
    "goose",
    "hermes",
    "kiro",
    "qwen",
    "pi",
    "antigravity",
    "opencode",
];

/// Application-level WebSocket close codes matching `omnigent/terminals/ws_common.py`.
pub const WS_CLOSE_WRONG_REPLICA: u16 = 4400;
pub const WS_CLOSE_TERMINAL_NOT_FOUND: u16 = 4404;
pub const WS_CLOSE_TERMINAL_DETACHED: u16 = 4405;
pub const WS_CLOSE_INTERNAL_ERROR: u16 = 4500;

/// Errors returned by PTY terminal session and registry operations.
#[derive(Debug, Error)]
pub enum TerminalError {
    #[error("terminal {key:?} not found")]
    NotFound { key: TerminalKey },

    #[error("terminal {key:?} already exists in target conversation")]
    AlreadyExists { key: TerminalKey },

    #[error("terminal {key:?} is closed")]
    Closed { key: TerminalKey },

    #[error("invalid terminal dimensions ({cols}x{rows})")]
    InvalidSize { cols: u16, rows: u16 },

    #[error("PTY operation failed: {0}")]
    PtyFailure(String),

    #[error("egress configuration error: {0}")]
    Egress(#[from] EgressConfigError),

    #[error("terminal I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Three-level key identifying a terminal session: `(conversation_id, terminal_name, session_key)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TerminalKey {
    pub conversation_id: String,
    pub terminal_name: String,
    pub session_key: String,
}

impl TerminalKey {
    pub fn new(
        conversation_id: impl Into<String>,
        terminal_name: impl Into<String>,
        session_key: impl Into<String>,
    ) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            terminal_name: terminal_name.into(),
            session_key: session_key.into(),
        }
    }
}

/// Spawn configuration for a PTY-backed [`TerminalSession`].
#[derive(Debug, Clone)]
pub struct PtySessionConfig {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub env_unset: Vec<String>,
    pub cols: u16,
    pub rows: u16,
    pub scrollback_bytes: usize,
    pub scrollback_lines: u32,
    pub broadcast_capacity: usize,
    pub egress: Option<EgressProxyConfig>,
}

impl Default for PtySessionConfig {
    fn default() -> Self {
        Self {
            program: rh_core::platform::default_interactive_shell(),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            env_unset: Vec::new(),
            cols: 80,
            rows: 24,
            scrollback_bytes: DEFAULT_SCROLLBACK_BYTES,
            scrollback_lines: DEFAULT_SCROLLBACK_LINES,
            broadcast_capacity: DEFAULT_BROADCAST_CAPACITY,
            egress: None,
        }
    }
}

/// Captured exit status for a completed PTY child process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalExitStatus {
    pub exit_code: u32,
    pub success: bool,
    pub display: String,
}

/// One broadcast output chunk emitted by a live PTY reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalOutputChunk {
    /// Cumulative byte offset at the end of this chunk (for snapshot deduplication).
    pub end_offset: u64,
    pub data: Vec<u8>,
}

/// Activity timestamps tracked on a terminal session for idle reaping and WS coalescing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaneActivity {
    pub alive: bool,
    pub last_output_at: Instant,
    pub last_input_at: Option<Instant>,
    pub total_output_bytes: u64,
}

/// Bounded ring buffer holding recent terminal output bytes for WebSocket attach seeding.
#[derive(Debug)]
pub struct ScrollbackRingBuffer {
    buf: VecDeque<u8>,
    capacity: usize,
    total_bytes: u64,
    last_output_at: Instant,
    last_input_at: Option<Instant>,
}

impl ScrollbackRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            buf: VecDeque::with_capacity(cap.min(64 * 1024)),
            capacity: cap,
            total_bytes: 0,
            last_output_at: Instant::now(),
            last_input_at: None,
        }
    }

    /// Append `chunk`, evicting oldest bytes if needed, and return the new cumulative offset.
    pub fn push(&mut self, chunk: &[u8]) -> u64 {
        if chunk.is_empty() {
            return self.total_bytes;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
        self.last_output_at = Instant::now();

        if chunk.len() >= self.capacity {
            self.buf.clear();
            let tail = &chunk[chunk.len() - self.capacity..];
            self.buf.extend(tail.iter().copied());
        } else {
            let overflow = (self.buf.len() + chunk.len()).saturating_sub(self.capacity);
            if overflow > 0 {
                self.buf.drain(..overflow);
            }
            self.buf.extend(chunk.iter().copied());
        }
        self.total_bytes
    }

    pub fn record_input(&mut self) {
        self.last_input_at = Some(Instant::now());
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.buf.iter().copied().collect()
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn last_output_at(&self) -> Instant {
        self.last_output_at
    }

    pub fn last_input_at(&self) -> Option<Instant> {
        self.last_input_at
    }
}

/// Live PTY-backed terminal session.
pub struct TerminalSession {
    pub id: Uuid,
    pub key: TerminalKey,
    pub program: String,
    pub created_at: DateTime<Utc>,
    pub scrollback_lines: u32,
    size: Mutex<PtySize>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    writer: Mutex<Option<Box<dyn Write + Send>>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    child_pid: Option<u32>,
    #[cfg(unix)]
    pgid: Option<i32>,
    alive: Arc<AtomicBool>,
    closed: AtomicBool,
    exit_state: Arc<(Mutex<Option<TerminalExitStatus>>, Condvar)>,
    scrollback: Arc<Mutex<ScrollbackRingBuffer>>,
    output_tx: broadcast::Sender<TerminalOutputChunk>,
    reader_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    waiter_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for TerminalSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalSession")
            .field("id", &self.id)
            .field("key", &self.key)
            .field("program", &self.program)
            .field("child_pid", &self.child_pid)
            .field("alive", &self.alive.load(Ordering::Acquire))
            .finish()
    }
}

impl TerminalSession {
    /// Spawn a new PTY session for `key` using `config`.
    pub fn spawn(key: TerminalKey, config: PtySessionConfig) -> Result<Arc<Self>, TerminalError> {
        if config.cols == 0 || config.rows == 0 {
            return Err(TerminalError::InvalidSize {
                cols: config.cols,
                rows: config.rows,
            });
        }

        let pty_size = PtySize {
            rows: config.rows,
            cols: config.cols,
            pixel_width: 0,
            pixel_height: 0,
        };
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(pty_size)
            .map_err(|e| TerminalError::PtyFailure(e.to_string()))?;

        let mut cmd = CommandBuilder::new(&config.program);
        cmd.args(&config.args);
        if let Some(cwd) = &config.cwd {
            cmd.cwd(cwd);
        }
        for key in &config.env_unset {
            cmd.env_remove(key);
        }
        if !config.env.contains_key("TERM") {
            cmd.env("TERM", "xterm-256color");
        }
        for (k, v) in &config.env {
            cmd.env(k, v);
        }
        if let Some(egress) = &config.egress {
            for (k, v) in egress.env_vars()? {
                cmd.env(k, v);
            }
        }

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| TerminalError::PtyFailure(e.to_string()))?;
        // Drop slave in parent immediately so EOF propagates when the child exits.
        drop(pair.slave);

        let child_pid = child.process_id();
        #[cfg(unix)]
        let pgid = pair.master.process_group_leader();

        let killer = child.clone_killer();
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| TerminalError::PtyFailure(e.to_string()))?;
        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| TerminalError::PtyFailure(e.to_string()))?;

        let alive = Arc::new(AtomicBool::new(true));
        let exit_state = Arc::new((Mutex::new(None), Condvar::new()));
        let scrollback = Arc::new(Mutex::new(ScrollbackRingBuffer::new(
            config.scrollback_bytes,
        )));
        let (output_tx, _) = broadcast::channel(config.broadcast_capacity.max(16));

        let reader_scrollback = Arc::clone(&scrollback);
        let reader_tx = output_tx.clone();
        let reader_id = Uuid::new_v4();
        let reader_handle = std::thread::Builder::new()
            .name(format!(
                "rh-pty-reader-{}",
                &reader_id.simple().to_string()[..8]
            ))
            .spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let data = buf[..n].to_vec();
                            let end_offset = {
                                let mut guard =
                                    reader_scrollback.lock().unwrap_or_else(|p| p.into_inner());
                                guard.push(&data)
                            };
                            let _ = reader_tx.send(TerminalOutputChunk { end_offset, data });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })
            .map_err(TerminalError::Io)?;

        let waiter_alive = Arc::clone(&alive);
        let waiter_exit = Arc::clone(&exit_state);
        let waiter_handle = std::thread::Builder::new()
            .name(format!(
                "rh-pty-waiter-{}",
                &reader_id.simple().to_string()[..8]
            ))
            .spawn(move || {
                let outcome = child.wait();
                waiter_alive.store(false, Ordering::Release);
                let status = match outcome {
                    Ok(st) => TerminalExitStatus {
                        exit_code: st.exit_code(),
                        success: st.success(),
                        display: st.to_string(),
                    },
                    Err(err) => TerminalExitStatus {
                        exit_code: 1,
                        success: false,
                        display: format!("wait error: {err}"),
                    },
                };
                let (lock, cv) = &*waiter_exit;
                let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                *guard = Some(status);
                cv.notify_all();
            })
            .map_err(TerminalError::Io)?;

        Ok(Arc::new(Self {
            id: reader_id,
            key,
            program: config.program,
            created_at: Utc::now(),
            scrollback_lines: config.scrollback_lines,
            size: Mutex::new(pty_size),
            master: Mutex::new(pair.master),
            writer: Mutex::new(Some(writer)),
            killer: Mutex::new(killer),
            child_pid,
            #[cfg(unix)]
            pgid,
            alive,
            closed: AtomicBool::new(false),
            exit_state,
            scrollback,
            output_tx,
            reader_handle: Mutex::new(Some(reader_handle)),
            waiter_handle: Mutex::new(Some(waiter_handle)),
        }))
    }

    /// Write raw input bytes to the PTY master.
    pub fn write_input(&self, data: &[u8]) -> Result<usize, TerminalError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TerminalError::Closed {
                key: self.key.clone(),
            });
        }
        let filtered = sanitize_terminal_input(&self.key.terminal_name, data);
        if filtered.is_empty() {
            return Ok(data.len());
        }
        let mut writer_guard = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        let Some(writer) = writer_guard.as_mut() else {
            return Err(TerminalError::Closed {
                key: self.key.clone(),
            });
        };
        writer.write_all(&filtered)?;
        writer.flush()?;
        drop(writer_guard);

        let mut sb = self.scrollback.lock().unwrap_or_else(|p| p.into_inner());
        sb.record_input();
        Ok(data.len())
    }

    /// Resize the PTY window.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), TerminalError> {
        if cols == 0 || rows == 0 {
            return Err(TerminalError::InvalidSize { cols, rows });
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(TerminalError::Closed {
                key: self.key.clone(),
            });
        }
        let new_size = PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        };
        let master = self.master.lock().unwrap_or_else(|p| p.into_inner());
        master
            .resize(new_size)
            .map_err(|e| TerminalError::PtyFailure(e.to_string()))?;
        *self.size.lock().unwrap_or_else(|p| p.into_inner()) = new_size;
        Ok(())
    }

    /// Return a snapshot of the buffered scrollback bytes.
    pub fn read_scrollback(&self) -> Vec<u8> {
        let guard = self.scrollback.lock().unwrap_or_else(|p| p.into_inner());
        guard.snapshot()
    }

    /// Subscribe to live output chunks without an initial snapshot.
    pub fn subscribe_output(&self) -> broadcast::Receiver<TerminalOutputChunk> {
        self.output_tx.subscribe()
    }

    /// Atomically capture a scrollback snapshot + byte cursor and subscribe to live chunks
    /// so a WebSocket attach viewer misses zero bytes between seed and stream.
    pub fn attach(&self) -> (Vec<u8>, u64, broadcast::Receiver<TerminalOutputChunk>) {
        let guard = self.scrollback.lock().unwrap_or_else(|p| p.into_inner());
        let rx = self.output_tx.subscribe();
        let snapshot = guard.snapshot();
        let offset = guard.total_bytes();
        (snapshot, offset, rx)
    }

    pub fn size(&self) -> PtySize {
        *self.size.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn pid(&self) -> Option<u32> {
        self.child_pid
    }

    pub fn is_alive(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.alive.load(Ordering::Acquire)
    }

    pub fn exit_status(&self) -> Option<TerminalExitStatus> {
        let (lock, _) = &*self.exit_state;
        lock.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn wait_exit(&self, timeout: Duration) -> Option<TerminalExitStatus> {
        let (lock, cv) = &*self.exit_state;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(status) = guard.as_ref() {
            return Some(status.clone());
        }
        let deadline = Instant::now() + timeout;
        while guard.is_none() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (next_guard, wait_res) = cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|p| p.into_inner());
            guard = next_guard;
            if wait_res.timed_out() {
                break;
            }
        }
        guard.clone()
    }

    pub fn activity(&self) -> PaneActivity {
        let sb = self.scrollback.lock().unwrap_or_else(|p| p.into_inner());
        PaneActivity {
            alive: self.is_alive(),
            last_output_at: sb.last_output_at(),
            last_input_at: sb.last_input_at(),
            total_output_bytes: sb.total_bytes(),
        }
    }

    /// Idempotently close the PTY writer, terminate the child tree, and join waiter/reader.
    pub fn close(&self) -> Result<(), TerminalError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }

        // Drop writer to deliver EOF to the slave PTY.
        let writer = self.writer.lock().unwrap_or_else(|p| p.into_inner()).take();
        drop(writer);

        // Kill process group on Unix (best-effort) and child killer cross-platform.
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            kill_pty_pgid_if_owned(pgid);
        }
        if let Err(err) = self.killer.lock().unwrap_or_else(|p| p.into_inner()).kill() {
            debug!(key = ?self.key, error = %err, "PTY killer.kill returned error");
        }

        let _ = self.wait_exit(Duration::from_secs(2));
        if let Some(handle) = self
            .waiter_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = handle.join();
        }
        if let Some(handle) = self
            .reader_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            // Detach or join briefly if child already exited; joining after master close avoids hangs.
            drop(handle);
        }
        Ok(())
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        if !self.closed.load(Ordering::Acquire) {
            let _ = self.close();
        }
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn kill_pty_pgid_if_owned(pgid: i32) {
    if pgid <= 1 {
        return;
    }
    // SAFETY: Never signal pgid <= 1 or our own process group.
    unsafe {
        let self_pgid = libc::getpgid(0);
        if pgid != self_pgid {
            let _ = libc::killpg(pgid, libc::SIGKILL);
        }
    }
}

/// Snapshot metadata returned by [`TerminalRegistry::list_for_conversation`].
#[derive(Debug, Clone)]
pub struct TerminalEntryInfo {
    pub key: TerminalKey,
    pub instance_id: Uuid,
    pub program: String,
    pub created_at: DateTime<Utc>,
    pub alive: bool,
    pub pid: Option<u32>,
    pub size: PtySize,
}

type TerminalSlotMap = HashMap<(String, String), Arc<TerminalSession>>;
type ConversationSessionMap = HashMap<String, TerminalSlotMap>;

/// Thread-safe registry of conversation-scoped PTY terminal sessions.
///
/// Mirrors `omnigent/terminals/registry.py`: the internal `Mutex` is held only
/// for brief map lookups/mutations, never across PTY spawn or teardown I/O.
#[derive(Debug, Default)]
pub struct TerminalRegistry {
    sessions: Mutex<ConversationSessionMap>,
}

impl TerminalRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Launch a PTY session for `key`, or return the existing live session.
    pub fn launch(
        &self,
        key: TerminalKey,
        config: PtySessionConfig,
    ) -> Result<Arc<TerminalSession>, TerminalError> {
        let subkey = (key.terminal_name.clone(), key.session_key.clone());
        let existing_dead = {
            let mut guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = guard.get_mut(&key.conversation_id) {
                if let Some(existing) = slot.get(&subkey) {
                    if existing.is_alive() {
                        return Ok(Arc::clone(existing));
                    }
                    slot.remove(&subkey)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(dead) = existing_dead {
            let _ = dead.close();
        }

        // Spawn outside the registry lock so concurrent conversations never block each other.
        let created = TerminalSession::spawn(key.clone(), config)?;

        let loser = {
            let mut guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let slot = guard.entry(key.conversation_id).or_default();
            if let Some(racer) = slot.get(&subkey) {
                if racer.is_alive() {
                    Some((Arc::clone(racer), Arc::clone(&created)))
                } else {
                    slot.insert(subkey, Arc::clone(&created));
                    None
                }
            } else {
                slot.insert(subkey, Arc::clone(&created));
                None
            }
        };

        if let Some((winner, loser_session)) = loser {
            let _ = loser_session.close();
            return Ok(winner);
        }
        Ok(created)
    }

    /// Look up a registered session without touching PTY I/O.
    pub fn get(&self, key: &TerminalKey) -> Option<Arc<TerminalSession>> {
        let guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .get(&key.conversation_id)
            .and_then(|slot| slot.get(&(key.terminal_name.clone(), key.session_key.clone())))
            .cloned()
    }

    /// List all terminals registered for `conversation_id`.
    pub fn list_for_conversation(&self, conversation_id: &str) -> Vec<TerminalEntryInfo> {
        let sessions: Vec<Arc<TerminalSession>> = {
            let guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            guard
                .get(conversation_id)
                .map(|slot| slot.values().cloned().collect())
                .unwrap_or_default()
        };
        sessions
            .into_iter()
            .map(|s| TerminalEntryInfo {
                key: s.key.clone(),
                instance_id: s.id,
                program: s.program.clone(),
                created_at: s.created_at,
                alive: s.is_alive(),
                pid: s.pid(),
                size: s.size(),
            })
            .collect()
    }

    /// Move a terminal entry between conversations without closing its PTY (e.g. `/clear` rotation).
    pub fn transfer(
        &self,
        source_conversation_id: &str,
        target_conversation_id: &str,
        terminal_name: &str,
        session_key: &str,
    ) -> Result<bool, TerminalError> {
        if source_conversation_id == target_conversation_id {
            return Ok(false);
        }
        let subkey = (terminal_name.to_string(), session_key.to_string());
        let mut guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if !guard
            .get(source_conversation_id)
            .is_some_and(|s| s.contains_key(&subkey))
        {
            return Ok(false);
        }
        if guard
            .get(target_conversation_id)
            .is_some_and(|t| t.contains_key(&subkey))
        {
            return Err(TerminalError::AlreadyExists {
                key: TerminalKey::new(target_conversation_id, terminal_name, session_key),
            });
        }
        let source_slot = guard
            .get_mut(source_conversation_id)
            .expect("source checked above");
        let session = source_slot.remove(&subkey).expect("subkey checked above");
        if source_slot.is_empty() {
            guard.remove(source_conversation_id);
        }
        guard
            .entry(target_conversation_id.to_string())
            .or_default()
            .insert(subkey, session);
        Ok(true)
    }

    /// Write input bytes to a registered session.
    pub fn write_input(&self, key: &TerminalKey, data: &[u8]) -> Result<usize, TerminalError> {
        let session = self
            .get(key)
            .ok_or_else(|| TerminalError::NotFound { key: key.clone() })?;
        session.write_input(data)
    }

    /// Resize a registered session.
    pub fn resize(&self, key: &TerminalKey, cols: u16, rows: u16) -> Result<(), TerminalError> {
        let session = self
            .get(key)
            .ok_or_else(|| TerminalError::NotFound { key: key.clone() })?;
        session.resize(cols, rows)
    }

    /// Snapshot scrollback bytes for a registered session.
    pub fn read_scrollback(&self, key: &TerminalKey) -> Result<Vec<u8>, TerminalError> {
        let session = self
            .get(key)
            .ok_or_else(|| TerminalError::NotFound { key: key.clone() })?;
        Ok(session.read_scrollback())
    }

    /// Atomically snapshot scrollback and subscribe to live output chunks for WebSocket attach.
    pub fn attach(
        &self,
        key: &TerminalKey,
    ) -> Result<(Vec<u8>, u64, broadcast::Receiver<TerminalOutputChunk>), TerminalError> {
        let session = self
            .get(key)
            .ok_or_else(|| TerminalError::NotFound { key: key.clone() })?;
        Ok(session.attach())
    }

    /// Idempotently close a terminal session and remove it from the registry.
    pub fn close(&self, key: &TerminalKey) -> Result<bool, TerminalError> {
        self.close_if_instance(key, None)
    }

    /// Close `key` only if `expected_id` (when `Some`) still occupies the slot.
    pub fn close_if_instance(
        &self,
        key: &TerminalKey,
        expected_id: Option<Uuid>,
    ) -> Result<bool, TerminalError> {
        let subkey = (key.terminal_name.clone(), key.session_key.clone());
        let removed = {
            let mut guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let Some(slot) = guard.get_mut(&key.conversation_id) else {
                return Ok(false);
            };
            if let Some(expected) = expected_id
                && slot.get(&subkey).is_none_or(|s| s.id != expected)
            {
                return Ok(false);
            }
            let session = slot.remove(&subkey);
            if slot.is_empty() {
                guard.remove(&key.conversation_id);
            }
            session
        };
        match removed {
            Some(session) => {
                session.close()?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Close all terminals owned by `conversation_id` and return the count closed.
    pub fn cleanup_conversation(&self, conversation_id: &str) -> usize {
        let removed: Vec<Arc<TerminalSession>> = {
            let mut guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            guard
                .remove(conversation_id)
                .map(|slot| slot.into_values().collect())
                .unwrap_or_default()
        };
        let count = removed.len();
        for session in removed {
            if let Err(err) = session.close() {
                warn!(key = ?session.key, error = %err, "cleanup_conversation close failed");
            }
        }
        count
    }

    /// Close all registered terminals across all conversations.
    pub fn shutdown(&self) -> usize {
        let all: Vec<Arc<TerminalSession>> = {
            let mut guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let drained: Vec<_> = guard
                .drain()
                .flat_map(|(_, slot)| slot.into_values())
                .collect();
            drained
        };
        let count = all.len();
        for session in all {
            if let Err(err) = session.close() {
                warn!(key = ?session.key, error = %err, "shutdown close failed");
            }
        }
        count
    }

    /// Return candidate native-harness panes (`session_key == "main"` and
    /// `terminal_name` in [`NATIVE_PANE_TERMINAL_NAMES`]).
    pub fn native_panes(&self) -> Vec<PaneRef> {
        let guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let mut out = Vec::new();
        for (conv_id, slot) in guard.iter() {
            for ((name, session_key), session) in slot {
                if session_key == "main" && NATIVE_PANE_TERMINAL_NAMES.contains(&name.as_str()) {
                    out.push(PaneRef {
                        conversation_id: conv_id.clone(),
                        terminal_name: name.clone(),
                        session_key: session_key.clone(),
                        instance_id: Some(session.id),
                        sub_agent: false,
                    });
                }
            }
        }
        out
    }
}

/// Reference to a live native-harness terminal pane eligible for idle reaping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaneRef {
    pub conversation_id: String,
    pub terminal_name: String,
    pub session_key: String,
    pub instance_id: Option<Uuid>,
    pub sub_agent: bool,
}

impl PaneRef {
    pub fn key(&self) -> TerminalKey {
        TerminalKey::new(
            self.conversation_id.clone(),
            self.terminal_name.clone(),
            self.session_key.clone(),
        )
    }
}

/// Resolve the native-pane idle timeout from `OMNIGENT_NATIVE_PANE_IDLE_TIMEOUT_S`.
pub fn resolve_native_pane_idle_timeout(
    raw_env: Option<&str>,
    default_timeout: Duration,
) -> Duration {
    let Some(raw) = raw_env.map(str::trim).filter(|s| !s.is_empty()) else {
        return default_timeout;
    };
    match raw.parse::<f64>() {
        Ok(secs) if secs >= 0.0 && secs.is_finite() => Duration::from_secs_f64(secs),
        _ => {
            warn!(
                raw,
                default_s = default_timeout.as_secs_f64(),
                "invalid OMNIGENT_NATIVE_PANE_IDLE_TIMEOUT_S; using default"
            );
            default_timeout
        }
    }
}

/// Cap sub-agent pane idle timeouts at the native default (0 disables reaping).
pub fn resolve_sub_agent_pane_idle_timeout(
    session_timeout: Duration,
    native_default: Duration,
) -> Duration {
    if session_timeout.is_zero() {
        return Duration::ZERO;
    }
    if native_default.is_zero() {
        return session_timeout;
    }
    session_timeout.min(native_default)
}

/// Idle reaper for native-harness terminal panes (`omnigent/terminals/pane_reaper.py`).
#[derive(Debug)]
pub struct NativePaneReaper {
    idle_timeout: Duration,
    sub_agent_idle_timeout: Duration,
    last_busy_at: HashMap<String, Instant>,
}

impl NativePaneReaper {
    pub fn new(idle_timeout: Duration) -> Self {
        let sub_agent_idle_timeout =
            resolve_sub_agent_pane_idle_timeout(idle_timeout, DEFAULT_NATIVE_PANE_IDLE_TIMEOUT);
        Self {
            idle_timeout,
            sub_agent_idle_timeout,
            last_busy_at: HashMap::new(),
        }
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn sub_agent_idle_timeout(&self) -> Duration {
        self.sub_agent_idle_timeout
    }

    fn timeout_for_pane(&self, pane: &PaneRef) -> Duration {
        if pane.sub_agent {
            self.sub_agent_idle_timeout
        } else {
            self.idle_timeout
        }
    }

    /// Pure idle-clock classification matching `NativePaneReaper._classify`.
    ///
    /// A newly observed idle pane receives one full window of grace before it
    /// becomes eligible; conversations whose panes disappeared are pruned.
    pub fn classify(
        &mut self,
        now: Instant,
        panes: &[PaneRef],
        busy_convs: &HashSet<String>,
    ) -> Vec<PaneRef> {
        if self.idle_timeout.is_zero() {
            return Vec::new();
        }
        let mut live = HashSet::with_capacity(panes.len());
        let mut reapable = Vec::new();
        for pane in panes {
            live.insert(pane.conversation_id.clone());
            if busy_convs.contains(&pane.conversation_id) {
                self.last_busy_at.insert(pane.conversation_id.clone(), now);
                continue;
            }
            match self.last_busy_at.get(&pane.conversation_id).copied() {
                None => {
                    self.last_busy_at.insert(pane.conversation_id.clone(), now);
                }
                Some(last) => {
                    if now.saturating_duration_since(last) >= self.timeout_for_pane(pane) {
                        reapable.push(pane.clone());
                    }
                }
            }
        }
        self.last_busy_at.retain(|conv, _| live.contains(conv));
        reapable
    }

    /// Scan `registry` once at `now`, closing panes idle beyond the timeout after
    /// re-checking busy state immediately before teardown (closing the select->reap race).
    pub fn reap_once<F>(
        &mut self,
        registry: &TerminalRegistry,
        now: Instant,
        is_busy: F,
    ) -> Vec<TerminalKey>
    where
        F: Fn(&PaneRef, Option<&TerminalSession>) -> bool,
    {
        if self.idle_timeout.is_zero() {
            return Vec::new();
        }
        let panes = registry.native_panes();
        let mut busy_convs = HashSet::new();
        for pane in &panes {
            let session = registry.get(&pane.key());
            if is_busy(pane, session.as_deref()) {
                busy_convs.insert(pane.conversation_id.clone());
            }
        }

        let candidates = self.classify(now, &panes, &busy_convs);
        let mut reaped = Vec::new();
        for pane in candidates {
            let key = pane.key();
            let session = registry.get(&key);
            if is_busy(&pane, session.as_deref()) {
                self.last_busy_at.insert(pane.conversation_id.clone(), now);
                continue;
            }
            self.last_busy_at.remove(&pane.conversation_id);
            info!(
                conversation_id = %pane.conversation_id,
                terminal = %pane.terminal_name,
                "reaping idle native pane"
            );
            if let Ok(true) = registry.close_if_instance(&key, pane.instance_id) {
                reaped.push(key);
            }
        }
        reaped
    }
}

/// WebSocket binary-frame coalescing cap based on recent client input.
pub fn coalesce_limit_after_input(last_client_input_at: Option<Instant>, now: Instant) -> usize {
    match last_client_input_at {
        Some(ts) if now.saturating_duration_since(ts) < INTERACTIVE_ECHO_WINDOW => {
            INTERACTIVE_WS_COALESCE_MAX_BYTES
        }
        _ => WS_COALESCE_MAX_BYTES,
    }
}

/// Decode tmux control-mode `%output` octal escapes (`\ooo`) back to raw pane bytes.
pub fn unescape_tmux_control_output(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\\' && i + 3 < input.len() {
            let d0 = input[i + 1];
            let d1 = input[i + 2];
            let d2 = input[i + 3];
            if (b'0'..=b'7').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let byte = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

/// State of a terminal's login shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellState {
    Idle,
    Busy,
    Unknown,
}

/// Close-dialog inspection summary for a terminal shell (`omnigent/terminals/shell_inspection.py`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellInspection {
    pub state: ShellState,
    pub foreground: Option<String>,
    pub background_jobs: Option<u64>,
}

impl ShellInspection {
    pub const UNKNOWN: Self = Self {
        state: ShellState::Unknown,
        foreground: None,
        background_jobs: None,
    };

    pub const IDLE: Self = Self {
        state: ShellState::Idle,
        foreground: None,
        background_jobs: None,
    };

    /// Reconstruct a [`ShellInspection`] safely from untrusted JSON payload.
    pub fn from_untrusted(payload: &JsonValue) -> Self {
        let Some(obj) = payload.as_object() else {
            return Self::UNKNOWN;
        };
        let state = match obj.get("state").and_then(JsonValue::as_str) {
            Some("idle") => ShellState::Idle,
            Some("busy") => ShellState::Busy,
            Some("unknown") => ShellState::Unknown,
            _ => return Self::UNKNOWN,
        };
        if state != ShellState::Busy {
            return Self {
                state,
                foreground: None,
                background_jobs: None,
            };
        }
        let foreground = obj
            .get("foreground")
            .and_then(JsonValue::as_str)
            .and_then(sanitize_command_name);
        let background_jobs = obj
            .get("background_jobs")
            .and_then(JsonValue::as_u64)
            .filter(|&n| n <= 1_000_000);
        Self {
            state,
            foreground,
            background_jobs,
        }
    }
}

/// Sanitize an untrusted process `comm` field into a safe display name capped at 32 chars.
pub fn sanitize_command_name(comm: &str) -> Option<String> {
    let without_ansi = strip_ansi_escapes(comm);
    let filtered: String = without_ansi
        .chars()
        .filter(|&ch| {
            !ch.is_control() && !is_bidi_or_format(ch) && (!ch.is_whitespace() || ch == ' ')
        })
        .collect();
    let trimmed = filtered.trim();
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let cleaned = base.trim_start_matches('-').trim();
    if cleaned.is_empty() {
        return None;
    }
    Some(cleaned.chars().take(MAX_COMMAND_NAME_LENGTH).collect())
}

fn is_bidi_or_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn strip_ansi_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'[' => {
                    i += 2;
                    while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    continue;
                }
                b']' => {
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                b'@'..=b'Z' | b'\\' | b'-' | b'_' => {
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone)]
struct PsRow {
    pid: i32,
    ppid: i32,
    pgid: i32,
    tpgid: i32,
    stat: String,
    comm: String,
}

fn parse_ps_snapshot(snapshot: &str) -> Option<Vec<PsRow>> {
    let mut rows = Vec::new();
    for line in snapshot.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let pid: i32 = parts.next()?.parse().ok()?;
        let ppid: i32 = parts.next()?.parse().ok()?;
        let pgid: i32 = parts.next()?.parse().ok()?;
        let tpgid: i32 = parts.next()?.parse().ok()?;
        let stat = parts.next()?.to_string();
        let comm = parts.collect::<Vec<_>>().join(" ");
        rows.push(PsRow {
            pid,
            ppid,
            pgid,
            tpgid,
            stat,
            comm,
        });
    }
    Some(rows)
}

/// File identity `(device, inode)` matching `shell_inspection.py::FileIdentity`.
pub type FileIdentity = (u64, u64);

/// Inspect whether a pane's login shell is idle from one `ps -e -o pid=,ppid=,pgid=,tpgid=,stat=,comm=` snapshot.
pub fn inspect_shell<F>(
    snapshot: &str,
    tmux_server_pid: i32,
    pane_pid: i32,
    shell_command: &str,
    launchers: &[&[&str]],
    shell_identity: Option<FileIdentity>,
    identity_of: F,
) -> ShellInspection
where
    F: Fn(i32) -> Option<FileIdentity>,
{
    let Some(rows) = parse_ps_snapshot(snapshot) else {
        return ShellInspection::UNKNOWN;
    };
    let mut by_pid = HashMap::with_capacity(rows.len());
    for row in &rows {
        if by_pid.insert(row.pid, row).is_some() {
            return ShellInspection::UNKNOWN;
        }
    }
    let Some(pane) = by_pid.get(&pane_pid).copied() else {
        return ShellInspection::UNKNOWN;
    };
    if pane.ppid != tmux_server_pid || !by_pid.contains_key(&tmux_server_pid) {
        return ShellInspection::UNKNOWN;
    }

    let mut children: HashMap<i32, Vec<&PsRow>> = HashMap::new();
    for row in &rows {
        children.entry(row.ppid).or_default().push(row);
    }

    if let Some(server_children) = children.get(&tmux_server_pid) {
        for row in server_children {
            if row.pid != pane.pid && (!row.stat.starts_with('Z') || row.stat.contains('l')) {
                return ShellInspection::UNKNOWN;
            }
        }
    }

    let Some(wanted) =
        sanitize_command_name(shell_command.rsplit('/').next().unwrap_or(shell_command))
    else {
        return ShellInspection::UNKNOWN;
    };
    if !ELIGIBLE_SHELLS.contains(&wanted.as_str()) {
        return ShellInspection::UNKNOWN;
    }

    let Some(shell) = shell_after_launchers(pane, launchers, &wanted, &children) else {
        return ShellInspection::UNKNOWN;
    };
    let Some(expected_id) = shell_identity else {
        return ShellInspection::UNKNOWN;
    };
    if identity_of(shell.pid) != Some(expected_id) {
        return ShellInspection::UNKNOWN;
    }

    let jobs = collect_descendants(shell, &children);
    let mut chain = HashSet::new();
    let mut cursor = shell;
    while cursor.pid != pane.pid {
        let Some(&parent) = by_pid.get(&cursor.ppid) else {
            return ShellInspection::UNKNOWN;
        };
        chain.insert(parent.pid);
        cursor = parent;
    }
    let job_pids: HashSet<i32> = jobs.iter().map(|j| j.pid).collect();
    let strays: Vec<&PsRow> = collect_descendants(pane, &children)
        .into_iter()
        .filter(|r| !chain.contains(&r.pid) && r.pid != shell.pid && !job_pids.contains(&r.pid))
        .collect();

    let answer = jobs_answer(shell, &jobs, &children);
    if strays.is_empty() {
        return answer;
    }
    if answer.state == ShellState::Idle {
        let first = strays.iter().min_by_key(|r| r.pid).expect("non-empty");
        return ShellInspection {
            state: ShellState::Busy,
            foreground: sanitize_command_name(&first.comm),
            background_jobs: None,
        };
    }
    ShellInspection {
        state: ShellState::Busy,
        foreground: answer.foreground,
        background_jobs: None,
    }
}

fn shell_after_launchers<'a>(
    pane: &'a PsRow,
    launchers: &[&[&str]],
    shell_name: &str,
    children: &HashMap<i32, Vec<&'a PsRow>>,
) -> Option<&'a PsRow> {
    let first_matches = |comm: &str| -> bool {
        let Some(sanitized) = sanitize_command_name(comm) else {
            return false;
        };
        if let Some(first) = launchers.first() {
            first.contains(&sanitized.as_str())
        } else {
            sanitized == shell_name
        }
    };
    if !first_matches(&pane.comm) {
        return None;
    }
    if launchers.is_empty() {
        return Some(pane);
    }

    let mut row = pane;
    for step in &launchers[1..] {
        let matched: Vec<&PsRow> = children
            .get(&row.pid)
            .into_iter()
            .flatten()
            .copied()
            .filter(|child| {
                sanitize_command_name(&child.comm).is_some_and(|name| step.contains(&name.as_str()))
            })
            .collect();
        if matched.len() != 1 {
            return None;
        }
        row = matched[0];
    }

    let final_shell: Vec<&PsRow> = children
        .get(&row.pid)
        .into_iter()
        .flatten()
        .copied()
        .filter(|child| sanitize_command_name(&child.comm).as_deref() == Some(shell_name))
        .collect();
    if final_shell.len() != 1 {
        return None;
    }
    Some(final_shell[0])
}

fn collect_descendants<'a>(
    root: &'a PsRow,
    children: &HashMap<i32, Vec<&'a PsRow>>,
) -> Vec<&'a PsRow> {
    let mut found = Vec::new();
    let mut seen = HashSet::from([root.pid]);
    let mut stack: Vec<&'a PsRow> = children.get(&root.pid).cloned().unwrap_or_default();
    while let Some(row) = stack.pop() {
        if !seen.insert(row.pid) {
            continue;
        }
        found.push(row);
        if let Some(next) = children.get(&row.pid) {
            stack.extend(next.iter().copied());
        }
    }
    found
}

fn jobs_answer(
    shell: &PsRow,
    jobs: &[&PsRow],
    children: &HashMap<i32, Vec<&PsRow>>,
) -> ShellInspection {
    if jobs.is_empty() {
        return ShellInspection::IDLE;
    }
    let fg = shell.tpgid;
    if fg <= 0 {
        let first = children
            .get(&shell.pid)
            .and_then(|c| c.iter().min_by_key(|r| r.pid))
            .and_then(|r| sanitize_command_name(&r.comm));
        return ShellInspection {
            state: ShellState::Busy,
            foreground: first,
            background_jobs: None,
        };
    }
    let groups: HashSet<i32> = jobs.iter().map(|r| r.pgid).collect();
    let fg_rows: Vec<&&PsRow> = jobs.iter().filter(|r| r.pgid == fg).collect();
    let foreground = if fg_rows.is_empty() {
        None
    } else {
        let leader = fg_rows
            .iter()
            .find(|r| r.pid == fg)
            .copied()
            .unwrap_or(fg_rows[0]);
        sanitize_command_name(&leader.comm)
    };
    let background = groups.iter().filter(|&&g| g != fg).count() as u64;
    ShellInspection {
        state: ShellState::Busy,
        foreground,
        background_jobs: Some(background),
    }
}

/// Whether `terminal_name` identifies a dedicated native-agent TUI pane spawned
/// directly as an orphaned-PGID session leader (no job-control parent shell).
fn is_native_agent_terminal_name(terminal_name: &str) -> bool {
    let lower = terminal_name.trim().to_ascii_lowercase();
    lower == "kimi" || NATIVE_PANE_TERMINAL_NAMES.iter().any(|name| *name == lower)
}

/// Filter `Ctrl+Z` (`0x1a` / Kitty `\x1b[122;5u`) out of input bound for dedicated
/// native-agent TUI panes.
///
/// Direct PTY panes run the TUI binary as an orphaned-PGID session leader with no
/// parent job-control shell. TUIs such as Bubble Tea (`agy`) handle `Ctrl+Z` by
/// restoring the PTY to cooked mode (`icanon echo`), sending `SIGTSTP`, and
/// waiting forever for `SIGCONT`; POSIX silently ignores default `SIGTSTP` for
/// orphaned process groups, leaving the pane deadlocked with raw `^Z`/`^[` echoes
/// printed below the prompt. User shell panes preserve `Ctrl+Z` untouched.
fn sanitize_terminal_input<'a>(terminal_name: &str, data: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
    const KITTY_CTRL_Z: &[u8] = b"\x1b[122;5u";
    if !is_native_agent_terminal_name(terminal_name) {
        return std::borrow::Cow::Borrowed(data);
    }
    let has_sub = data.contains(&0x1a);
    let has_kitty = data.windows(KITTY_CTRL_Z.len()).any(|w| w == KITTY_CTRL_Z);
    if !has_sub && !has_kitty {
        return std::borrow::Cow::Borrowed(data);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == 0x1a {
            i += 1;
        } else if data[i..].starts_with(KITTY_CTRL_Z) {
            i += KITTY_CTRL_Z.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrollback_ring_buffer_evicts_oldest_bytes() {
        let mut sb = ScrollbackRingBuffer::new(8);
        assert_eq!(sb.push(b"hello"), 5);
        assert_eq!(sb.snapshot(), b"hello");

        assert_eq!(sb.push(b"world!"), 11);
        assert_eq!(sb.snapshot(), b"loworld!");

        assert_eq!(sb.push(b"1234567890"), 21);
        assert_eq!(sb.snapshot(), b"34567890");
    }

    #[test]
    fn sanitize_command_name_strips_ansi_path_prefix_and_dash() {
        assert_eq!(
            sanitize_command_name("\x1b[31m/usr/bin/-zsh\x1b[0m"),
            Some("zsh".to_string())
        );
        assert_eq!(sanitize_command_name("  \u{202e} "), None);
        let long = "a".repeat(50);
        assert_eq!(sanitize_command_name(&long).unwrap().len(), 32);
    }

    #[test]
    fn inspect_shell_reports_idle_and_busy_jobs() {
        let snapshot = "\
10 1 10 10 Ss tmux
20 10 20 20 Ss -bash
";
        let idle = inspect_shell(snapshot, 10, 20, "bash", &[], Some((1, 2)), |_| {
            Some((1, 2))
        });
        assert_eq!(idle, ShellInspection::IDLE);

        let busy_snapshot = "\
10 1 10 10 Ss tmux
20 10 20 30 Ss bash
30 20 30 30 S+ vim
40 20 40 30 S sleep
";
        let busy = inspect_shell(busy_snapshot, 10, 20, "bash", &[], Some((1, 2)), |pid| {
            if pid == 20 { Some((1, 2)) } else { None }
        });
        assert_eq!(
            busy,
            ShellInspection {
                state: ShellState::Busy,
                foreground: Some("vim".to_string()),
                background_jobs: Some(1),
            }
        );
    }

    #[test]
    fn native_pane_reaper_enforces_grace_window_and_excludes_kimi() {
        assert!(!NATIVE_PANE_TERMINAL_NAMES.contains(&"kimi"));
        assert!(NATIVE_PANE_TERMINAL_NAMES.contains(&"claude"));

        let mut reaper = NativePaneReaper::new(Duration::from_secs(60));
        let t0 = Instant::now();
        let pane = PaneRef {
            conversation_id: "conv_1".to_string(),
            terminal_name: "claude".to_string(),
            session_key: "main".to_string(),
            instance_id: None,
            sub_agent: false,
        };
        let empty_busy = HashSet::new();
        // First observation arms the clock; does not reap yet.
        assert!(
            reaper
                .classify(t0, std::slice::from_ref(&pane), &empty_busy)
                .is_empty()
        );
        // Before 60s elapsed -> still spared.
        assert!(
            reaper
                .classify(
                    t0 + Duration::from_secs(59),
                    std::slice::from_ref(&pane),
                    &empty_busy
                )
                .is_empty()
        );
        // At 60s elapsed -> eligible.
        let due = reaper.classify(
            t0 + Duration::from_secs(60),
            std::slice::from_ref(&pane),
            &empty_busy,
        );
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].conversation_id, "conv_1");
    }

    #[test]
    fn tmux_control_unescape_and_coalesce_limit_match_upstream() {
        assert_eq!(
            unescape_tmux_control_output(br"hi\015\012\134there"),
            b"hi\r\n\\there"
        );
        let now = Instant::now();
        assert_eq!(
            coalesce_limit_after_input(Some(now), now),
            INTERACTIVE_WS_COALESCE_MAX_BYTES
        );
        assert_eq!(coalesce_limit_after_input(None, now), WS_COALESCE_MAX_BYTES);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_registry_pty_spawn_write_read_resize_transfer_and_reap() {
        let registry = TerminalRegistry::new();
        let key = TerminalKey::new("conv_a", "claude", "main");
        let cfg = PtySessionConfig {
            program: "/bin/sh".to_string(),
            args: vec!["-i".to_string()],
            cols: 80,
            rows: 24,
            ..PtySessionConfig::default()
        };

        let session = registry
            .launch(key.clone(), cfg.clone())
            .expect("launch pty");
        assert!(session.is_alive());
        let (_seed, _offset, mut rx) = registry.attach(&key).expect("attach");

        // Resize PTY.
        registry.resize(&key, 100, 30).expect("resize");
        assert_eq!(session.size().cols, 100);
        assert_eq!(session.size().rows, 30);

        // Write command and observe output over broadcast + scrollback.
        registry
            .write_input(&key, b"echo RH_PTY_OK\n")
            .expect("write input");

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
                Ok(Ok(chunk)) => {
                    received.extend_from_slice(&chunk.data);
                    if String::from_utf8_lossy(&received).contains("RH_PTY_OK") {
                        break;
                    }
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    let sb = registry.read_scrollback(&key).unwrap_or_default();
                    if String::from_utf8_lossy(&sb).contains("RH_PTY_OK") {
                        received = sb;
                        break;
                    }
                }
            }
        }
        assert!(
            String::from_utf8_lossy(&received).contains("RH_PTY_OK"),
            "expected echoed token in PTY output, got {:?}",
            String::from_utf8_lossy(&received)
        );

        // Transfer to another conversation.
        assert!(
            registry
                .transfer("conv_a", "conv_b", "claude", "main")
                .expect("transfer")
        );
        assert!(registry.list_for_conversation("conv_a").is_empty());
        assert_eq!(registry.list_for_conversation("conv_b").len(), 1);

        // Idle reaper reaps conv_b/claude:main once past timeout.
        let mut reaper = NativePaneReaper::new(Duration::from_secs(10));
        let t0 = Instant::now();
        assert!(reaper.reap_once(&registry, t0, |_, _| false).is_empty());
        let reaped = reaper.reap_once(&registry, t0 + Duration::from_secs(11), |_, _| false);
        assert_eq!(reaped, vec![TerminalKey::new("conv_b", "claude", "main")]);
        assert!(registry.list_for_conversation("conv_b").is_empty());

        // Idempotent close on already-reaped key returns Ok(false).
        assert!(
            !registry
                .close(&TerminalKey::new("conv_b", "claude", "main"))
                .unwrap()
        );
    }

    #[test]
    fn shell_inspection_from_untrusted_sanitizes_and_validates() {
        let valid = serde_json::json!({
            "state": "busy",
            "foreground": "\x1b[32m/usr/bin/vim\x1b[0m",
            "background_jobs": 2
        });
        assert_eq!(
            ShellInspection::from_untrusted(&valid),
            ShellInspection {
                state: ShellState::Busy,
                foreground: Some("vim".to_string()),
                background_jobs: Some(2),
            }
        );

        let bad_state = serde_json::json!({"state": "bogus"});
        assert_eq!(
            ShellInspection::from_untrusted(&bad_state),
            ShellInspection::UNKNOWN
        );
    }

    #[test]
    fn native_agent_pane_drops_ctrl_z_while_user_shell_preserves_it() {
        assert_eq!(
            sanitize_terminal_input("antigravity", b"\x1a").as_ref(),
            b""
        );
        assert_eq!(
            sanitize_terminal_input("codex", b"hello\x1aworld").as_ref(),
            b"helloworld"
        );
        assert_eq!(
            sanitize_terminal_input("antigravity", b"a\x1b[122;5ub").as_ref(),
            b"ab"
        );
        assert_eq!(sanitize_terminal_input("kimi", b"\x1a").as_ref(), b"");
        // Interactive user shell panes keep Ctrl+Z for normal job control.
        assert_eq!(sanitize_terminal_input("bash", b"\x1a").as_ref(), b"\x1a");
        assert_eq!(sanitize_terminal_input("shell", b"\x1a").as_ref(), b"\x1a");
    }
}

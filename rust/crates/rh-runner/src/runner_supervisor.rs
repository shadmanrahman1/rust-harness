//! Runner turn supervision, prompt composition, event batching, and lifecycle control.
//!
//! Coordinates per-session runner state, system prompt composition via
//! [`rh_core::compose_instructions`], byte/count-bounded event batching via
//! [`rh_wire::encode_session_event_batch_checked`], live broadcast streaming,
//! pending-input queueing, turn cancellation, process-tree shutdown via
//! [`rh_pty`], and server recovery admission (`POST /v1/sessions/{id}/recovery/admit`).

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use rh_core::{AgentSpec, EffortPin, FrameworkInstructions, ModelPin, compose_instructions};
use rh_harnesses::{
    HarnessAdapter, HarnessError, HarnessEvent, HarnessLaunchRequest, HarnessMessage,
    HarnessToolSpec, HarnessTurnReceipt, HarnessUsage,
};
use rh_pty::{ProcessTreeGuard, TreeSignalOutcome, kill_tree, terminate_tree};
use rh_wire::{
    MAX_SESSION_EVENT_BATCH_EVENTS, MAX_SESSION_EVENT_REQUEST_BYTES, WireError,
    encode_session_event_batch_checked,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use thiserror::Error;
use tokio::sync::{Mutex, Notify, RwLock, broadcast};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use uuid::Uuid;

/// Default live broadcast channel capacity for runner events.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Default idle timeout before a supervised session is flagged idle.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default heartbeat cadence expected for an active runner session.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Default graceful termination grace window before forced tree kill.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

/// Errors returned by [`RunnerSupervisor`] and [`RunnerHandle`] operations.
#[derive(Debug, Error)]
pub enum RunnerSupervisorError {
    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("session already exists: {0}")]
    SessionAlreadyExists(String),

    #[error("harness adapter not registered: {0}")]
    AdapterNotRegistered(String),

    #[error("session {session_id} is already running a turn")]
    TurnAlreadyRunning { session_id: String },

    #[error("session {session_id} is stopped")]
    SessionStopped { session_id: String },

    #[error("harness error: {0}")]
    Harness(#[from] HarnessError),

    #[error("wire framing error: {0}")]
    Wire(#[from] WireError),

    #[error("recovery admission failed for session {session_id}: {reason}")]
    RecoveryAdmissionFailed { session_id: String, reason: String },

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("process teardown failed: {0}")]
    Process(#[from] rh_pty::ProcessError),
}

/// Lifecycle state of a supervised runner session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerState {
    Starting,
    Idle,
    Running,
    Interrupting,
    Stopped,
    Failed,
}

impl RunnerState {
    /// Whether the session is in a terminal stopped/failed state.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }
}

/// Configuration used to create and supervise a runner session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerSessionConfig {
    pub session_id: String,
    pub agent_id: String,
    pub sub_agent_name: Option<String>,
    pub harness: String,
    pub spec: AgentSpec,
    pub per_request_instructions: Option<String>,
    pub has_load_skill: bool,
    pub extra_framework_instructions: FrameworkInstructions,
    pub cwd: Option<PathBuf>,
    pub model_pin: Option<ModelPin>,
    pub effort_pin: Option<EffortPin>,
    pub provider: Option<String>,
    pub permission_mode: Option<String>,
    pub resume_id: Option<String>,
    pub headless: bool,
    pub idle_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub server_base_url: Option<String>,
    pub recovery_id: Option<String>,
    pub require_recovery_admission: bool,
}

impl RunnerSessionConfig {
    /// Construct a session configuration with sensible defaults.
    pub fn new(
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        harness: impl Into<String>,
        spec: AgentSpec,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            agent_id: agent_id.into(),
            sub_agent_name: None,
            harness: harness.into(),
            spec,
            per_request_instructions: None,
            has_load_skill: true,
            extra_framework_instructions: FrameworkInstructions::default(),
            cwd: None,
            model_pin: None,
            effort_pin: None,
            provider: None,
            permission_mode: None,
            resume_id: None,
            headless: true,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            server_base_url: None,
            recovery_id: None,
            require_recovery_admission: false,
        }
    }

    /// Compose the effective system prompt for this session using [`rh_core::compose_instructions`].
    pub fn compose_system_prompt(&self, turn_instructions: Option<&str>) -> String {
        let merged_request = match (
            self.per_request_instructions
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            turn_instructions.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            (Some(a), Some(b)) => Some(format!("{a}\n\n{b}")),
            (Some(a), None) => Some(a.to_string()),
            (None, Some(b)) => Some(b.to_string()),
            (None, None) => None,
        };
        compose_instructions(
            &self.spec,
            merged_request.as_deref(),
            self.has_load_skill,
            &self.extra_framework_instructions,
        )
    }
}

/// Request payload for executing a single turn in a supervised session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerTurnRequest {
    pub turn_id: String,
    pub prompt: String,
    pub per_request_instructions: Option<String>,
    pub messages: Vec<HarnessMessage>,
    pub tools: Vec<HarnessToolSpec>,
    pub timeout_s: Option<f64>,
    pub stable_id: Option<String>,
}

impl RunnerTurnRequest {
    /// Create a turn request with a generated `turn_id`.
    pub fn new(prompt: impl Into<String>) -> Self {
        Self {
            turn_id: format!("turn_{}", Uuid::new_v4().simple()),
            prompt: prompt.into(),
            per_request_instructions: None,
            messages: Vec::new(),
            tools: Vec::new(),
            timeout_s: None,
            stable_id: None,
        }
    }

    /// Override the turn identifier.
    pub fn with_turn_id(mut self, turn_id: impl Into<String>) -> Self {
        self.turn_id = turn_id.into();
        self
    }
}

/// Live lifecycle and streaming event emitted by [`RunnerSupervisor`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunnerEvent {
    SessionStarted {
        session_id: String,
        harness: String,
        timestamp_ms: i64,
    },
    TurnStarted {
        session_id: String,
        turn_id: String,
        timestamp_ms: i64,
    },
    HarnessEvent {
        session_id: String,
        turn_id: String,
        event: HarnessEvent,
    },
    PendingInputDrained {
        session_id: String,
        turn_id: String,
        remaining: usize,
    },
    Heartbeat {
        session_id: String,
        state: RunnerState,
        timestamp_ms: i64,
    },
    TurnCompleted {
        session_id: String,
        turn_id: String,
        response_text: String,
        usage: Option<HarnessUsage>,
        timestamp_ms: i64,
    },
    TurnCancelled {
        session_id: String,
        turn_id: String,
        reason: String,
        timestamp_ms: i64,
    },
    TurnFailed {
        session_id: String,
        turn_id: String,
        message: String,
        retryable: bool,
        timestamp_ms: i64,
    },
    SessionStopped {
        session_id: String,
        reason: String,
        timestamp_ms: i64,
    },
}

impl RunnerEvent {
    /// Convert this event to a JSON object suitable for `rh-wire` session event batching.
    pub fn to_wire_json(&self) -> JsonValue {
        serde_json::to_value(self).unwrap_or_else(|_| json!({}))
    }
}

/// Encode `events` into one or more wire batches obeying `MAX_SESSION_EVENT_BATCH_EVENTS` (100)
/// and `MAX_SESSION_EVENT_REQUEST_BYTES` (10 MiB) via [`encode_session_event_batch_checked`].
pub fn frame_event_batches(events: &[RunnerEvent]) -> Result<Vec<Vec<u8>>, RunnerSupervisorError> {
    if events.is_empty() {
        return Ok(Vec::new());
    }

    let mut batches = Vec::new();
    let mut current: Vec<JsonValue> = Vec::new();
    // Track approximate serialized byte budget: opening '[' + closing ']' + commas.
    let mut current_bytes: usize = 2;

    for event in events {
        let value = event.to_wire_json();
        // Validate single event against the 10 MiB limit first.
        let single_len = serde_json::to_vec(&value)
            .map_err(|err| WireError::Serialization(err.to_string()))?
            .len();
        if single_len + 2 > MAX_SESSION_EVENT_REQUEST_BYTES {
            return Err(WireError::PayloadTooLarge {
                bytes: single_len + 2,
                max: MAX_SESSION_EVENT_REQUEST_BYTES,
            }
            .into());
        }

        let sep = usize::from(!current.is_empty());
        let would_exceed_count = current.len() >= MAX_SESSION_EVENT_BATCH_EVENTS;
        let would_exceed_bytes = current_bytes + sep + single_len > MAX_SESSION_EVENT_REQUEST_BYTES;

        if !current.is_empty() && (would_exceed_count || would_exceed_bytes) {
            batches.push(encode_session_event_batch_checked(&current)?);
            current.clear();
            current_bytes = 2;
        }

        let added_sep = usize::from(!current.is_empty());
        current_bytes += added_sep + single_len;
        current.push(value);
    }

    if !current.is_empty() {
        batches.push(encode_session_event_batch_checked(&current)?);
    }

    Ok(batches)
}

/// Response returned by the server's `POST /v1/sessions/{session_id}/recovery/admit` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryAdmissionResult {
    pub admitted: bool,
    pub recovery_id: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request recovery admission from the control-plane server before starting a recovery turn.
pub async fn admit_recovery(
    client: &reqwest::Client,
    server_base_url: &str,
    session_id: &str,
    recovery_id: &str,
) -> Result<RecoveryAdmissionResult, RunnerSupervisorError> {
    let base = server_base_url.trim_end_matches('/');
    let url = format!("{base}/v1/sessions/{session_id}/recovery/admit");
    let resp = client
        .post(&url)
        .query(&[("recovery_id", recovery_id)])
        .timeout(Duration::from_secs(10))
        .send()
        .await?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(RunnerSupervisorError::RecoveryAdmissionFailed {
            session_id: session_id.to_string(),
            reason: format!("HTTP {status}: {body}"),
        });
    }

    let payload: JsonValue = resp.json().await?;
    let admitted = payload
        .get("admitted")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let reason = payload
        .get("reason")
        .and_then(JsonValue::as_str)
        .map(str::to_string);

    Ok(RecoveryAdmissionResult {
        admitted,
        recovery_id: recovery_id.to_string(),
        reason,
    })
}

struct ActiveTurnState {
    turn_id: String,
    cancelled: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    join_handle: Option<JoinHandle<()>>,
}

struct SessionRuntime {
    config: RunnerSessionConfig,
    system_prompt: String,
    state: RwLock<RunnerState>,
    events_tx: broadcast::Sender<RunnerEvent>,
    pending_inputs: Mutex<VecDeque<RunnerTurnRequest>>,
    active_turn: Mutex<Option<ActiveTurnState>>,
    process_guard: Mutex<Option<ProcessTreeGuard>>,
    last_heartbeat: RwLock<Instant>,
    last_activity: RwLock<Instant>,
    turn_history: Mutex<Vec<HarnessTurnReceipt>>,
}

/// Public handle to a supervised runner session.
#[derive(Clone)]
pub struct RunnerHandle {
    session_id: String,
    runtime: Arc<SessionRuntime>,
}

impl std::fmt::Debug for RunnerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerHandle")
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl RunnerHandle {
    /// Session identifier.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Composed system prompt computed for this session.
    pub fn system_prompt(&self) -> &str {
        &self.runtime.system_prompt
    }

    /// Current lifecycle state snapshot.
    pub async fn state(&self) -> RunnerState {
        *self.runtime.state.read().await
    }

    /// Subscribe to live [`RunnerEvent`] notifications for this session.
    pub fn subscribe(&self) -> broadcast::Receiver<RunnerEvent> {
        self.runtime.events_tx.subscribe()
    }

    /// Attach a child process tree guard for clean shutdown termination via `rh-pty`.
    pub async fn attach_process_guard(&self, guard: ProcessTreeGuard) {
        let mut slot = self.runtime.process_guard.lock().await;
        *slot = Some(guard);
    }

    /// Queue a pending turn request to be drained after the active turn finishes.
    pub async fn enqueue_pending_input(&self, req: RunnerTurnRequest) -> usize {
        let mut q = self.runtime.pending_inputs.lock().await;
        q.push_back(req);
        q.len()
    }

    /// Number of queued pending inputs waiting for execution.
    pub async fn pending_input_count(&self) -> usize {
        self.runtime.pending_inputs.lock().await.len()
    }

    /// Record a heartbeat and emit a [`RunnerEvent::Heartbeat`] event.
    pub async fn record_heartbeat(&self) {
        let now = Instant::now();
        *self.runtime.last_heartbeat.write().await = now;
        let state = *self.runtime.state.read().await;
        let _ = self.runtime.events_tx.send(RunnerEvent::Heartbeat {
            session_id: self.session_id.clone(),
            state,
            timestamp_ms: Utc::now().timestamp_millis(),
        });
    }

    /// Return elapsed idle duration since the last turn activity.
    pub async fn idle_duration(&self) -> Duration {
        self.runtime.last_activity.read().await.elapsed()
    }

    /// Whether the session is currently `Idle` and has exceeded its configured `idle_timeout`.
    pub async fn is_idle_expired(&self) -> bool {
        let state = *self.runtime.state.read().await;
        state == RunnerState::Idle
            && self.runtime.last_activity.read().await.elapsed() >= self.runtime.config.idle_timeout
    }

    /// Return completed turn receipts recorded for this session.
    pub async fn turn_history(&self) -> Vec<HarnessTurnReceipt> {
        self.runtime.turn_history.lock().await.clone()
    }
}

/// Supervises runner sessions, turn execution, cancellation, heartbeats, and teardown.
pub struct RunnerSupervisor {
    adapters: RwLock<HashMap<String, Arc<dyn HarnessAdapter>>>,
    sessions: RwLock<HashMap<String, Arc<SessionRuntime>>>,
    http_client: reqwest::Client,
}

impl Default for RunnerSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl RunnerSupervisor {
    /// Construct an empty [`RunnerSupervisor`].
    pub fn new() -> Self {
        Self {
            adapters: RwLock::new(HashMap::new()),
            sessions: RwLock::new(HashMap::new()),
            http_client: reqwest::Client::new(),
        }
    }

    /// Register a [`HarnessAdapter`] under its `harness_id()` (and optionally aliases).
    pub async fn register_adapter(&self, adapter: Arc<dyn HarnessAdapter>) {
        let id = adapter.harness_id().to_string();
        self.adapters.write().await.insert(id, adapter);
    }

    /// Register an adapter under an explicit key (e.g. an alias or test harness name).
    pub async fn register_adapter_as(
        &self,
        harness_key: impl Into<String>,
        adapter: Arc<dyn HarnessAdapter>,
    ) {
        self.adapters
            .write()
            .await
            .insert(harness_key.into(), adapter);
    }

    async fn resolve_adapter(
        &self,
        harness: &str,
    ) -> Result<Arc<dyn HarnessAdapter>, RunnerSupervisorError> {
        let adapters = self.adapters.read().await;
        if let Some(found) = adapters.get(harness) {
            return Ok(Arc::clone(found));
        }
        if let Some(canonical) = rh_core::canonicalize_harness(Some(harness))
            && let Some(found) = adapters.get(&canonical)
        {
            return Ok(Arc::clone(found));
        }
        Err(RunnerSupervisorError::AdapterNotRegistered(
            harness.to_string(),
        ))
    }

    /// Create and register a supervised runner session, composing its system instructions.
    pub async fn create_session(
        &self,
        config: RunnerSessionConfig,
    ) -> Result<RunnerHandle, RunnerSupervisorError> {
        let mut sessions = self.sessions.write().await;
        if sessions.contains_key(&config.session_id) {
            return Err(RunnerSupervisorError::SessionAlreadyExists(
                config.session_id,
            ));
        }

        let system_prompt = config.compose_system_prompt(None);
        let (events_tx, _) = broadcast::channel(DEFAULT_EVENT_CHANNEL_CAPACITY);
        let now = Instant::now();
        let session_id = config.session_id.clone();
        let harness = config.harness.clone();

        let runtime = Arc::new(SessionRuntime {
            config,
            system_prompt,
            state: RwLock::new(RunnerState::Idle),
            events_tx: events_tx.clone(),
            pending_inputs: Mutex::new(VecDeque::new()),
            active_turn: Mutex::new(None),
            process_guard: Mutex::new(None),
            last_heartbeat: RwLock::new(now),
            last_activity: RwLock::new(now),
            turn_history: Mutex::new(Vec::new()),
        });

        sessions.insert(session_id.clone(), Arc::clone(&runtime));
        let _ = events_tx.send(RunnerEvent::SessionStarted {
            session_id: session_id.clone(),
            harness,
            timestamp_ms: Utc::now().timestamp_millis(),
        });

        Ok(RunnerHandle {
            session_id,
            runtime,
        })
    }

    /// Look up an existing session handle.
    pub async fn get_handle(&self, session_id: &str) -> Option<RunnerHandle> {
        let sessions = self.sessions.read().await;
        sessions.get(session_id).map(|runtime| RunnerHandle {
            session_id: session_id.to_string(),
            runtime: Arc::clone(runtime),
        })
    }

    /// List all supervised session ids and their current states.
    pub async fn list_sessions(&self) -> Vec<(String, RunnerState)> {
        let sessions = self.sessions.read().await;
        let mut out = Vec::with_capacity(sessions.len());
        for (id, rt) in sessions.iter() {
            let state = *rt.state.read().await;
            out.push((id.clone(), state));
        }
        out
    }

    /// Check recovery admission if configured on the session; returns `true` when admitted
    /// or when admission is not required.
    pub async fn check_recovery_admission(
        &self,
        session_id: &str,
    ) -> Result<bool, RunnerSupervisorError> {
        let runtime = self.require_runtime(session_id).await?;
        if !runtime.config.require_recovery_admission {
            return Ok(true);
        }
        let Some(recovery_id) = runtime.config.recovery_id.as_deref() else {
            return Ok(false);
        };
        let Some(base_url) = runtime.config.server_base_url.as_deref() else {
            return Err(RunnerSupervisorError::RecoveryAdmissionFailed {
                session_id: session_id.to_string(),
                reason: "server_base_url is not configured".to_string(),
            });
        };
        let res = admit_recovery(&self.http_client, base_url, session_id, recovery_id).await?;
        Ok(res.admitted)
    }

    /// Start executing a turn in the background. If a turn is already running, callers can
    /// enqueue pending input with [`RunnerHandle::enqueue_pending_input`] or await completion.
    pub async fn start_turn(
        &self,
        session_id: &str,
        req: RunnerTurnRequest,
    ) -> Result<(), RunnerSupervisorError> {
        let runtime = self.require_runtime(session_id).await?;
        {
            let state = *runtime.state.read().await;
            if state.is_terminal() {
                return Err(RunnerSupervisorError::SessionStopped {
                    session_id: session_id.to_string(),
                });
            }
        }

        let adapter = self.resolve_adapter(&runtime.config.harness).await?;
        let launch_req = build_launch_request(&runtime, &req);
        adapter.validate_launch(&launch_req)?;

        let mut active_slot = runtime.active_turn.lock().await;
        if active_slot.is_some() {
            return Err(RunnerSupervisorError::TurnAlreadyRunning {
                session_id: session_id.to_string(),
            });
        }

        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());
        *runtime.state.write().await = RunnerState::Running;
        *runtime.last_activity.write().await = Instant::now();

        let turn_id = req.turn_id.clone();
        let rt_clone = Arc::clone(&runtime);
        let cancel_flag = Arc::clone(&cancelled);
        let notify_clone = Arc::clone(&cancel_notify);
        let sid = session_id.to_string();

        let join_handle = tokio::spawn(async move {
            run_turn_loop(rt_clone, adapter, req, cancel_flag, notify_clone).await;
            debug!(session_id = %sid, "supervised turn loop exited");
        });

        *active_slot = Some(ActiveTurnState {
            turn_id,
            cancelled,
            cancel_notify,
            join_handle: Some(join_handle),
        });

        Ok(())
    }

    /// Queue a pending turn input; if the session is currently idle, immediately start it.
    pub async fn submit_or_enqueue(
        &self,
        session_id: &str,
        req: RunnerTurnRequest,
    ) -> Result<bool, RunnerSupervisorError> {
        let runtime = self.require_runtime(session_id).await?;
        let is_running = {
            let state = *runtime.state.read().await;
            if state.is_terminal() {
                return Err(RunnerSupervisorError::SessionStopped {
                    session_id: session_id.to_string(),
                });
            }
            state == RunnerState::Running || state == RunnerState::Interrupting
        };

        if is_running {
            runtime.pending_inputs.lock().await.push_back(req);
            Ok(false)
        } else {
            self.start_turn(session_id, req).await?;
            Ok(true)
        }
    }

    /// Interrupt the currently running turn (if any), cancelling the adapter and waking the task.
    pub async fn interrupt_turn(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> Result<bool, RunnerSupervisorError> {
        let runtime = self.require_runtime(session_id).await?;
        let (turn_id, cancelled, cancel_notify) = {
            let active = runtime.active_turn.lock().await;
            match active.as_ref() {
                Some(t) => (
                    t.turn_id.clone(),
                    Arc::clone(&t.cancelled),
                    Arc::clone(&t.cancel_notify),
                ),
                None => return Ok(false),
            }
        };

        *runtime.state.write().await = RunnerState::Interrupting;
        cancelled.store(true, Ordering::SeqCst);
        cancel_notify.notify_waiters();

        if let Ok(adapter) = self.resolve_adapter(&runtime.config.harness).await
            && let Err(err) = adapter.cancel(session_id).await
        {
            warn!(session_id = %session_id, error = %err, "adapter cancel returned error");
        }

        let _ = runtime.events_tx.send(RunnerEvent::TurnCancelled {
            session_id: session_id.to_string(),
            turn_id,
            reason: reason.unwrap_or("interrupted").to_string(),
            timestamp_ms: Utc::now().timestamp_millis(),
        });

        Ok(true)
    }

    /// Wait for the active turn (and any queued pending turns) to complete.
    pub async fn wait_for_turn(&self, session_id: &str) -> Result<(), RunnerSupervisorError> {
        let runtime = self.require_runtime(session_id).await?;
        let join = {
            let mut active = runtime.active_turn.lock().await;
            active.as_mut().and_then(|t| t.join_handle.take())
        };
        if let Some(handle) = join {
            let _ = handle.await;
        }
        Ok(())
    }

    /// Stop a session cleanly: cancel any active turn, drain/clear pending inputs,
    /// terminate any attached OS process tree via `rh_pty`, and mark the session stopped.
    pub async fn stop_session(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> Result<Option<TreeSignalOutcome>, RunnerSupervisorError> {
        let runtime = self.require_runtime(session_id).await?;
        let _ = self.interrupt_turn(session_id, reason).await;

        let join = {
            let mut active = runtime.active_turn.lock().await;
            active.as_mut().and_then(|t| t.join_handle.take())
        };
        if let Some(handle) = join {
            let _ = tokio::time::timeout(DEFAULT_SHUTDOWN_GRACE, handle).await;
        }
        *runtime.active_turn.lock().await = None;
        runtime.pending_inputs.lock().await.clear();

        let outcome = terminate_attached_process(&runtime).await?;

        *runtime.state.write().await = RunnerState::Stopped;
        let _ = runtime.events_tx.send(RunnerEvent::SessionStopped {
            session_id: session_id.to_string(),
            reason: reason.unwrap_or("stopped").to_string(),
            timestamp_ms: Utc::now().timestamp_millis(),
        });

        Ok(outcome)
    }

    /// Return session IDs that are currently `Idle` past their `idle_timeout`.
    pub async fn idle_expired_sessions(&self) -> Vec<String> {
        let sessions = self.sessions.read().await;
        let mut expired = Vec::new();
        for (id, rt) in sessions.iter() {
            let state = *rt.state.read().await;
            if state == RunnerState::Idle
                && rt.last_activity.read().await.elapsed() >= rt.config.idle_timeout
            {
                expired.push(id.clone());
            }
        }
        expired
    }

    async fn require_runtime(
        &self,
        session_id: &str,
    ) -> Result<Arc<SessionRuntime>, RunnerSupervisorError> {
        self.sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| RunnerSupervisorError::SessionNotFound(session_id.to_string()))
    }
}

async fn terminate_attached_process(
    runtime: &SessionRuntime,
) -> Result<Option<TreeSignalOutcome>, RunnerSupervisorError> {
    let mut guard_opt = runtime.process_guard.lock().await.take();
    if let Some(mut guard) = guard_opt.take() {
        let outcome = tokio::task::spawn_blocking(move || {
            match terminate_tree(&mut guard, DEFAULT_SHUTDOWN_GRACE) {
                Ok(out) => Ok(out),
                Err(_) => kill_tree(&mut guard),
            }
        })
        .await
        .map_err(|e| {
            rh_pty::ProcessError::TerminateFailed(std::io::Error::other(e.to_string()))
        })??;
        return Ok(Some(outcome));
    }

    Ok(None)
}

fn build_launch_request(
    runtime: &SessionRuntime,
    turn: &RunnerTurnRequest,
) -> HarnessLaunchRequest {
    let system_prompt = if turn.per_request_instructions.is_some() {
        runtime
            .config
            .compose_system_prompt(turn.per_request_instructions.as_deref())
    } else {
        runtime.system_prompt.clone()
    };

    let mut req = HarnessLaunchRequest::new(&runtime.config.harness, &turn.prompt)
        .with_session_id(&runtime.config.session_id)
        .with_system_prompt(system_prompt)
        .with_headless(runtime.config.headless);
    req.messages = turn.messages.clone();
    req.tools = turn.tools.clone();
    req.cwd = runtime.config.cwd.clone();
    req.model_pin = runtime.config.model_pin.clone();
    req.effort_pin = runtime.config.effort_pin.clone();
    req.provider = runtime.config.provider.clone();
    req.permission_mode = runtime.config.permission_mode.clone();
    req.resume_id = runtime.config.resume_id.clone();
    req.timeout_s = turn.timeout_s;
    req
}

async fn run_turn_loop(
    runtime: Arc<SessionRuntime>,
    adapter: Arc<dyn HarnessAdapter>,
    initial_req: RunnerTurnRequest,
    cancelled: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) {
    let mut current_req = Some(initial_req);

    while let Some(req) = current_req.take() {
        if cancelled.load(Ordering::SeqCst) {
            break;
        }

        let turn_id = req.turn_id.clone();
        let session_id = runtime.config.session_id.clone();
        *runtime.last_activity.write().await = Instant::now();
        let _ = runtime.events_tx.send(RunnerEvent::TurnStarted {
            session_id: session_id.clone(),
            turn_id: turn_id.clone(),
            timestamp_ms: Utc::now().timestamp_millis(),
        });

        let launch_req = build_launch_request(&runtime, &req);
        let outcome = tokio::select! {
            biased;
            _ = cancel_notify.notified() => Err(HarnessError::TransportClosed {
                message: "turn cancelled".to_string(),
                replay_safe: false,
            }),
            res = adapter.run_turn(&launch_req) => res,
        };

        if cancelled.load(Ordering::SeqCst) {
            *runtime.last_activity.write().await = Instant::now();
            break;
        }

        match outcome {
            Ok(receipt) => {
                for ev in &receipt.events {
                    let _ = runtime.events_tx.send(RunnerEvent::HarnessEvent {
                        session_id: session_id.clone(),
                        turn_id: turn_id.clone(),
                        event: ev.clone(),
                    });
                }
                let response_text = receipt.response_text.clone();
                let usage = receipt.usage.clone();
                runtime.turn_history.lock().await.push(receipt);
                *runtime.last_activity.write().await = Instant::now();

                let _ = runtime.events_tx.send(RunnerEvent::TurnCompleted {
                    session_id: session_id.clone(),
                    turn_id,
                    response_text,
                    usage,
                    timestamp_ms: Utc::now().timestamp_millis(),
                });
            }
            Err(err) => {
                *runtime.last_activity.write().await = Instant::now();
                let retryable = matches!(
                    err,
                    HarnessError::Timeout { .. }
                        | HarnessError::TransportClosed {
                            replay_safe: true,
                            ..
                        }
                );
                let _ = runtime.events_tx.send(RunnerEvent::TurnFailed {
                    session_id: session_id.clone(),
                    turn_id,
                    message: err.to_string(),
                    retryable,
                    timestamp_ms: Utc::now().timestamp_millis(),
                });
                *runtime.state.write().await = RunnerState::Failed;
                *runtime.active_turn.lock().await = None;
                return;
            }
        }

        // Drain next queued pending input if present and not cancelled.
        let (next_req, remaining) = {
            let mut queue = runtime.pending_inputs.lock().await;
            let next = queue.pop_front();
            (next, queue.len())
        };
        if let Some(next) = next_req {
            let _ = runtime.events_tx.send(RunnerEvent::PendingInputDrained {
                session_id: session_id.clone(),
                turn_id: next.turn_id.clone(),
                remaining,
            });
            current_req = Some(next);
        }
    }

    let current_state = *runtime.state.read().await;
    if !current_state.is_terminal() {
        *runtime.state.write().await = RunnerState::Idle;
    }
    *runtime.active_turn.lock().await = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use rh_core::{HarnessCapabilities, ReportedIdentityStatus};
    use rh_harnesses::BoxFuture;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    struct MockHarnessAdapter {
        id: String,
        delay: Duration,
        cancel_called: Arc<AtomicBool>,
    }

    impl MockHarnessAdapter {
        fn new(id: &str, delay: Duration) -> Self {
            Self {
                id: id.to_string(),
                delay,
                cancel_called: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl HarnessAdapter for MockHarnessAdapter {
        fn harness_id(&self) -> &str {
            &self.id
        }

        fn capabilities(&self) -> Option<HarnessCapabilities> {
            rh_core::harness_capabilities(&self.id)
        }

        fn validate_launch(&self, _req: &HarnessLaunchRequest) -> Result<(), HarnessError> {
            Ok(())
        }

        fn run_turn<'a>(
            &'a self,
            req: &'a HarnessLaunchRequest,
        ) -> BoxFuture<'a, Result<HarnessTurnReceipt, HarnessError>> {
            Box::pin(async move {
                if !self.delay.is_zero() {
                    tokio::time::sleep(self.delay).await;
                }
                let mut receipt = HarnessTurnReceipt::from_request(req);
                receipt.response_text = format!("echo:{}", req.prompt);
                receipt.events = vec![
                    HarnessEvent::TextDelta {
                        text: receipt.response_text.clone(),
                    },
                    HarnessEvent::TurnComplete {
                        response: receipt.response_text.clone(),
                        usage: None,
                    },
                ];
                receipt.model_status = ReportedIdentityStatus::Unverified;
                Ok(receipt)
            })
        }

        fn cancel<'a>(&'a self, _session_id: &'a str) -> BoxFuture<'a, Result<bool, HarnessError>> {
            Box::pin(async move {
                self.cancel_called.store(true, Ordering::SeqCst);
                Ok(true)
            })
        }
    }

    #[tokio::test]
    async fn supervisor_executes_turn_and_drains_pending_queue() {
        let supervisor = RunnerSupervisor::new();
        let adapter = Arc::new(MockHarnessAdapter::new(
            "claude-sdk",
            Duration::from_millis(25),
        ));
        supervisor.register_adapter(adapter).await;

        let spec = AgentSpec {
            instructions: Some("You are a concise assistant.".to_string()),
            spawn: true,
            ..AgentSpec::default()
        };

        let config = RunnerSessionConfig::new("ses_1", "agent_1", "claude-sdk", spec);
        let handle = supervisor.create_session(config).await.unwrap();
        assert!(
            handle
                .system_prompt()
                .contains("You are a concise assistant.")
        );
        assert!(handle.system_prompt().contains("sys_read_inbox"));

        let mut rx = handle.subscribe();
        supervisor
            .start_turn("ses_1", RunnerTurnRequest::new("first").with_turn_id("t1"))
            .await
            .unwrap();
        let started_immediately = supervisor
            .submit_or_enqueue("ses_1", RunnerTurnRequest::new("second").with_turn_id("t2"))
            .await
            .unwrap();
        assert!(!started_immediately);

        supervisor.wait_for_turn("ses_1").await.unwrap();
        assert_eq!(handle.state().await, RunnerState::Idle);

        let history = handle.turn_history().await;
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].response_text, "echo:first");
        assert_eq!(history[1].response_text, "echo:second");

        let mut seen_drained = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, RunnerEvent::PendingInputDrained { .. }) {
                seen_drained = true;
            }
        }
        assert!(seen_drained);
    }

    #[tokio::test]
    async fn supervisor_cancels_running_turn_and_stops_cleanly() {
        let supervisor = RunnerSupervisor::new();
        let adapter = Arc::new(MockHarnessAdapter::new("codex", Duration::from_secs(5)));
        let cancel_called = Arc::clone(&adapter.cancel_called);
        supervisor.register_adapter(adapter).await;

        let config =
            RunnerSessionConfig::new("ses_cancel", "agent_1", "codex", AgentSpec::default());
        let handle = supervisor.create_session(config).await.unwrap();
        let mut rx = handle.subscribe();

        supervisor
            .start_turn(
                "ses_cancel",
                RunnerTurnRequest::new("long task").with_turn_id("t_cancel"),
            )
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            supervisor
                .interrupt_turn("ses_cancel", Some("user_abort"))
                .await
                .unwrap()
        );
        supervisor.wait_for_turn("ses_cancel").await.unwrap();
        assert!(cancel_called.load(Ordering::SeqCst));
        assert_eq!(handle.state().await, RunnerState::Idle);

        supervisor
            .stop_session("ses_cancel", Some("shutdown"))
            .await
            .unwrap();
        assert_eq!(handle.state().await, RunnerState::Stopped);

        let mut saw_cancel = false;
        let mut saw_stop = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                RunnerEvent::TurnCancelled { .. } => saw_cancel = true,
                RunnerEvent::SessionStopped { .. } => saw_stop = true,
                _ => {}
            }
        }
        assert!(saw_cancel && saw_stop);
    }

    #[test]
    fn frame_event_batches_respects_100_event_and_10mib_limits() {
        let events: Vec<RunnerEvent> = (0..205)
            .map(|i| RunnerEvent::Heartbeat {
                session_id: "ses_batch".to_string(),
                state: RunnerState::Running,
                timestamp_ms: i,
            })
            .collect();
        let batches = frame_event_batches(&events).unwrap();
        assert_eq!(batches.len(), 3);

        let decoded_0: Vec<JsonValue> = serde_json::from_slice(&batches[0]).unwrap();
        let decoded_1: Vec<JsonValue> = serde_json::from_slice(&batches[1]).unwrap();
        let decoded_2: Vec<JsonValue> = serde_json::from_slice(&batches[2]).unwrap();
        assert_eq!(decoded_0.len(), 100);
        assert_eq!(decoded_1.len(), 100);
        assert_eq!(decoded_2.len(), 5);

        // Two 6 MiB events must split across two batches to stay under 10 MiB per batch.
        let big = "x".repeat(6 * 1024 * 1024);
        let big_events = vec![
            RunnerEvent::TurnCompleted {
                session_id: "s".to_string(),
                turn_id: "t1".to_string(),
                response_text: big.clone(),
                usage: None,
                timestamp_ms: 1,
            },
            RunnerEvent::TurnCompleted {
                session_id: "s".to_string(),
                turn_id: "t2".to_string(),
                response_text: big,
                usage: None,
                timestamp_ms: 2,
            },
        ];
        let big_batches = frame_event_batches(&big_events).unwrap();
        assert_eq!(big_batches.len(), 2);
        assert!(big_batches[0].len() <= MAX_SESSION_EVENT_REQUEST_BYTES);
        assert!(big_batches[1].len() <= MAX_SESSION_EVENT_REQUEST_BYTES);
    }

    #[tokio::test]
    async fn recovery_admission_posts_to_server_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = socket.split();
            let mut lines = BufReader::new(reader).lines();
            let request_line = lines.next_line().await.unwrap().unwrap();
            assert!(
                request_line
                    .starts_with("POST /v1/sessions/ses_rec/recovery/admit?recovery_id=rec_42")
            );
            while let Ok(Some(line)) = lines.next_line().await {
                if line.is_empty() {
                    break;
                }
            }
            let body = r#"{"admitted":true,"reason":"ok"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            writer.write_all(resp.as_bytes()).await.unwrap();
        });

        let supervisor = RunnerSupervisor::new();
        let mut cfg = RunnerSessionConfig::new("ses_rec", "agent_1", "codex", AgentSpec::default());
        cfg.server_base_url = Some(format!("http://{addr}"));
        cfg.recovery_id = Some("rec_42".to_string());
        cfg.require_recovery_admission = true;
        supervisor.create_session(cfg).await.unwrap();

        let admitted = supervisor
            .check_recovery_admission("ses_rec")
            .await
            .unwrap();
        assert!(admitted);
        server.await.unwrap();
    }
}

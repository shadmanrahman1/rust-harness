//! Sub-agent session orchestration, fan-out bounds, sharing isolation, and inbox wakeups.
//!
//! Mirrors `omnigent/server/routes/_sessions/orchestration.py`,
//! `omnigent/runtime/prompt.py` (`SUBAGENT_WAKE_NOTICE_SHAPE`), and
//! `omnigent/policies/builtins/orchestration.py`.

use std::collections::HashMap;
use std::path::PathBuf;

use chrono::Utc;
use rh_core::SharePolicy;
use rh_policy::workspace_sharing_blocked;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use thiserror::Error;
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

/// Default maximum sub-agent nesting depth (root = 0).
pub const DEFAULT_MAX_DEPTH: usize = 4;

/// Default maximum direct child sessions per parent session.
pub const DEFAULT_MAX_CHILDREN_PER_PARENT: usize = 16;

/// Default maximum total sessions tracked in a single orchestrator instance.
pub const DEFAULT_MAX_TOTAL_SESSIONS: usize = 128;

/// Default broadcast channel capacity for wakeup notifications.
pub const DEFAULT_WAKEUP_CHANNEL_CAPACITY: usize = 256;

/// Errors returned by [`SessionOrchestrator`].
#[derive(Debug, Error)]
pub enum OrchestrationError {
    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("session already registered: {0}")]
    SessionAlreadyExists(String),

    #[error("orchestration denied: {0}")]
    Denied(String),
}

/// Admission decision returned by orchestration policy and bound checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum OrchestrationDecision {
    Allowed,
    Denied { reason: String },
}

impl OrchestrationDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Allowed => None,
            Self::Denied { reason } => Some(reason.as_str()),
        }
    }
}

/// Bounds governing sub-agent fan-out and nesting depth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestrationLimits {
    pub max_depth: usize,
    pub max_children_per_parent: usize,
    pub max_total_sessions: usize,
}

impl Default for OrchestrationLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_children_per_parent: DEFAULT_MAX_CHILDREN_PER_PARENT,
            max_total_sessions: DEFAULT_MAX_TOTAL_SESSIONS,
        }
    }
}

/// Execution status of a child sub-agent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildSessionStatus {
    Pending,
    Running,
    Blocked,
    Completed,
    Failed,
    Cancelled,
}

impl ChildSessionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Blocked => "blocked",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

/// Specification for spawning a new child sub-agent session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentSpawnSpec {
    pub parent_session_id: String,
    pub child_session_id: Option<String>,
    pub agent_name: String,
    pub title: Option<String>,
    pub harness: Option<String>,
    pub instructions: Option<String>,
    pub share_policy: SharePolicy,
    pub pass_history: bool,
    pub isolated_workspace: Option<PathBuf>,
    pub can_spawn_children: bool,
    pub declared_agents: Vec<String>,
}

impl SubagentSpawnSpec {
    /// Construct a minimal spawn spec under `parent_session_id` for `agent_name`.
    pub fn new(parent_session_id: impl Into<String>, agent_name: impl Into<String>) -> Self {
        Self {
            parent_session_id: parent_session_id.into(),
            child_session_id: None,
            agent_name: agent_name.into(),
            title: None,
            harness: None,
            instructions: None,
            share_policy: SharePolicy::None,
            pass_history: false,
            isolated_workspace: None,
            can_spawn_children: false,
            declared_agents: Vec::new(),
        }
    }
}

/// Public status record for a registered root or child session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildSessionRecord {
    pub session_id: String,
    pub parent_session_id: Option<String>,
    pub root_session_id: String,
    pub depth: usize,
    pub agent_name: String,
    pub title: String,
    pub harness: Option<String>,
    pub share_policy: SharePolicy,
    pub isolated_workspace: Option<PathBuf>,
    pub status: ChildSessionStatus,
    pub unread_inbox_count: usize,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub summary: Option<String>,
}

/// Kind of message routed between parent, child, and sibling sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubagentMessageKind {
    Task,
    Result,
    PeerMessage,
    WakeNotice,
    StatusUpdate,
}

/// Message delivered into a session's orchestration inbox.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubagentMessage {
    pub id: String,
    pub from_session_id: String,
    pub to_session_id: String,
    pub kind: SubagentMessageKind,
    pub content: String,
    pub metadata: JsonValue,
    pub created_at_ms: i64,
    pub read: bool,
}

/// Wakeup notification emitted when a child completes or a peer message wakes a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeupNotification {
    pub target_session_id: String,
    pub child_session_id: String,
    pub agent_name: String,
    pub title: String,
    pub status: ChildSessionStatus,
    pub pending_count: usize,
    pub notice_text: String,
}

struct SessionNode {
    record: ChildSessionRecord,
    can_spawn_children: bool,
    declared_agents: Vec<String>,
    children: Vec<String>,
    inbox: Vec<SubagentMessage>,
}

/// Coordinates parent-child spawning, sibling/parent-child messaging, fan-out bounds,
/// sharing/isolation rules, and wakeup notifications.
pub struct SessionOrchestrator {
    limits: OrchestrationLimits,
    sessions: RwLock<HashMap<String, SessionNode>>,
    wakeup_tx: broadcast::Sender<WakeupNotification>,
}

impl Default for SessionOrchestrator {
    fn default() -> Self {
        Self::new(OrchestrationLimits::default())
    }
}

impl SessionOrchestrator {
    /// Create a [`SessionOrchestrator`] with the given fan-out and depth bounds.
    pub fn new(limits: OrchestrationLimits) -> Self {
        let (wakeup_tx, _) = broadcast::channel(DEFAULT_WAKEUP_CHANNEL_CAPACITY);
        Self {
            limits,
            sessions: RwLock::new(HashMap::new()),
            wakeup_tx,
        }
    }

    /// Subscribe to wakeup notifications emitted by child completion or inbox messages.
    pub fn subscribe_wakeups(&self) -> broadcast::Receiver<WakeupNotification> {
        self.wakeup_tx.subscribe()
    }

    /// Register a root session (depth 0) before spawning sub-agents under it.
    pub async fn register_root_session(
        &self,
        session_id: impl Into<String>,
        agent_name: impl Into<String>,
        share_policy: SharePolicy,
        can_spawn_children: bool,
        declared_agents: Vec<String>,
    ) -> Result<ChildSessionRecord, OrchestrationError> {
        let sid = session_id.into();
        let name = agent_name.into();
        let mut map = self.sessions.write().await;
        if map.contains_key(&sid) {
            return Err(OrchestrationError::SessionAlreadyExists(sid));
        }
        let now = Utc::now().timestamp_millis();
        let record = ChildSessionRecord {
            session_id: sid.clone(),
            parent_session_id: None,
            root_session_id: sid.clone(),
            depth: 0,
            agent_name: name.clone(),
            title: name,
            harness: None,
            share_policy,
            isolated_workspace: None,
            status: ChildSessionStatus::Running,
            unread_inbox_count: 0,
            created_at_ms: now,
            updated_at_ms: now,
            summary: None,
        };
        map.insert(
            sid,
            SessionNode {
                record: record.clone(),
                can_spawn_children,
                declared_agents,
                children: Vec::new(),
                inbox: Vec::new(),
            },
        );
        Ok(record)
    }

    /// Check whether spawning `spec` is permitted without mutating state.
    pub async fn evaluate_spawn(&self, spec: &SubagentSpawnSpec) -> OrchestrationDecision {
        let map = self.sessions.read().await;
        evaluate_spawn_locked(&map, &self.limits, spec)
    }

    /// Spawn a child sub-agent session under `spec.parent_session_id`, enforcing fan-out
    /// limits, depth limits, declared agent allow-lists, and sharing/isolation rules.
    pub async fn spawn_child(
        &self,
        spec: SubagentSpawnSpec,
    ) -> Result<ChildSessionRecord, OrchestrationError> {
        let mut map = self.sessions.write().await;
        if let OrchestrationDecision::Denied { reason } =
            evaluate_spawn_locked(&map, &self.limits, &spec)
        {
            return Err(OrchestrationError::Denied(reason));
        }

        let child_id = spec
            .child_session_id
            .clone()
            .unwrap_or_else(|| format!("ses_{}", Uuid::new_v4().simple()));
        if map.contains_key(&child_id) {
            return Err(OrchestrationError::SessionAlreadyExists(child_id));
        }

        let (root_id, child_depth) = {
            let parent = map.get(&spec.parent_session_id).ok_or_else(|| {
                OrchestrationError::SessionNotFound(spec.parent_session_id.clone())
            })?;
            (
                parent.record.root_session_id.clone(),
                parent.record.depth + 1,
            )
        };

        let now = Utc::now().timestamp_millis();
        let title = spec
            .title
            .clone()
            .unwrap_or_else(|| spec.agent_name.clone());
        let record = ChildSessionRecord {
            session_id: child_id.clone(),
            parent_session_id: Some(spec.parent_session_id.clone()),
            root_session_id: root_id,
            depth: child_depth,
            agent_name: spec.agent_name.clone(),
            title,
            harness: spec.harness.clone(),
            share_policy: spec.share_policy,
            isolated_workspace: spec.isolated_workspace.clone(),
            status: ChildSessionStatus::Running,
            unread_inbox_count: 0,
            created_at_ms: now,
            updated_at_ms: now,
            summary: None,
        };

        let mut initial_inbox = Vec::new();
        if let Some(instructions) = &spec.instructions
            && !instructions.trim().is_empty()
        {
            initial_inbox.push(SubagentMessage {
                id: format!("msg_{}", Uuid::new_v4().simple()),
                from_session_id: spec.parent_session_id.clone(),
                to_session_id: child_id.clone(),
                kind: SubagentMessageKind::Task,
                content: instructions.clone(),
                metadata: json!({"pass_history": spec.pass_history}),
                created_at_ms: now,
                read: false,
            });
        }
        let unread_count = initial_inbox.len();
        let mut final_record = record;
        final_record.unread_inbox_count = unread_count;

        if let Some(parent_node) = map.get_mut(&spec.parent_session_id) {
            parent_node.children.push(child_id.clone());
        }
        map.insert(
            child_id,
            SessionNode {
                record: final_record.clone(),
                can_spawn_children: spec.can_spawn_children,
                declared_agents: spec.declared_agents,
                children: Vec::new(),
                inbox: initial_inbox,
            },
        );

        Ok(final_record)
    }

    /// Route a message between two sessions in the same orchestration tree (parent<->child
    /// or sibling<->sibling) and emit a wakeup notification for the recipient.
    pub async fn send_message(
        &self,
        from_session_id: &str,
        to_session_id: &str,
        kind: SubagentMessageKind,
        content: impl Into<String>,
        metadata: JsonValue,
    ) -> Result<SubagentMessage, OrchestrationError> {
        let mut map = self.sessions.write().await;
        let decision = evaluate_message_locked(&map, from_session_id, to_session_id);
        if let OrchestrationDecision::Denied { reason } = decision {
            return Err(OrchestrationError::Denied(reason));
        }

        let sender_record = map
            .get(from_session_id)
            .ok_or_else(|| OrchestrationError::SessionNotFound(from_session_id.to_string()))?
            .record
            .clone();

        let now = Utc::now().timestamp_millis();
        let msg = SubagentMessage {
            id: format!("msg_{}", Uuid::new_v4().simple()),
            from_session_id: from_session_id.to_string(),
            to_session_id: to_session_id.to_string(),
            kind,
            content: content.into(),
            metadata,
            created_at_ms: now,
            read: false,
        };

        let recipient = map
            .get_mut(to_session_id)
            .ok_or_else(|| OrchestrationError::SessionNotFound(to_session_id.to_string()))?;
        recipient.inbox.push(msg.clone());
        recipient.record.unread_inbox_count = recipient.inbox.iter().filter(|m| !m.read).count();
        recipient.record.updated_at_ms = now;
        let pending_count = recipient.record.unread_inbox_count;

        let notice = WakeupNotification {
            target_session_id: to_session_id.to_string(),
            child_session_id: sender_record.session_id.clone(),
            agent_name: sender_record.agent_name.clone(),
            title: sender_record.title.clone(),
            status: sender_record.status,
            pending_count,
            notice_text: format_wake_notice(
                &sender_record.agent_name,
                &sender_record.title,
                sender_record.status,
                pending_count,
            ),
        };
        let _ = self.wakeup_tx.send(notice);

        Ok(msg)
    }

    /// Update a child session's status; if it transitions to terminal or `Blocked`,
    /// notify its parent via [`WakeupNotification`].
    pub async fn update_child_status(
        &self,
        session_id: &str,
        status: ChildSessionStatus,
        summary: Option<String>,
    ) -> Result<ChildSessionRecord, OrchestrationError> {
        let mut map = self.sessions.write().await;
        let now = Utc::now().timestamp_millis();
        let updated = {
            let node = map
                .get_mut(session_id)
                .ok_or_else(|| OrchestrationError::SessionNotFound(session_id.to_string()))?;
            node.record.status = status;
            node.record.updated_at_ms = now;
            if summary.is_some() {
                node.record.summary = summary.clone();
            }
            node.record.clone()
        };

        if (status.is_terminal() || status == ChildSessionStatus::Blocked)
            && let Some(parent_id) = updated.parent_session_id.as_deref()
        {
            if let Some(summary_text) = summary
                && !summary_text.trim().is_empty()
                && let Some(parent) = map.get_mut(parent_id)
            {
                parent.inbox.push(SubagentMessage {
                    id: format!("msg_{}", Uuid::new_v4().simple()),
                    from_session_id: session_id.to_string(),
                    to_session_id: parent_id.to_string(),
                    kind: SubagentMessageKind::Result,
                    content: summary_text,
                    metadata: json!({"status": status}),
                    created_at_ms: now,
                    read: false,
                });
                parent.record.unread_inbox_count = parent.inbox.iter().filter(|m| !m.read).count();
            }

            let pending_count = map
                .get(parent_id)
                .map(|p| p.record.unread_inbox_count)
                .unwrap_or(0);

            let _ = self.wakeup_tx.send(WakeupNotification {
                target_session_id: parent_id.to_string(),
                child_session_id: updated.session_id.clone(),
                agent_name: updated.agent_name.clone(),
                title: updated.title.clone(),
                status,
                pending_count,
                notice_text: format_wake_notice(
                    &updated.agent_name,
                    &updated.title,
                    status,
                    pending_count,
                ),
            });
        }

        Ok(updated)
    }

    /// Read messages from `session_id`'s inbox, optionally marking them as read.
    pub async fn read_inbox(
        &self,
        session_id: &str,
        mark_read: bool,
    ) -> Result<Vec<SubagentMessage>, OrchestrationError> {
        let mut map = self.sessions.write().await;
        let node = map
            .get_mut(session_id)
            .ok_or_else(|| OrchestrationError::SessionNotFound(session_id.to_string()))?;
        let snapshot = node.inbox.clone();
        if mark_read {
            for msg in &mut node.inbox {
                msg.read = true;
            }
            node.record.unread_inbox_count = 0;
        }
        Ok(snapshot)
    }

    /// List direct children of `parent_session_id`.
    pub async fn list_children(&self, parent_session_id: &str) -> Vec<ChildSessionRecord> {
        let map = self.sessions.read().await;
        let Some(parent) = map.get(parent_session_id) else {
            return Vec::new();
        };
        parent
            .children
            .iter()
            .filter_map(|cid| map.get(cid).map(|n| n.record.clone()))
            .collect()
    }

    /// Get status record for a session id, if registered.
    pub async fn get_status(&self, session_id: &str) -> Option<ChildSessionRecord> {
        let map = self.sessions.read().await;
        map.get(session_id).map(|n| n.record.clone())
    }
}

fn share_policy_rank(policy: SharePolicy) -> u8 {
    match policy {
        SharePolicy::None => 0,
        SharePolicy::NonPublic => 1,
        SharePolicy::Public => 2,
    }
}

fn evaluate_spawn_locked(
    map: &HashMap<String, SessionNode>,
    limits: &OrchestrationLimits,
    spec: &SubagentSpawnSpec,
) -> OrchestrationDecision {
    if map.len() >= limits.max_total_sessions {
        return OrchestrationDecision::Denied {
            reason: format!("total session limit {} reached", limits.max_total_sessions),
        };
    }

    let Some(parent) = map.get(&spec.parent_session_id) else {
        return OrchestrationDecision::Denied {
            reason: format!("parent session {:?} not found", spec.parent_session_id),
        };
    };

    if !parent.can_spawn_children {
        return OrchestrationDecision::Denied {
            reason: format!(
                "session {:?} is not permitted to spawn sub-agents",
                spec.parent_session_id
            ),
        };
    }

    let next_depth = parent.record.depth + 1;
    if next_depth > limits.max_depth {
        return OrchestrationDecision::Denied {
            reason: format!(
                "max sub-agent depth {} exceeded (requested depth {})",
                limits.max_depth, next_depth
            ),
        };
    }

    if parent.children.len() >= limits.max_children_per_parent {
        return OrchestrationDecision::Denied {
            reason: format!(
                "parent {:?} reached max children limit {}",
                spec.parent_session_id, limits.max_children_per_parent
            ),
        };
    }

    if !parent.declared_agents.is_empty()
        && !parent.declared_agents.iter().any(|a| a == &spec.agent_name)
    {
        return OrchestrationDecision::Denied {
            reason: format!(
                "agent {:?} is not in parent's declared sub-agents {:?}",
                spec.agent_name, parent.declared_agents
            ),
        };
    }

    // Sharing monotonicity: child cannot escalate visibility beyond parent's share policy.
    if share_policy_rank(spec.share_policy) > share_policy_rank(parent.record.share_policy) {
        return OrchestrationDecision::Denied {
            reason: format!(
                "child share policy {:?} exceeds parent share policy {:?}",
                spec.share_policy, parent.record.share_policy
            ),
        };
    }

    if let Some(ws) = &spec.isolated_workspace {
        let ws_str = ws.to_string_lossy();
        if workspace_sharing_blocked(Some(ws_str.as_ref())) {
            return OrchestrationDecision::Denied {
                reason: format!(
                    "workspace path {:?} is blocked from sub-agent sharing (home or root directory)",
                    ws.display()
                ),
            };
        }
    }

    OrchestrationDecision::Allowed
}

fn evaluate_message_locked(
    map: &HashMap<String, SessionNode>,
    from_session_id: &str,
    to_session_id: &str,
) -> OrchestrationDecision {
    if from_session_id == to_session_id {
        return OrchestrationDecision::Denied {
            reason: "session cannot message itself".to_string(),
        };
    }
    let Some(sender) = map.get(from_session_id) else {
        return OrchestrationDecision::Denied {
            reason: format!("sender session {from_session_id:?} not found"),
        };
    };
    let Some(recipient) = map.get(to_session_id) else {
        return OrchestrationDecision::Denied {
            reason: format!("recipient session {to_session_id:?} not found"),
        };
    };

    if sender.record.root_session_id != recipient.record.root_session_id {
        return OrchestrationDecision::Denied {
            reason: format!(
                "cross-tree messaging denied between roots {:?} and {:?}",
                sender.record.root_session_id, recipient.record.root_session_id
            ),
        };
    }

    let is_parent_child = sender.record.parent_session_id.as_deref() == Some(to_session_id)
        || recipient.record.parent_session_id.as_deref() == Some(from_session_id);
    let is_sibling = sender.record.parent_session_id.is_some()
        && sender.record.parent_session_id == recipient.record.parent_session_id;

    if !is_parent_child && !is_sibling {
        return OrchestrationDecision::Denied {
            reason: "messaging is restricted to parent-child or sibling sessions".to_string(),
        };
    }

    OrchestrationDecision::Allowed
}

fn format_wake_notice(
    agent_name: &str,
    title: &str,
    status: ChildSessionStatus,
    pending_count: usize,
) -> String {
    format!(
        "[System: sub-agent {agent_name}/{title} finished ({}) — {pending_count} results waiting in inbox. Call sys_read_inbox to collect.]",
        status.as_str()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn orchestrator_enforces_depth_fanout_and_sharing_bounds() {
        let orch = SessionOrchestrator::new(OrchestrationLimits {
            max_depth: 2,
            max_children_per_parent: 2,
            max_total_sessions: 10,
        });

        orch.register_root_session(
            "root_1",
            "polly",
            SharePolicy::NonPublic,
            true,
            vec!["worker_a".to_string(), "worker_b".to_string()],
        )
        .await
        .unwrap();

        // Undeclared agent denied.
        let bad_agent = SubagentSpawnSpec::new("root_1", "undeclared");
        assert!(!orch.evaluate_spawn(&bad_agent).await.is_allowed());

        // Share policy escalation denied (NonPublic parent -> Public child).
        let mut escalated = SubagentSpawnSpec::new("root_1", "worker_a");
        escalated.share_policy = SharePolicy::Public;
        assert!(!orch.evaluate_spawn(&escalated).await.is_allowed());

        // Bare home workspace denied.
        let mut home_ws = SubagentSpawnSpec::new("root_1", "worker_a");
        home_ws.isolated_workspace = Some(PathBuf::from("/home/alice"));
        assert!(!orch.evaluate_spawn(&home_ws).await.is_allowed());

        // Valid child 1 & child 2 succeed.
        let mut c1_spec = SubagentSpawnSpec::new("root_1", "worker_a");
        c1_spec.child_session_id = Some("child_1".to_string());
        c1_spec.can_spawn_children = true;
        c1_spec.isolated_workspace = Some(PathBuf::from("/home/alice/project"));
        let c1 = orch.spawn_child(c1_spec).await.unwrap();
        assert_eq!(c1.depth, 1);

        let mut c2_spec = SubagentSpawnSpec::new("root_1", "worker_b");
        c2_spec.child_session_id = Some("child_2".to_string());
        orch.spawn_child(c2_spec).await.unwrap();

        // Third child exceeds max_children_per_parent=2.
        let c3_spec = SubagentSpawnSpec::new("root_1", "worker_a");
        assert!(matches!(
            orch.spawn_child(c3_spec).await,
            Err(OrchestrationError::Denied(_))
        ));

        // Depth 2 allowed under child_1, depth 3 rejected.
        let mut gc_spec = SubagentSpawnSpec::new("child_1", "leaf");
        gc_spec.child_session_id = Some("grandchild_1".to_string());
        gc_spec.can_spawn_children = true;
        let gc = orch.spawn_child(gc_spec).await.unwrap();
        assert_eq!(gc.depth, 2);

        let ggc_spec = SubagentSpawnSpec::new("grandchild_1", "too_deep");
        assert!(matches!(
            orch.spawn_child(ggc_spec).await,
            Err(OrchestrationError::Denied(_))
        ));

        assert_eq!(orch.list_children("root_1").await.len(), 2);
        assert_eq!(
            orch.get_status("grandchild_1")
                .await
                .unwrap()
                .root_session_id,
            "root_1"
        );
    }

    #[tokio::test]
    async fn sibling_and_parent_child_messaging_emits_wakeups_and_blocks_cross_tree() {
        let orch = SessionOrchestrator::default();
        let mut wakeups = orch.subscribe_wakeups();

        orch.register_root_session("root_a", "polly", SharePolicy::None, true, vec![])
            .await
            .unwrap();
        orch.register_root_session("root_b", "debby", SharePolicy::None, true, vec![])
            .await
            .unwrap();

        let mut s1 = SubagentSpawnSpec::new("root_a", "claude_code");
        s1.child_session_id = Some("child_a1".to_string());
        s1.title = Some("Backend".to_string());
        orch.spawn_child(s1).await.unwrap();

        let mut s2 = SubagentSpawnSpec::new("root_a", "codex");
        s2.child_session_id = Some("child_a2".to_string());
        s2.title = Some("Reviewer".to_string());
        orch.spawn_child(s2).await.unwrap();

        let mut sb = SubagentSpawnSpec::new("root_b", "gpt");
        sb.child_session_id = Some("child_b1".to_string());
        orch.spawn_child(sb).await.unwrap();

        // Sibling messaging within root_a succeeds and emits a wakeup.
        orch.send_message(
            "child_a1",
            "child_a2",
            SubagentMessageKind::PeerMessage,
            "please review src/lib.rs",
            json!({"file": "src/lib.rs"}),
        )
        .await
        .unwrap();

        let wake1 = wakeups.recv().await.unwrap();
        assert_eq!(wake1.target_session_id, "child_a2");
        assert_eq!(wake1.pending_count, 1);

        let a2_inbox = orch.read_inbox("child_a2", true).await.unwrap();
        assert_eq!(a2_inbox.len(), 1);
        assert_eq!(
            orch.get_status("child_a2")
                .await
                .unwrap()
                .unread_inbox_count,
            0
        );

        // Cross-tree messaging between root_a and root_b is denied.
        let cross_err = orch
            .send_message(
                "child_a1",
                "child_b1",
                SubagentMessageKind::PeerMessage,
                "leak",
                json!({}),
            )
            .await
            .unwrap_err();
        assert!(matches!(cross_err, OrchestrationError::Denied(_)));

        // Completing child_a1 posts summary to root_a inbox and wakes parent.
        orch.update_child_status(
            "child_a1",
            ChildSessionStatus::Completed,
            Some("All tests pass".to_string()),
        )
        .await
        .unwrap();

        let wake2 = wakeups.recv().await.unwrap();
        assert_eq!(wake2.target_session_id, "root_a");
        assert_eq!(wake2.status, ChildSessionStatus::Completed);
        assert!(wake2.notice_text.contains("sys_read_inbox"));

        let root_inbox = orch.read_inbox("root_a", false).await.unwrap();
        assert_eq!(root_inbox.len(), 1);
        assert_eq!(root_inbox[0].content, "All tests pass");
    }
}

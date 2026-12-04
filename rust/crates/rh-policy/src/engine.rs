//! Policy evaluation engine, native hook allow-cache, and built-in policy suite.
//!
//! Mirrors:
//! - `omnigent/runtime/policies/engine.py`, `approval.py`, `builder.py`, `enforcement.py`
//! - `omnigent/native/policy_allow_cache.py`
//! - `omnigent/policies/builtins/{_git, _shell, working_dir, cost, safety, orchestration}.py`

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rand::RngCore;
use rand::rngs::OsRng;
use regex::Regex;
use rh_core::{
    ConditionValue, FunctionPolicySpec, GuardrailsSpec, LabelDef, Phase, PhaseSelector,
    PolicyAction,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::cel::{
    CelError, CelEvaluator, CelProgram, extract_request_user_text, is_reserved_state_key,
};

/// Default human-approval timeout in seconds (24 hours).
pub const DEFAULT_ASK_TIMEOUT: u64 = 86_400;

/// Wire field name for native hook allow-cache window.
pub const ALLOW_CACHE_FIELD: &str = "allow_cache_seconds";

/// Upper bound on any native hook allow-cache window in seconds.
pub const MAX_ALLOW_CACHE_SECONDS: f64 = 300.0;

pub const USER_DAILY_ASK_APPROVED_STATE_KEY: &str = "_policy_user_daily_ask_approved_usd";
pub const USER_PERIOD_ASK_APPROVED_STATE_KEY: &str = "_policy_user_period_ask_approved_usd";
pub const SESSION_COST_ASK_APPROVED_STATE_KEY: &str = "_policy_cost_ask_approved_usd";
pub const SESSION_COST_UNPRICED_APPROVED_KEY: &str = "_policy_cost_unpriced_approved";

const AUTOMATIC_RUNTIME_STATE_KEYS: &[&str] = &[
    "_policy_spawn_bounds_dispatches",
    "_policy_tool_call_count",
    "_policy_loop_recent_hashes",
];

fn is_automatic_runtime_state_key(key: &str) -> bool {
    AUTOMATIC_RUNTIME_STATE_KEYS.contains(&key)
}

/// Errors produced by policy construction, resolution, or state application.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("invalid policy configuration: {0}")]
    InvalidConfig(String),

    #[error("unknown built-in policy handler: {0}")]
    UnknownHandler(String),

    #[error("reserved policy state requires an approved ASK")]
    ReservedStateRequiresApproval,

    #[error("runtime counter key '{0}' requires its built-in policy")]
    UnauthorizedRuntimeCounter(String),

    #[error("policy evaluation failed: {0}")]
    EvaluationFailed(String),

    #[error(transparent)]
    Cel(#[from] CelError),
}

/// Policy verdict returned by an evaluator or composed by [`PolicyEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PolicyDecision {
    Allow,
    Deny,
    Ask,
}

impl PolicyDecision {
    /// Parse a verdict string case-insensitively (also accepts `POLICY_ACTION_*` wire names).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ALLOW" | "POLICY_ACTION_ALLOW" => Some(Self::Allow),
            "DENY" | "POLICY_ACTION_DENY" => Some(Self::Deny),
            "ASK" | "POLICY_ACTION_ASK" => Some(Self::Ask),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
            Self::Ask => "ASK",
        }
    }
}

impl fmt::Display for PolicyDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<PolicyAction> for PolicyDecision {
    fn from(action: PolicyAction) -> Self {
        match action {
            PolicyAction::Allow => Self::Allow,
            PolicyAction::Ask => Self::Ask,
            PolicyAction::Deny => Self::Deny,
        }
    }
}

impl From<PolicyDecision> for PolicyAction {
    fn from(decision: PolicyDecision) -> Self {
        match decision {
            PolicyDecision::Allow => Self::Allow,
            PolicyDecision::Ask => Self::Ask,
            PolicyDecision::Deny => Self::Deny,
        }
    }
}

/// Mutation kind for session-state updates emitted by a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateUpdateAction {
    Set,
    Increment,
    Delete,
    Append,
}

/// A single session-state mutation returned by a policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateUpdate {
    pub key: String,
    pub action: StateUpdateAction,
    #[serde(default)]
    pub value: Option<JsonValue>,
}

/// Identity of the principal driving the session.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActorContext {
    pub run_as: String,
    pub client_id: String,
}

/// Cumulative LLM token and cost counters.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct UsageContext {
    pub input_tokens: f64,
    pub output_tokens: f64,
    pub total_tokens: f64,
    pub cache_read_input_tokens: f64,
    pub cache_creation_input_tokens: f64,
    pub total_cost_usd: Option<f64>,
}

impl UsageContext {
    /// Whether token usage is non-zero while `total_cost_usd` is absent (unpriced).
    pub fn is_unpriced(&self) -> bool {
        if self.total_cost_usd.is_some() {
            return false;
        }
        self.input_tokens > 0.0 || self.output_tokens > 0.0 || self.total_tokens > 0.0
    }

    pub fn cost_usd(&self) -> f64 {
        self.total_cost_usd.unwrap_or(0.0)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut map = JsonMap::new();
        map.insert(
            "input_tokens".to_owned(),
            JsonValue::from(self.input_tokens),
        );
        map.insert(
            "output_tokens".to_owned(),
            JsonValue::from(self.output_tokens),
        );
        map.insert(
            "total_tokens".to_owned(),
            JsonValue::from(self.total_tokens),
        );
        map.insert(
            "cache_read_input_tokens".to_owned(),
            JsonValue::from(self.cache_read_input_tokens),
        );
        map.insert(
            "cache_creation_input_tokens".to_owned(),
            JsonValue::from(self.cache_creation_input_tokens),
        );
        if let Some(cost) = self.total_cost_usd {
            map.insert("total_cost_usd".to_owned(), JsonValue::from(cost));
        }
        JsonValue::Object(map)
    }
}

/// Per-UTC-day user cost rollup record.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct UserDailyCostRecord {
    pub cost_usd: f64,
    pub ask_approved_usd: f64,
    pub user_id: Option<String>,
    pub day_utc: Option<String>,
    pub harness: Option<String>,
}

/// Input context for one policy evaluation pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationContext {
    pub phase: Phase,
    pub content: JsonValue,
    pub tool_name: Option<String>,
    pub actor: Option<ActorContext>,
    pub request_data: Option<JsonValue>,
    pub session_state: BTreeMap<String, JsonValue>,
    pub usage: UsageContext,
    pub subtree_usage: Option<UsageContext>,
    pub user_daily_cost: Vec<UserDailyCostRecord>,
    pub model: Option<String>,
    pub harness: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub conversation_id: Option<String>,
    pub conversation_title: Option<String>,
    pub turn_final: Option<bool>,
}

impl EvaluationContext {
    /// Construct a minimal evaluation context for a phase and payload.
    pub fn new(phase: Phase, content: JsonValue) -> Self {
        Self {
            phase,
            content,
            tool_name: None,
            actor: None,
            request_data: None,
            session_state: BTreeMap::new(),
            usage: UsageContext::default(),
            subtree_usage: None,
            user_daily_cost: Vec::new(),
            model: None,
            harness: None,
            labels: BTreeMap::new(),
            conversation_id: None,
            conversation_title: None,
            turn_final: None,
        }
    }

    /// Construct a `tool_call` evaluation context.
    pub fn tool_call(tool_name: impl Into<String>, arguments: JsonValue) -> Self {
        let name = tool_name.into();
        let content = serde_json::json!({
            "name": name,
            "arguments": arguments,
        });
        let mut ctx = Self::new(Phase::ToolCall, content);
        ctx.tool_name = Some(name);
        ctx
    }

    /// Construct a `tool_result` evaluation context.
    pub fn tool_result(
        tool_name: impl Into<String>,
        result: JsonValue,
        request_data: Option<JsonValue>,
    ) -> Self {
        let name = tool_name.into();
        let content = serde_json::json!({ "result": result });
        let mut ctx = Self::new(Phase::ToolResult, content);
        ctx.tool_name = Some(name);
        ctx.request_data = request_data;
        ctx
    }

    /// Project this context into the JSON `PolicyEvent` shape expected by CEL policies.
    pub fn to_policy_event_json(&self) -> JsonValue {
        let mut actor_map = JsonMap::new();
        if let Some(actor) = &self.actor {
            actor_map.insert("run_as".to_owned(), JsonValue::String(actor.run_as.clone()));
            actor_map.insert(
                "client_id".to_owned(),
                JsonValue::String(actor.client_id.clone()),
            );
        }
        let daily_list: Vec<JsonValue> = self
            .user_daily_cost
            .iter()
            .map(|r| {
                serde_json::json!({
                    "cost_usd": r.cost_usd,
                    "ask_approved_usd": r.ask_approved_usd,
                    "user_id": r.user_id,
                    "day_utc": r.day_utc,
                })
            })
            .collect();

        let mut evt = serde_json::json!({
            "type": self.phase.as_str(),
            "target": self.tool_name,
            "data": self.content,
            "context": {
                "actor": actor_map,
                "usage": self.usage.to_json(),
                "user_daily_cost": daily_list,
                "model": self.model,
                "harness": self.harness,
                "labels": self.labels,
                "subtree_usage": self.subtree_usage.as_ref().map(UsageContext::to_json).unwrap_or_else(|| serde_json::json!({})),
                "conversation_id": self.conversation_id,
                "conversation_title": self.conversation_title,
                "turn_final": self.turn_final,
            },
            "session_state": self.session_state,
        });
        if let Some(req_data) = &self.request_data
            && let Some(obj) = evt.as_object_mut()
        {
            obj.insert("request_data".to_owned(), req_data.clone());
        }
        evt
    }
}

/// Single-policy or engine-composed evaluation result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyResult {
    pub decision: PolicyDecision,
    pub reason: Option<String>,
    pub set_labels: Option<BTreeMap<String, String>>,
    pub deciding_policies: Vec<String>,
    pub data: Option<JsonValue>,
    pub state_updates: Vec<StateUpdate>,
}

impl PolicyResult {
    pub fn allow() -> Self {
        Self {
            decision: PolicyDecision::Allow,
            reason: None,
            set_labels: None,
            deciding_policies: Vec::new(),
            data: None,
            state_updates: Vec::new(),
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: PolicyDecision::Deny,
            reason: Some(reason.into()),
            set_labels: None,
            deciding_policies: Vec::new(),
            data: None,
            state_updates: Vec::new(),
        }
    }

    pub fn ask(reason: impl Into<String>) -> Self {
        Self {
            decision: PolicyDecision::Ask,
            reason: Some(reason.into()),
            set_labels: None,
            deciding_policies: Vec::new(),
            data: None,
            state_updates: Vec::new(),
        }
    }

    /// First deciding policy name, if any.
    pub fn deciding_policy(&self) -> Option<&str> {
        self.deciding_policies.first().map(String::as_str)
    }
}

/// Trait implemented by all synchronous policy evaluators.
pub trait PolicyEvaluator: Send + Sync + fmt::Debug {
    fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError>;

    /// Reset per-turn state at user-prompt boundaries.
    fn reset_turn(&self) {}
}

/// Policy metadata attached to each evaluator inside [`PolicyEngine`].
#[derive(Debug, Clone)]
pub struct PolicySpecMeta {
    pub name: String,
    pub on: Option<Vec<PhaseSelector>>,
    pub condition: Option<BTreeMap<String, ConditionValue>>,
    pub ask_timeout: Option<u64>,
    pub set_labels: Option<Vec<String>>,
    pub runtime_state_keys: BTreeSet<String>,
}

impl PolicySpecMeta {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            on: None,
            condition: None,
            ask_timeout: None,
            set_labels: None,
            runtime_state_keys: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct RegisteredPolicy {
    meta: PolicySpecMeta,
    evaluator: Arc<dyn PolicyEvaluator>,
}

/// Per-workflow policy owner and composition engine.
#[derive(Debug)]
pub struct PolicyEngine {
    policies: Vec<RegisteredPolicy>,
    label_defs: BTreeMap<String, LabelDef>,
    ask_timeout: u64,
    conversation_id: String,
    conversation_title: Option<String>,
    root_conversation_id: String,
    labels: BTreeMap<String, String>,
    session_state: BTreeMap<String, JsonValue>,
    usage: UsageContext,
    subtree_usage: Option<UsageContext>,
    user_daily_cost: Option<Vec<UserDailyCostRecord>>,
    model: Option<String>,
    allow_cache: HookAllowCache,
}

impl PolicyEngine {
    /// Construct an empty policy engine for `conversation_id`.
    pub fn new(conversation_id: impl Into<String>) -> Self {
        let id = conversation_id.into();
        Self {
            policies: Vec::new(),
            label_defs: BTreeMap::new(),
            ask_timeout: DEFAULT_ASK_TIMEOUT,
            root_conversation_id: id.clone(),
            conversation_id: id,
            conversation_title: None,
            labels: BTreeMap::new(),
            session_state: BTreeMap::new(),
            usage: UsageContext::default(),
            subtree_usage: None,
            user_daily_cost: None,
            model: None,
            allow_cache: HookAllowCache::default(),
        }
    }

    /// Build a [`PolicyEngine`] from a [`GuardrailsSpec`], seeding initial label values
    /// and resolving all declared built-in/CEL policies.
    pub fn from_guardrails(
        conversation_id: impl Into<String>,
        guardrails: &GuardrailsSpec,
        cel: &CelEvaluator,
        include_required_approvals: bool,
    ) -> Result<Self, PolicyError> {
        let mut engine = Self::new(conversation_id);
        engine.ask_timeout = guardrails.ask_timeout;
        if let Some(defs) = &guardrails.labels {
            engine.label_defs = defs.clone();
            for (k, def) in defs {
                if let Some(initial) = &def.initial {
                    engine
                        .labels
                        .entry(k.clone())
                        .or_insert_with(|| initial.clone());
                }
            }
        }
        if let Some(specs) = &guardrails.policies {
            for spec in specs {
                let (meta, eval) = resolve_function_policy(spec, cel)?;
                engine.add_policy(meta, eval);
            }
        }
        if include_required_approvals {
            engine.add_policy(
                PolicySpecMeta::new("__ask_on_add_policy"),
                Arc::new(safety::AskOnAddPolicy),
            );
            engine.add_policy(
                PolicySpecMeta::new("__ask_on_scheduled_task_change"),
                Arc::new(safety::AskOnScheduledTaskChangePolicy),
            );
        }
        Ok(engine)
    }

    /// Register a policy evaluator in declaration order.
    pub fn add_policy(&mut self, meta: PolicySpecMeta, evaluator: Arc<dyn PolicyEvaluator>) {
        self.policies.push(RegisteredPolicy { meta, evaluator });
    }

    /// Configure the native hook allow-cache window (in seconds).
    pub fn with_allow_cache_window(mut self, window_seconds: Option<f64>) -> Self {
        self.allow_cache = HookAllowCache::new(window_seconds);
        self
    }

    pub fn with_model(mut self, model: Option<String>) -> Self {
        self.model = model;
        self
    }

    pub fn with_subtree_usage(mut self, subtree_usage: Option<UsageContext>) -> Self {
        self.subtree_usage = subtree_usage;
        self
    }

    pub fn with_user_daily_cost(mut self, records: Option<Vec<UserDailyCostRecord>>) -> Self {
        self.user_daily_cost = records;
        self
    }

    pub fn with_root_conversation_id(mut self, root_id: impl Into<String>) -> Self {
        self.root_conversation_id = root_id.into();
        self
    }

    pub fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }

    pub fn session_state(&self) -> &BTreeMap<String, JsonValue> {
        &self.session_state
    }

    pub fn usage(&self) -> &UsageContext {
        &self.usage
    }

    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    pub fn ask_timeout(&self) -> u64 {
        self.ask_timeout
    }

    pub fn conversation_id(&self) -> &str {
        &self.conversation_id
    }

    pub fn root_conversation_id(&self) -> &str {
        &self.root_conversation_id
    }

    pub fn policy_count(&self) -> usize {
        self.policies.len()
    }

    pub fn allow_cache(&self) -> &HookAllowCache {
        &self.allow_cache
    }

    /// Resolve effective ask timeout for a composed ASK result.
    pub fn resolve_ask_timeout(&self, result: &PolicyResult) -> u64 {
        if let Some(name) = result.deciding_policy()
            && let Some(entry) = self.policies.iter().find(|p| p.meta.name == name)
            && let Some(timeout) = entry.meta.ask_timeout
        {
            return timeout;
        }
        self.ask_timeout
    }

    /// Add additive LLM token/cost counters.
    pub fn record_usage(
        &mut self,
        input_tokens: f64,
        output_tokens: f64,
        total_tokens: f64,
        cache_read_input_tokens: f64,
        cache_creation_input_tokens: f64,
        cost_usd: Option<f64>,
    ) {
        self.usage.input_tokens += input_tokens;
        self.usage.output_tokens += output_tokens;
        self.usage.total_tokens += total_tokens;
        self.usage.cache_read_input_tokens += cache_read_input_tokens;
        self.usage.cache_creation_input_tokens += cache_creation_input_tokens;
        if let Some(delta) = cost_usd {
            self.usage.total_cost_usd = Some(self.usage.total_cost_usd.unwrap_or(0.0) + delta);
        }
        if let Some(sub) = &mut self.subtree_usage {
            sub.input_tokens += input_tokens;
            sub.output_tokens += output_tokens;
            sub.total_tokens += total_tokens;
            sub.cache_read_input_tokens += cache_read_input_tokens;
            sub.cache_creation_input_tokens += cache_creation_input_tokens;
            if let Some(delta) = cost_usd {
                sub.total_cost_usd = Some(sub.total_cost_usd.unwrap_or(0.0) + delta);
            }
        }
    }

    /// Reset per-turn state across all registered policies.
    pub fn reset_turn(&self) {
        for p in &self.policies {
            p.evaluator.reset_turn();
        }
    }

    /// Evaluate the composed policy pipeline, persisting `set_labels` and `state_updates`
    /// on `Allow` and `Deny` (withholding them on `Ask` until approved).
    pub fn evaluate(&mut self, ctx: EvaluationContext) -> PolicyResult {
        self.evaluate_inner(ctx, false)
    }

    /// Evaluate without mutating labels or session state (for read-only collaborators).
    pub fn evaluate_read_only(&self, ctx: EvaluationContext) -> PolicyResult {
        self.evaluate_readonly_inner(ctx)
    }

    /// Convenience pre-tool hook (`Phase::ToolCall`) evaluation.
    pub fn evaluate_pre_tool(
        &mut self,
        tool_name: impl Into<String>,
        arguments: JsonValue,
    ) -> PolicyResult {
        self.evaluate(EvaluationContext::tool_call(tool_name, arguments))
    }

    /// Convenience post-tool hook (`Phase::ToolResult`) evaluation.
    pub fn evaluate_post_tool(
        &mut self,
        tool_name: impl Into<String>,
        result: JsonValue,
        request_data: Option<JsonValue>,
    ) -> PolicyResult {
        self.evaluate(EvaluationContext::tool_result(
            tool_name,
            result,
            request_data,
        ))
    }

    /// Evaluate a native hook pre-tool event using [`HookAllowCache`] when no policies apply.
    pub fn evaluate_native_pre_tool(
        &mut self,
        tool_name: impl Into<String>,
        arguments: JsonValue,
        now_epoch: f64,
        policy_specs_age_seconds: f64,
    ) -> (PolicyResult, Option<f64>) {
        if self.policies.is_empty() {
            let window = self
                .allow_cache
                .compute_no_policy_allow_seconds(policy_specs_age_seconds);
            if let Some(secs) = window {
                let gen_id = self.allow_cache.generation(&self.conversation_id);
                self.allow_cache
                    .record(&self.conversation_id, &gen_id, Some(secs), now_epoch);
            }
            return (PolicyResult::allow(), window);
        }

        if self
            .allow_cache
            .is_allowed(&self.conversation_id, now_epoch)
        {
            return (PolicyResult::allow(), None);
        }

        let res = self.evaluate_pre_tool(tool_name, arguments);
        if res.decision != PolicyDecision::Allow {
            self.allow_cache.invalidate(&self.conversation_id);
        }
        (res, None)
    }

    /// Apply withheld `set_labels` and `state_updates` after human approval of an `Ask`.
    pub fn approve_ask(&mut self, ask_result: &PolicyResult) -> Result<(), PolicyError> {
        if let Some(labels) = &ask_result.set_labels {
            self.apply_label_writes(labels);
        }
        if !ask_result.state_updates.is_empty() {
            self.apply_state_updates(&ask_result.state_updates, true)?;
        }
        Ok(())
    }

    fn evaluate_inner(&mut self, ctx: EvaluationContext, read_only: bool) -> PolicyResult {
        let result = self.evaluate_readonly_inner(ctx);
        if read_only {
            return result;
        }
        match result.decision {
            PolicyDecision::Allow | PolicyDecision::Deny => {
                if let Some(labels) = &result.set_labels {
                    self.apply_label_writes(labels);
                }
                if !result.state_updates.is_empty() {
                    let _ = self.apply_state_updates(&result.state_updates, false);
                }
            }
            PolicyDecision::Ask => {
                // Withhold side effects until explicit approval.
            }
        }
        result
    }

    fn evaluate_readonly_inner(&self, mut ctx: EvaluationContext) -> PolicyResult {
        ctx.session_state = self.session_state.clone();
        ctx.usage = self.usage.clone();
        if self.subtree_usage.is_some() {
            ctx.subtree_usage = self.subtree_usage.clone();
        }
        if let Some(daily) = &self.user_daily_cost {
            ctx.user_daily_cost = daily.clone();
        }
        if ctx.model.is_none() {
            ctx.model = self.model.clone();
        }
        ctx.labels = self.labels.clone();
        ctx.conversation_id = Some(self.conversation_id.clone());
        ctx.conversation_title = self.conversation_title.clone();

        let mut accumulated_labels: BTreeMap<String, String> = BTreeMap::new();
        let mut accumulated_state: Vec<StateUpdate> = Vec::new();
        let mut ask_reasons: Vec<String> = Vec::new();
        let mut deciding_asks: Vec<String> = Vec::new();
        let mut composed_data: Option<JsonValue> = None;

        for policy in &self.policies {
            if !self.should_fire(&policy.meta, &ctx) {
                continue;
            }
            let single = dispatch_policy(policy, &ctx);
            if let Some(filtered) = filter_writable_labels(single.set_labels.as_ref(), &policy.meta)
            {
                accumulated_labels.extend(filtered);
            }
            if !single.state_updates.is_empty() {
                accumulated_state.extend(single.state_updates);
            }
            if single.decision == PolicyDecision::Deny {
                let safe_state: Vec<StateUpdate> = accumulated_state
                    .into_iter()
                    .filter(|op| {
                        !is_reserved_state_key(&op.key) || is_automatic_runtime_state_key(&op.key)
                    })
                    .collect();
                return PolicyResult {
                    decision: PolicyDecision::Deny,
                    reason: single.reason,
                    set_labels: (!accumulated_labels.is_empty()).then_some(accumulated_labels),
                    deciding_policies: vec![policy.meta.name.clone()],
                    data: None,
                    state_updates: safe_state,
                };
            }
            if let Some(data) = single.data {
                ctx.content = data.clone();
                composed_data = Some(data);
            }
            if single.decision == PolicyDecision::Ask {
                let reason = single
                    .reason
                    .unwrap_or_else(|| "approval required".to_owned());
                ask_reasons.push(format!("{}: {reason}", policy.meta.name));
                deciding_asks.push(policy.meta.name.clone());
            }
        }

        if !ask_reasons.is_empty() {
            return PolicyResult {
                decision: PolicyDecision::Ask,
                reason: Some(ask_reasons.join("; ")),
                set_labels: (!accumulated_labels.is_empty()).then_some(accumulated_labels),
                deciding_policies: deciding_asks,
                data: composed_data,
                state_updates: accumulated_state,
            };
        }

        PolicyResult {
            decision: PolicyDecision::Allow,
            reason: None,
            set_labels: (!accumulated_labels.is_empty()).then_some(accumulated_labels),
            deciding_policies: Vec::new(),
            data: composed_data,
            state_updates: accumulated_state,
        }
    }

    fn should_fire(&self, meta: &PolicySpecMeta, ctx: &EvaluationContext) -> bool {
        if let Some(selectors) = &meta.on {
            let matched = selectors.iter().any(|sel| {
                if sel.phase != ctx.phase {
                    return false;
                }
                match &sel.tool_name {
                    Some(expected) => ctx.tool_name.as_deref() == Some(expected.as_str()),
                    None => true,
                }
            });
            if !matched {
                return false;
            }
        }
        if let Some(condition) = &meta.condition
            && !condition_matches(condition, &self.labels)
        {
            return false;
        }
        true
    }

    pub fn apply_label_writes(&mut self, set_labels: &BTreeMap<String, String>) {
        for (key, value) in set_labels {
            if let Some(ldef) = self.label_defs.get(key)
                && let Some(allowed) = &ldef.values
                && !allowed.contains(value)
            {
                continue;
            }
            self.labels.insert(key.clone(), value.clone());
        }
    }

    pub fn apply_state_updates(
        &mut self,
        updates: &[StateUpdate],
        approved: bool,
    ) -> Result<(), PolicyError> {
        for op in updates {
            if is_reserved_state_key(&op.key)
                && !is_automatic_runtime_state_key(&op.key)
                && !approved
            {
                return Err(PolicyError::ReservedStateRequiresApproval);
            }
        }
        for op in updates {
            apply_one_state_update(&mut self.session_state, op);
        }
        Ok(())
    }
}

fn dispatch_policy(policy: &RegisteredPolicy, ctx: &EvaluationContext) -> PolicyResult {
    match policy.evaluator.evaluate(ctx) {
        Ok(res) => {
            for op in &res.state_updates {
                if is_automatic_runtime_state_key(&op.key) {
                    if !policy.meta.runtime_state_keys.contains(&op.key) {
                        return PolicyResult::deny(format!(
                            "policy '{}' failed: {}",
                            policy.meta.name,
                            PolicyError::UnauthorizedRuntimeCounter(op.key.clone())
                        ));
                    }
                } else if is_reserved_state_key(&op.key) && res.decision != PolicyDecision::Ask {
                    return PolicyResult::deny(format!(
                        "policy '{}' failed: {}",
                        policy.meta.name,
                        PolicyError::ReservedStateRequiresApproval
                    ));
                }
            }
            res
        }
        Err(err) => PolicyResult::deny(format!("policy '{}' failed: {err}", policy.meta.name)),
    }
}

fn filter_writable_labels(
    set_labels: Option<&BTreeMap<String, String>>,
    meta: &PolicySpecMeta,
) -> Option<BTreeMap<String, String>> {
    let labels = set_labels?;
    if labels.is_empty() {
        return None;
    }
    let Some(whitelist) = &meta.set_labels else {
        return Some(labels.clone());
    };
    let filtered: BTreeMap<String, String> = labels
        .iter()
        .filter(|(k, _)| whitelist.contains(*k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    (!filtered.is_empty()).then_some(filtered)
}

fn condition_matches(
    condition: &BTreeMap<String, ConditionValue>,
    labels: &BTreeMap<String, String>,
) -> bool {
    for (key, expected) in condition {
        let Some(actual) = labels.get(key) else {
            return false;
        };
        match expected {
            ConditionValue::Single(s) => {
                if actual != s {
                    return false;
                }
            }
            ConditionValue::Many(list) => {
                if !list.contains(actual) {
                    return false;
                }
            }
        }
    }
    true
}

fn apply_one_state_update(state: &mut BTreeMap<String, JsonValue>, op: &StateUpdate) {
    match op.action {
        StateUpdateAction::Set => {
            state.insert(op.key.clone(), op.value.clone().unwrap_or(JsonValue::Null));
        }
        StateUpdateAction::Increment => {
            let delta = op.value.as_ref().and_then(JsonValue::as_f64).unwrap_or(0.0);
            let current = state
                .get(&op.key)
                .and_then(JsonValue::as_f64)
                .unwrap_or(0.0);
            let next = current + delta;
            if next.fract() == 0.0 && next >= i64::MIN as f64 && next <= i64::MAX as f64 {
                state.insert(op.key.clone(), JsonValue::from(next as i64));
            } else {
                state.insert(op.key.clone(), JsonValue::from(next));
            }
        }
        StateUpdateAction::Delete => {
            state.remove(&op.key);
        }
        StateUpdateAction::Append => {
            let item = op.value.clone().unwrap_or(JsonValue::Null);
            match state.get_mut(&op.key) {
                Some(JsonValue::Array(arr)) => arr.push(item),
                None => {
                    state.insert(op.key.clone(), JsonValue::Array(vec![item]));
                }
                Some(_) => {}
            }
        }
    }
}

// ── Native Hook Allow-Cache ───────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
struct CacheEntry {
    expiry_epoch: i64,
    generation: String,
    mutations: usize,
    revoked: bool,
}

/// Generation-guarded native hook allow-cache matching `omnigent/native/policy_allow_cache.py`.
#[derive(Debug, Default)]
pub struct HookAllowCache {
    window_seconds: Option<f64>,
    entries: Mutex<HashMap<String, CacheEntry>>,
}

impl HookAllowCache {
    pub fn new(window_seconds: Option<f64>) -> Self {
        Self {
            window_seconds,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Compute the effective `allow_cache_seconds` for a no-policy `ALLOW` answer.
    pub fn compute_no_policy_allow_seconds(&self, policy_specs_age_seconds: f64) -> Option<f64> {
        let configured = self.window_seconds?;
        if !configured.is_finite() || configured <= 0.0 {
            return None;
        }
        let capped = configured.min(MAX_ALLOW_CACHE_SECONDS) - policy_specs_age_seconds.max(0.0);
        (capped > 0.0).then_some(capped)
    }

    /// Validate an incoming evaluate-response `allow_cache_seconds` value.
    pub fn sanitize_window(seconds: f64) -> Option<f64> {
        if !seconds.is_finite() || seconds <= 0.0 {
            return None;
        }
        Some(seconds.min(MAX_ALLOW_CACHE_SECONDS))
    }

    /// Read or initialize the generation token for `session_id`.
    pub fn generation(&self, session_id: &str) -> String {
        let Ok(mut guard) = self.entries.lock() else {
            return new_generation();
        };
        let entry = guard
            .entry(session_id.to_owned())
            .or_insert_with(|| CacheEntry {
                expiry_epoch: 0,
                generation: new_generation(),
                mutations: 0,
                revoked: false,
            });
        if entry.revoked || entry.generation.is_empty() {
            entry.expiry_epoch = 0;
            entry.generation = new_generation();
            entry.revoked = false;
        }
        entry.generation.clone()
    }

    /// Open or close the allow window for `session_id` based on a server response.
    pub fn record(
        &self,
        session_id: &str,
        generation_before: &str,
        allow_cache_seconds: Option<f64>,
        requested_at_epoch: f64,
    ) {
        let Ok(mut guard) = self.entries.lock() else {
            return;
        };
        let entry = guard
            .entry(session_id.to_owned())
            .or_insert_with(|| CacheEntry {
                expiry_epoch: 0,
                generation: new_generation(),
                mutations: 0,
                revoked: false,
            });
        match allow_cache_seconds.and_then(Self::sanitize_window) {
            None => {
                entry.expiry_epoch = 0;
                entry.generation = new_generation();
                entry.revoked = false;
            }
            Some(secs) => {
                if entry.generation == generation_before && entry.mutations == 0 && !entry.revoked {
                    entry.expiry_epoch = (requested_at_epoch + secs) as i64;
                }
            }
        }
    }

    /// Whether `session_id` currently has an open, unrevoked allow window at `now_epoch`.
    pub fn is_allowed(&self, session_id: &str, now_epoch: f64) -> bool {
        let Ok(guard) = self.entries.lock() else {
            return false;
        };
        let Some(entry) = guard.get(session_id) else {
            return false;
        };
        !entry.revoked && entry.mutations == 0 && (now_epoch as i64) < entry.expiry_epoch
    }

    /// Close the allow window and rotate the generation token.
    pub fn invalidate(&self, session_id: &str) {
        if let Ok(mut guard) = self.entries.lock() {
            let entry = guard
                .entry(session_id.to_owned())
                .or_insert_with(CacheEntry::default);
            entry.expiry_epoch = 0;
            entry.generation = new_generation();
            entry.revoked = false;
        }
    }

    /// Keep the allow window closed while a policy mutation is in flight.
    pub fn begin_mutation(&self, session_id: &str) {
        if let Ok(mut guard) = self.entries.lock() {
            let entry = guard
                .entry(session_id.to_owned())
                .or_insert_with(CacheEntry::default);
            entry.mutations = entry.mutations.saturating_add(1);
            entry.expiry_epoch = 0;
            entry.generation = new_generation();
            entry.revoked = false;
        }
    }

    /// End an in-flight policy mutation, rotating generation so pre-mutation responses cannot open it.
    pub fn end_mutation(&self, session_id: &str) {
        if let Ok(mut guard) = self.entries.lock() {
            let entry = guard
                .entry(session_id.to_owned())
                .or_insert_with(CacheEntry::default);
            entry.mutations = entry.mutations.saturating_sub(1);
            entry.expiry_epoch = 0;
            entry.generation = new_generation();
            entry.revoked = false;
        }
    }
}

fn new_generation() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Write bridge-directory allow cache file `<expiry> <generation> <mutations>\n`.
pub fn write_bridge_allow_cache(
    bridge_dir: &Path,
    expiry_epoch: i64,
    generation: &str,
    mutations: usize,
) -> std::io::Result<()> {
    let cache_path = bridge_dir.join("policy_allow_until");
    let tmp_path = bridge_dir.join(format!(".policy_allow_until.{}.tmp", std::process::id()));
    fs::write(
        &tmp_path,
        format!("{expiry_epoch} {generation} {mutations}\n"),
    )?;
    fs::rename(&tmp_path, &cache_path)?;
    Ok(())
}

/// Read bridge-directory allow cache tuple `(expiry, generation, mutations)`.
pub fn read_bridge_allow_cache(bridge_dir: &Path) -> Option<(i64, String, usize)> {
    let raw = fs::read_to_string(bridge_dir.join("policy_allow_until")).ok()?;
    let mut parts = raw.split_whitespace();
    let expiry: i64 = parts.next()?.parse().ok()?;
    let gen_id = parts.next()?.to_owned();
    let mutations: usize = parts.next()?.parse().ok()?;
    Some((expiry, gen_id, mutations))
}

// ── _shell: Generic Shell Parsing Primitives ──────────────────────────────────

pub mod shell {
    use super::*;

    /// Every harness's shell/terminal tool name.
    pub const SHELL_TOOLS: &[&str] = &[
        "sys_os_shell",
        "Bash",
        "bash",
        "Shell",
        "terminal",
        "developer__shell",
        "shell",
    ];

    pub const CMD_WRAPPERS: &[&str] = &["nohup"];
    pub const SHELL_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];
    pub const PROCESS_SPAWNING_UTILITIES: &[&str] = &[
        "find", "xargs", "perl", "python", "python2", "python3", "ruby", "awk", "gawk", "mawk",
        "make",
    ];
    pub const MAX_SHELL_NESTING: usize = 4;

    pub fn is_shell_tool(name: &str) -> bool {
        SHELL_TOOLS.contains(&name)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnsupportedShellSyntax {
        pub reason: String,
        pub completed_segments: Vec<String>,
    }

    /// Split a shell command string into individual command segments on unquoted operators.
    pub fn split_command_segments(command: &str) -> Result<Vec<String>, UnsupportedShellSyntax> {
        let mut segments: Vec<String> = Vec::new();
        let mut buf = String::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut at_word_start = true;
        let mut unsupported_reason: Option<String> = None;
        let mut unsupported_segment = false;
        let mut heredocs: Vec<(String, bool)> = Vec::new();

        let bytes = command.as_bytes();
        let n = bytes.len();
        let mut i = 0usize;

        while i < n {
            let ch = command[i..].chars().next().expect("valid utf-8 boundary");
            let ch_len = ch.len_utf8();

            if in_single {
                if ch == '\'' {
                    in_single = false;
                }
                buf.push(ch);
                i += ch_len;
                continue;
            }
            if ch == '\\' && i + 1 < n {
                let next_ch = command[i + 1..].chars().next().expect("valid utf-8");
                if next_ch == '\n' {
                    unsupported_reason.get_or_insert_with(|| {
                        "Shell line continuations require approval".to_owned()
                    });
                    unsupported_segment = true;
                    i += 2;
                    continue;
                }
                buf.push('\\');
                buf.push(next_ch);
                at_word_start = false;
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if ch == '`' || command[i..].starts_with("$(") {
                unsupported_reason.get_or_insert_with(|| {
                    "Shell command substitutions require approval".to_owned()
                });
                let Some(end) = skip_command_substitution(command, i, 0) else {
                    return Err(UnsupportedShellSyntax {
                        reason: unsupported_reason.unwrap_or_default(),
                        completed_segments: trim_non_empty(segments),
                    });
                };
                unsupported_segment = true;
                at_word_start = false;
                i = end;
                continue;
            }
            if !in_double && (command[i..].starts_with("$'") || command[i..].starts_with("$\"")) {
                unsupported_reason
                    .get_or_insert_with(|| "Shell extended quoting requires approval".to_owned());
                unsupported_segment = true;
                at_word_start = false;
                if bytes[i + 1] == b'\'' {
                    let Some(end) = skip_escaped_delimiter(command, i + 2, '\'') else {
                        return Err(UnsupportedShellSyntax {
                            reason: unsupported_reason.unwrap_or_default(),
                            completed_segments: trim_non_empty(segments),
                        });
                    };
                    i = end;
                } else {
                    in_double = true;
                    i += 2;
                }
                continue;
            }
            if in_double {
                if ch == '"' {
                    in_double = false;
                }
                buf.push(ch);
                i += ch_len;
                continue;
            }
            if ch == '\'' {
                in_single = true;
                buf.push(ch);
            } else if ch == '"' {
                in_double = true;
                buf.push(ch);
            } else if ch == '#' && at_word_start {
                unsupported_reason
                    .get_or_insert_with(|| "Shell comments require approval".to_owned());
                if let Some(rel_end) = command[i..].find('\n') {
                    i += rel_end;
                } else {
                    i = n;
                }
                continue;
            } else if command[i..].starts_with("<<<") {
                unsupported_reason
                    .get_or_insert_with(|| "Shell here-strings require approval".to_owned());
                unsupported_segment = true;
                at_word_start = true;
                i += 3;
                continue;
            } else if command[i..].starts_with("<<") {
                unsupported_reason
                    .get_or_insert_with(|| "Shell here-documents require approval".to_owned());
                let Some((delim, strip_tabs, end)) = parse_heredoc_delimiter(&command[i..]) else {
                    return Err(UnsupportedShellSyntax {
                        reason: unsupported_reason.unwrap_or_default(),
                        completed_segments: trim_non_empty(segments),
                    });
                };
                heredocs.push((delim, strip_tabs));
                unsupported_segment = true;
                at_word_start = false;
                i += end;
                continue;
            } else if command[i..].starts_with("&&") || command[i..].starts_with("||") {
                if !unsupported_segment {
                    segments.push(std::mem::take(&mut buf));
                } else {
                    buf.clear();
                }
                unsupported_segment = false;
                at_word_start = true;
                i += 2;
                continue;
            } else if is_segment_op_char(ch)
                || ((ch == '{' || ch == '}')
                    && at_word_start
                    && command[i + ch_len..]
                        .chars()
                        .next()
                        .is_none_or(|nx| nx.is_whitespace() || is_segment_op_char(nx)))
            {
                if !unsupported_segment {
                    segments.push(std::mem::take(&mut buf));
                } else {
                    buf.clear();
                }
                unsupported_segment = false;
                at_word_start = true;
                i += ch_len;
                if ch == '\n' && !heredocs.is_empty() {
                    let Some(end) = skip_heredoc_bodies(command, i, &heredocs) else {
                        return Err(UnsupportedShellSyntax {
                            reason: unsupported_reason.unwrap_or_else(|| {
                                "Shell here-documents require approval".to_owned()
                            }),
                            completed_segments: trim_non_empty(segments),
                        });
                    };
                    i = end;
                    heredocs.clear();
                }
                continue;
            } else {
                buf.push(ch);
            }

            at_word_start =
                (ch.is_whitespace() || ch == '<' || ch == '>') && !in_single && !in_double;
            i += ch_len;
        }

        if !unsupported_segment {
            segments.push(buf);
        }
        if let Some(reason) = unsupported_reason {
            return Err(UnsupportedShellSyntax {
                reason,
                completed_segments: trim_non_empty(segments),
            });
        }
        Ok(trim_non_empty(segments))
    }

    fn trim_non_empty(raw: Vec<String>) -> Vec<String> {
        raw.into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn is_segment_op_char(ch: char) -> bool {
        matches!(ch, ';' | '|' | '&' | '\n' | '(' | ')')
    }

    fn skip_escaped_delimiter(command: &str, start: usize, delim: char) -> Option<usize> {
        let mut i = start;
        let bytes = command.as_bytes();
        while i < bytes.len() {
            let ch = command[i..].chars().next()?;
            if ch == '\\' {
                i += 1;
                if let Some(esc) = command[i..].chars().next() {
                    i += esc.len_utf8();
                }
            } else if ch == delim {
                return Some(i + ch.len_utf8());
            } else {
                i += ch.len_utf8();
            }
        }
        None
    }

    fn skip_command_substitution(command: &str, start: usize, depth: usize) -> Option<usize> {
        if depth > MAX_SHELL_NESTING {
            return None;
        }
        if command[start..].starts_with('`') {
            return skip_escaped_delimiter(command, start + 1, '`');
        }
        let mut i = start + 2;
        let mut nesting = 1usize;
        let mut quote: Option<char> = None;
        let mut at_word_start = true;
        while i < command.len() {
            let ch = command[i..].chars().next()?;
            let ch_len = ch.len_utf8();
            if quote == Some('\'') {
                if ch == '\'' {
                    quote = None;
                }
            } else if ch == '\\' {
                if let Some(nx) = command[i + 1..].chars().next() {
                    if nx != '\n' {
                        at_word_start = false;
                    }
                    i += 1 + nx.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            } else if ch == '`' || command[i..].starts_with("$(") {
                let end = skip_command_substitution(command, i, depth + 1)?;
                i = end;
                at_word_start = false;
                continue;
            } else if quote == Some('"') {
                if ch == '"' {
                    quote = None;
                }
            } else if command[i..].starts_with("<<")
                || command[i..].starts_with("$'")
                || command[i..].starts_with("$\"")
                || (at_word_start
                    && command[i..].strip_prefix("case").is_some_and(|rest| {
                        rest.is_empty() || rest.starts_with(char::is_whitespace)
                    }))
            {
                return None;
            } else if ch == '\'' || ch == '"' {
                quote = Some(ch);
            } else if ch == '#' && at_word_start {
                let rel = command[i..].find('\n')?;
                i += rel;
                continue;
            } else if ch == '(' {
                nesting += 1;
            } else if ch == ')' {
                nesting -= 1;
                if nesting == 0 {
                    return Some(i + 1);
                }
            }
            at_word_start = (ch.is_whitespace() || is_segment_op_char(ch)) && quote.is_none();
            i += ch_len;
        }
        None
    }

    fn parse_heredoc_delimiter(slice: &str) -> Option<(String, bool, usize)> {
        let re = Regex::new(
            r#"^<<(-?)[ \t]*('[^'\n]*'|"[^"\n$`\\]*"|[A-Za-z_][A-Za-z0-9_]*)(?:$|[\s;|&()<>])"#,
        )
        .ok()?;
        let caps = re.captures(slice)?;
        let strip_tabs = caps.get(1).is_some_and(|m| m.as_str() == "-");
        let raw_delim = caps.get(2)?.as_str();
        let delim = if (raw_delim.starts_with('\'') && raw_delim.ends_with('\''))
            || (raw_delim.starts_with('"') && raw_delim.ends_with('"'))
        {
            raw_delim[1..raw_delim.len() - 1].to_owned()
        } else {
            raw_delim.to_owned()
        };
        let end = caps.get(2)?.end();
        Some((delim, strip_tabs, end))
    }

    fn skip_heredoc_bodies(
        command: &str,
        start: usize,
        delimiters: &[(String, bool)],
    ) -> Option<usize> {
        let mut i = start;
        for (delimiter, strip_tabs) in delimiters {
            loop {
                if i >= command.len() {
                    return None;
                }
                let (line, next_i) = match command[i..].find('\n') {
                    Some(rel) => (&command[i..i + rel], i + rel + 1),
                    None => (&command[i..], command.len()),
                };
                i = next_i;
                let normalized = if *strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                if normalized == delimiter {
                    break;
                }
            }
        }
        Some(i)
    }

    /// POSIX `shlex.split`-compatible tokenizer (returns `Err` on unbalanced quotes/escapes).
    pub fn shell_split(segment: &str) -> Result<Vec<String>, &'static str> {
        let mut tokens = Vec::new();
        let mut current = String::new();
        let mut has_token = false;
        let mut in_single = false;
        let mut in_double = false;
        let mut chars = segment.chars().peekable();

        while let Some(ch) = chars.next() {
            if in_single {
                if ch == '\'' {
                    in_single = false;
                } else {
                    current.push(ch);
                }
                has_token = true;
            } else if in_double {
                if ch == '"' {
                    in_double = false;
                } else if ch == '\\' {
                    if let Some(&nx) = chars.peek() {
                        if matches!(nx, '$' | '`' | '"' | '\\' | '\n') {
                            chars.next();
                            if nx != '\n' {
                                current.push(nx);
                            }
                        } else {
                            current.push('\\');
                        }
                    } else {
                        return Err("no escaped character");
                    }
                } else {
                    current.push(ch);
                }
                has_token = true;
            } else if ch.is_whitespace() {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            } else if ch == '\'' {
                in_single = true;
                has_token = true;
            } else if ch == '"' {
                in_double = true;
                has_token = true;
            } else if ch == '\\' {
                match chars.next() {
                    Some('\n') => {}
                    Some(nx) => {
                        current.push(nx);
                        has_token = true;
                    }
                    None => return Err("no escaped character"),
                }
            } else {
                current.push(ch);
                has_token = true;
            }
        }

        if in_single || in_double {
            return Err("no closing quotation");
        }
        if has_token {
            tokens.push(current);
        }
        Ok(tokens)
    }

    /// Rejoin tokens with POSIX single-quoting when needed (`shlex.join`).
    pub fn shell_join(tokens: &[String]) -> String {
        tokens
            .iter()
            .map(|t| {
                if !t.is_empty()
                    && t.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
                {
                    t.clone()
                } else {
                    format!("'{}'", t.replace('\'', "'\"'\"'"))
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn is_env_assignment(tok: &str) -> bool {
        let Some((name, _)) = tok.split_once('=') else {
            return false;
        };
        let mut bytes = name.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }

    fn wrapper_spec(
        word: &str,
    ) -> Option<(&'static [&'static str], bool, &'static [&'static str])> {
        match word {
            "timeout" => Some((&["-s", "--signal", "-k", "--kill-after"], true, &[])),
            "nice" => Some((&["-n", "--adjustment"], false, &[])),
            "stdbuf" => Some((
                &["-i", "--input", "-o", "--output", "-e", "--error"],
                false,
                &[],
            )),
            "setsid" | "command" => Some((&[], false, &[])),
            "sudo" => Some((
                &[
                    "-a",
                    "--auth-type",
                    "-c",
                    "--login-class",
                    "-C",
                    "--close-from",
                    "-D",
                    "--chdir",
                    "-g",
                    "--group",
                    "-h",
                    "--host",
                    "-p",
                    "--prompt",
                    "-R",
                    "--chroot",
                    "-r",
                    "--role",
                    "-T",
                    "--command-timeout",
                    "-t",
                    "--type",
                    "-U",
                    "--other-user",
                    "-u",
                    "--user",
                ],
                false,
                &[],
            )),
            "env" => Some((
                &["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
                false,
                &["-S", "--split-string"],
            )),
            "time" => Some((&["-f", "--format", "-o", "--output"], false, &[])),
            "exec" => Some((&["-a"], false, &[])),
            _ => None,
        }
    }

    /// Strip leading env-assignments and wrappers (`sudo`, `env`, `nohup`, `timeout`, ...).
    pub fn real_invocation_tokens(tokens: &[String]) -> Vec<String> {
        let mut index = 0usize;
        while index < tokens.len() {
            let tok = &tokens[index];
            let word = tok.rsplit('/').next().unwrap_or(tok);
            if CMD_WRAPPERS.contains(&word) || is_env_assignment(tok) {
                index += 1;
                continue;
            }
            if let Some((value_flags, has_duration, capture_flags)) = wrapper_spec(word) {
                let (next_index, split_string) = skip_flag_wrapper_args(
                    tokens,
                    index + 1,
                    value_flags,
                    has_duration,
                    capture_flags,
                );
                if split_string.is_some() {
                    break;
                }
                index = next_index;
                continue;
            }
            break;
        }
        tokens[index..].to_vec()
    }

    fn skip_flag_wrapper_args(
        tokens: &[String],
        mut index: usize,
        value_flags: &[&str],
        has_duration: bool,
        capture_flags: &[&str],
    ) -> (usize, Option<String>) {
        let mut captured: Option<String> = None;
        while index < tokens.len() && tokens[index].starts_with('-') {
            let flag = &tokens[index];
            index += 1;
            if flag.starts_with("--") {
                let (name, attached) = match flag.split_once('=') {
                    Some((n, a)) => (n, Some(a)),
                    None => (flag.as_str(), None),
                };
                if capture_flags.contains(&name) {
                    captured = attached
                        .map(str::to_owned)
                        .or_else(|| tokens.get(index).cloned());
                }
                if value_flags.contains(&flag.as_str()) && index < tokens.len() {
                    index += 1;
                }
                if captured.is_some() {
                    return (index, captured);
                }
                continue;
            }
            let bundle = &flag[1..];
            let mut value_pos = None;
            for (pos, ch) in bundle.char_indices() {
                let short = format!("-{ch}");
                if value_flags.contains(&short.as_str()) {
                    value_pos = Some((pos, short));
                    break;
                }
            }
            let Some((pos, short)) = value_pos else {
                continue;
            };
            let is_last = pos + short.len() - 1 == bundle.len();
            if capture_flags.contains(&short.as_str()) {
                captured = if is_last {
                    tokens.get(index).cloned()
                } else {
                    Some(bundle[pos + 1..].to_owned())
                };
            }
            if is_last && index < tokens.len() {
                index += 1;
            }
            if captured.is_some() {
                return (index, captured);
            }
        }
        if has_duration && index < tokens.len() {
            index += 1;
        }
        (index, captured)
    }

    pub fn is_unresolved_invocation(tokens: &[String]) -> bool {
        tokens.first().is_some_and(|t| t.starts_with('-'))
    }

    pub fn spawns_gated_command_as_child(tokens: &[String]) -> bool {
        tokens
            .first()
            .and_then(|t| t.rsplit('/').next())
            .is_some_and(|w| PROCESS_SPAWNING_UTILITIES.contains(&w))
    }

    pub fn is_shell_interpreter(tokens: &[String]) -> bool {
        tokens
            .first()
            .and_then(|t| t.rsplit('/').next())
            .is_some_and(|w| SHELL_INTERPRETERS.contains(&w))
    }

    /// Unwrap `sh -c "..."`, `bash -lc "..."`, `eval ...`, or `env -S "..."` invocations.
    pub fn unwrap_shell_command(tokens: &[String]) -> Option<String> {
        let first = tokens.first()?;
        let head = first.rsplit('/').next().unwrap_or(first);
        if head == "env" {
            let (value_flags, _, capture_flags) = wrapper_spec("env")?;
            let (index, split_str) =
                skip_flag_wrapper_args(tokens, 1, value_flags, false, capture_flags);
            let split_cmd = split_str?;
            let rest = shell_join(&tokens[index..]);
            return Some(if rest.is_empty() {
                format!("env {split_cmd}")
            } else {
                format!("env {split_cmd} {rest}")
            });
        }
        if SHELL_INTERPRETERS.contains(&head) {
            for (i, tok) in tokens.iter().enumerate() {
                if tok.starts_with('-')
                    && !tok.starts_with("--")
                    && tok.len() >= 2
                    && tok[1..].bytes().all(|b| b.is_ascii_alphabetic())
                    && tok[1..].contains('c')
                {
                    return tokens.get(i + 1).cloned();
                }
            }
            return None;
        }
        if head == "eval" {
            return (tokens.len() > 1).then(|| tokens[1..].join(" "));
        }
        None
    }
}

// ── _git: Bounded Git Argument Parsing ────────────────────────────────────────

pub mod git {
    use super::*;

    /// Parsed Git CLI options and positional operands (`omnigent/policies/builtins/_git.py`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct GitArguments {
        pub options: Vec<(String, String)>,
        pub operands: Vec<String>,
    }

    impl GitArguments {
        pub fn values(&self, name: &str) -> Vec<&str> {
            self.options
                .iter()
                .filter(|(opt, _)| opt == name)
                .map(|(_, val)| val.as_str())
                .collect()
        }

        pub fn has(&self, name: &str) -> bool {
            self.options.iter().any(|(opt, _)| opt == name)
        }
    }

    /// Parse Git arguments against `options` (`flag -> (canonical_name, takes_value)`).
    pub fn parse_git_arguments(
        args: &[String],
        options: &HashMap<&str, (&str, bool)>,
        optional_values: &BTreeSet<&str>,
    ) -> Option<GitArguments> {
        let mut parsed: Vec<(String, String)> = Vec::new();
        let mut operands: Vec<String> = Vec::new();
        let mut index = 0usize;

        while index < args.len() {
            let token = &args[index];
            index += 1;
            if token == "--" {
                operands.extend(args[index..].iter().cloned());
                break;
            }
            if !token.starts_with('-') || token == "-" {
                operands.push(token.clone());
                continue;
            }
            let long_option = token.starts_with("--");
            let mut remainder: &str = if long_option { token } else { &token[1..] };
            while !remainder.is_empty() {
                let (flag_owned, equal, mut value_owned) = if long_option {
                    let (f, eq, v) = match remainder.split_once('=') {
                        Some((f, v)) => (f, true, v.to_owned()),
                        None => (remainder, false, String::new()),
                    };
                    remainder = "";
                    (f.to_owned(), eq, v)
                } else {
                    let first_ch = remainder.chars().next()?;
                    let rest = &remainder[first_ch.len_utf8()..];
                    remainder = rest;
                    (format!("-{first_ch}"), false, rest.to_owned())
                };

                let &(name, takes_value) = options.get(flag_owned.as_str())?;
                if takes_value {
                    if !equal && (long_option || remainder.is_empty()) {
                        if index == args.len() {
                            return None;
                        }
                        value_owned = args[index].clone();
                        index += 1;
                    }
                    remainder = "";
                } else if optional_values.contains(name) && long_option {
                    if !equal {
                        value_owned.clear();
                    }
                } else if equal {
                    return None;
                } else {
                    value_owned.clear();
                }
                parsed.push((name.to_owned(), value_owned));
            }
        }

        Some(GitArguments {
            options: parsed,
            operands,
        })
    }
}

// ── working_dir: Working-Directory & Worktree Policy ──────────────────────────

pub mod working_dir {
    use super::*;

    const CD_COMMANDS: &[&str] = &["cd", "chdir", "pushd", "popd"];
    const WORKTREE_SWITCH_SUBCMDS: &[&str] = &["add", "move", "remove"];
    const GIT_VALUE_OPTS: &[&str] = &[
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--config-env",
        "--attr-source",
    ];

    #[derive(Debug, Clone)]
    struct DirOp {
        kind: &'static str,
        target: Option<String>,
        detail: String,
    }

    /// Gates shell commands that change directory (`cd`/`git -C`) or switch git worktrees.
    #[derive(Debug, Clone)]
    pub struct WorkingDirPolicy {
        block_cd: bool,
        block_worktree: bool,
        allowed_dirs: Vec<String>,
        action: PolicyDecision,
        shell_tools: BTreeSet<String>,
    }

    impl WorkingDirPolicy {
        pub fn new(
            block_cd: bool,
            block_worktree: bool,
            allowed_dirs: Vec<String>,
            action: PolicyDecision,
            shell_tools: Option<Vec<String>>,
        ) -> Result<Self, PolicyError> {
            if !matches!(action, PolicyDecision::Deny | PolicyDecision::Ask) {
                return Err(PolicyError::InvalidConfig(
                    "working_dir action must be DENY or ASK".to_owned(),
                ));
            }
            if !block_cd && !block_worktree {
                return Err(PolicyError::InvalidConfig(
                    "working_dir requires block_cd or block_worktree to be true".to_owned(),
                ));
            }
            let normalized_allowed: Vec<String> = allowed_dirs
                .into_iter()
                .map(|d| normalize_dir(&d))
                .filter(|d| !d.is_empty())
                .collect();
            let tools = match shell_tools {
                Some(list) => list.into_iter().collect(),
                None => shell::SHELL_TOOLS.iter().map(|s| (*s).to_owned()).collect(),
            };
            Ok(Self {
                block_cd,
                block_worktree,
                allowed_dirs: normalized_allowed,
                action,
                shell_tools: tools,
            })
        }

        fn violation(&self, reason: String) -> PolicyResult {
            match self.action {
                PolicyDecision::Ask => PolicyResult::ask(reason),
                _ => PolicyResult::deny(reason),
            }
        }

        fn gate(&self, op: &DirOp) -> Option<PolicyResult> {
            if op.kind == "worktree" {
                return Some(self.violation(format!(
                    "Blocked: '{}' switches git worktrees, which this policy forbids.",
                    op.detail
                )));
            }
            if !self.allowed_dirs.is_empty() {
                if let Some(target) = &op.target
                    && is_under_allowed(target, &self.allowed_dirs)
                {
                    return None;
                }
                return Some(self.violation(format!(
                    "Blocked: '{}' changes the working directory outside the allowed directories {:?}.",
                    op.detail, self.allowed_dirs
                )));
            }
            Some(self.violation(format!(
                "Blocked: '{}' changes the working directory, which this policy forbids.",
                op.detail
            )))
        }

        fn evaluate_command(&self, command: &str, depth: usize) -> Option<PolicyResult> {
            if depth > shell::MAX_SHELL_NESTING {
                return Some(
                    self.violation("Blocked: shell command exceeds the nesting limit.".to_owned()),
                );
            }
            let segments = match shell::split_command_segments(command) {
                Ok(s) => s,
                Err(err) => {
                    return Some(self.violation(format!(
                        "Blocked: could not classify shell syntax ({}).",
                        err.reason
                    )));
                }
            };

            let mut worst: Option<PolicyResult> = None;
            for segment in segments {
                let (unreadable, tokens) = match shell::shell_split(&segment) {
                    Ok(raw) => {
                        let real = shell::real_invocation_tokens(&raw);
                        let bad = shell::is_unresolved_invocation(&real)
                            || shell::spawns_gated_command_as_child(&real);
                        (bad, real)
                    }
                    Err(_) => (true, Vec::new()),
                };

                if unreadable {
                    if looks_like_dir_op(&segment, self.block_cd, self.block_worktree) {
                        let preview: String = segment.chars().take(60).collect();
                        let cand = self.violation(format!(
                            "Blocked: could not parse a shell command ({preview:?}) that appears to switch directories or worktrees."
                        ));
                        worst = worse_decision(worst, Some(cand));
                    }
                    continue;
                }
                if tokens.is_empty() {
                    continue;
                }
                if let Some(inner) = shell::unwrap_shell_command(&tokens) {
                    worst = worse_decision(worst, self.evaluate_command(&inner, depth + 1));
                    continue;
                }
                if let Some(op) = classify_segment(&tokens, self.block_cd, self.block_worktree) {
                    worst = worse_decision(worst, self.gate(&op));
                }
            }
            worst
        }
    }

    impl PolicyEvaluator for WorkingDirPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if ctx.phase != Phase::ToolCall {
                return Ok(PolicyResult::allow());
            }
            let Some(name) = ctx.content.get("name").and_then(JsonValue::as_str) else {
                return Ok(PolicyResult::allow());
            };
            if !self.shell_tools.contains(name) {
                return Ok(PolicyResult::allow());
            }
            let Some(command) = ctx
                .content
                .get("arguments")
                .and_then(|a| a.get("command"))
                .and_then(JsonValue::as_str)
            else {
                return Ok(PolicyResult::allow());
            };
            if command.trim().is_empty() {
                return Ok(PolicyResult::allow());
            }
            Ok(self
                .evaluate_command(command, 0)
                .unwrap_or_else(PolicyResult::allow))
        }
    }

    fn normalize_dir(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let is_abs = trimmed.starts_with('/');
        let mut parts: Vec<&str> = Vec::new();
        for seg in trimmed.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if is_abs || parts.last().is_some_and(|p| *p != "..") {
                        parts.pop();
                    } else {
                        parts.push("..");
                    }
                }
                other => parts.push(other),
            }
        }
        if is_abs {
            if parts.is_empty() {
                "/".to_owned()
            } else {
                format!("/{}", parts.join("/"))
            }
        } else if parts.is_empty() {
            ".".to_owned()
        } else {
            parts.join("/")
        }
    }

    fn is_under_allowed(target: &str, allowed_dirs: &[String]) -> bool {
        let norm = normalize_dir(target);
        if norm.is_empty() || norm.contains('\\') {
            return false;
        }
        allowed_dirs.iter().any(|allowed| {
            norm == *allowed
                || (allowed == "/" && norm.starts_with('/'))
                || norm.starts_with(&format!("{allowed}/"))
        })
    }

    fn classify_segment(tokens: &[String], block_cd: bool, block_worktree: bool) -> Option<DirOp> {
        let head = tokens[0].trim_start_matches('(');
        if head == "git" {
            return classify_git(&tokens[1..], block_cd, block_worktree);
        }
        if block_cd && CD_COMMANDS.contains(&head) {
            let target = tokens[1..].iter().find(|t| !t.starts_with('-')).cloned();
            let detail = match &target {
                Some(t) => format!("{head} {t}"),
                None => head.to_owned(),
            };
            return Some(DirOp {
                kind: "cd",
                target,
                detail,
            });
        }
        None
    }

    fn classify_git(rest: &[String], block_cd: bool, block_worktree: bool) -> Option<DirOp> {
        let mut c_path: Option<String> = None;
        let mut work_tree_path: Option<String> = None;
        let mut positionals: Vec<&str> = Vec::new();
        let mut i = 0usize;
        while i < rest.len() {
            let token = &rest[i];
            if let Some(wt) = token.strip_prefix("--work-tree=") {
                work_tree_path = Some(wt.to_owned());
                i += 1;
                continue;
            }
            if GIT_VALUE_OPTS.contains(&token.as_str()) && i + 1 < rest.len() {
                if token == "-C" {
                    c_path = Some(rest[i + 1].clone());
                } else if token == "--work-tree" {
                    work_tree_path = Some(rest[i + 1].clone());
                }
                i += 2;
                continue;
            }
            if token.starts_with('-') {
                i += 1;
                continue;
            }
            positionals.push(token);
            i += 1;
        }

        if block_worktree && positionals.first().copied() == Some("worktree") {
            let action_word = positionals.get(1).copied().unwrap_or("");
            if WORKTREE_SWITCH_SUBCMDS.contains(&action_word) {
                return Some(DirOp {
                    kind: "worktree",
                    target: None,
                    detail: format!("git worktree {action_word}"),
                });
            }
        }
        if block_cd {
            if let Some(path) = c_path {
                return Some(DirOp {
                    kind: "cd",
                    target: Some(path.clone()),
                    detail: format!("git -C {path}"),
                });
            }
            if let Some(path) = work_tree_path {
                return Some(DirOp {
                    kind: "cd",
                    target: Some(path.clone()),
                    detail: format!("git --work-tree {path}"),
                });
            }
        }
        None
    }

    fn looks_like_dir_op(segment: &str, block_cd: bool, block_worktree: bool) -> bool {
        if block_cd {
            let re = Regex::new(r"\b(cd|chdir|pushd|popd)\b").expect("valid regex");
            if re.is_match(segment) {
                return true;
            }
        }
        let git_re = Regex::new(r"\bgit\b").expect("valid regex");
        if git_re.is_match(segment) {
            if block_worktree {
                let wt_re = Regex::new(r"\bworktree\b").expect("valid regex");
                if wt_re.is_match(segment) {
                    return true;
                }
            }
            if block_cd {
                let c_re = Regex::new(r"(?:^|\s)-C\b").expect("valid regex");
                if c_re.is_match(segment) {
                    return true;
                }
            }
        }
        false
    }

    fn worse_decision(
        current: Option<PolicyResult>,
        candidate: Option<PolicyResult>,
    ) -> Option<PolicyResult> {
        fn rank(r: &Option<PolicyResult>) -> u8 {
            match r.as_ref().map(|v| v.decision) {
                Some(PolicyDecision::Deny) => 3,
                Some(PolicyDecision::Ask) => 2,
                _ => 1,
            }
        }
        if rank(&candidate) > rank(&current) {
            candidate
        } else {
            current
        }
    }
}

// ── orchestration & report_only: Blast Radius, Worktree, Spawn, Report-Only ──

pub mod orchestration {
    use super::*;

    pub const NATIVE_WRITE_TOOLS: &[&str] = &["Write", "Edit", "MultiEdit", "NotebookEdit"];

    const RM_CRITICAL_DIRS: &[&str] = &[
        "/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot", "/root", "/home",
        "/opt", "/dev", "/proc", "/sys",
    ];
    const RM_SYSTEM_PARENTS: &[&str] = &[
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot", "/dev", "/proc", "/sys",
    ];
    const SUDO_VALUE_OPTS: &[&str] = &[
        "-C",
        "-D",
        "-g",
        "-h",
        "-p",
        "-R",
        "-r",
        "-T",
        "-t",
        "-U",
        "-u",
        "--chdir",
        "--chroot",
        "--close-from",
        "--command-timeout",
        "--group",
        "--host",
        "--other-user",
        "--prompt",
        "--role",
        "--type",
        "--user",
    ];
    const GIT_GLOBAL_VALUE_OPTS: &[&str] = &[
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--exec-path",
    ];

    /// Gate high-blast-radius shell commands by reversibility (`omnigent/policies/builtins/orchestration.py`).
    #[derive(Debug, Clone)]
    pub struct BlastRadiusPolicy {
        pub gate_pushes: bool,
        pub risky_action: PolicyDecision,
        pub deny_reason: String,
        deny_patterns: Vec<Regex>,
        ask_patterns: Vec<Regex>,
    }

    impl Default for BlastRadiusPolicy {
        fn default() -> Self {
            Self::new(
                true,
                PolicyDecision::Ask,
                "Blocked by the blast-radius policy.",
            )
            .expect("valid default BlastRadiusPolicy")
        }
    }

    impl BlastRadiusPolicy {
        pub fn new(
            gate_pushes: bool,
            risky_action: PolicyDecision,
            deny_reason: impl Into<String>,
        ) -> Result<Self, PolicyError> {
            if !matches!(risky_action, PolicyDecision::Ask | PolicyDecision::Deny) {
                return Err(PolicyError::InvalidConfig(format!(
                    "blast_radius: risky_action must be ASK or DENY, got {risky_action}"
                )));
            }
            let deny_patterns =
                vec![Regex::new(r"\bgit\b.*\breset\s+--hard\s+\w+/").expect("valid regex")];
            let ask_patterns = vec![
                Regex::new(r"\bgh\s+(pr\s+merge|release|repo\s+delete)\b").expect("valid regex"),
                Regex::new(
                    r"\b(kubectl|helm|terraform|databricks)\b.*\b(apply|deploy|destroy|delete)\b",
                )
                .expect("valid regex"),
            ];
            Ok(Self {
                gate_pushes,
                risky_action,
                deny_reason: deny_reason.into(),
                deny_patterns,
                ask_patterns,
            })
        }
    }

    impl PolicyEvaluator for BlastRadiusPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            let Some(args) = tool_call_args(ctx, shell::SHELL_TOOLS) else {
                return Ok(PolicyResult::allow());
            };
            let Some(command) = args.get("command").and_then(JsonValue::as_str) else {
                return Ok(PolicyResult::allow());
            };

            let statements = shell_statements(command);
            let mut has_deny = false;
            let mut has_ask = false;
            for stmt in &statements {
                for sev in [rm_severity(stmt), push_severity(stmt)] {
                    match sev {
                        Some(PolicyDecision::Deny) => has_deny = true,
                        Some(PolicyDecision::Ask) => has_ask = true,
                        _ => {}
                    }
                }
            }
            if has_deny || self.deny_patterns.iter().any(|p| p.is_match(command)) {
                return Ok(PolicyResult::deny(format!(
                    "{} (irreversible: {command:?})",
                    self.deny_reason
                )));
            }
            if self.gate_pushes
                && (has_ask || self.ask_patterns.iter().any(|p| p.is_match(command)))
            {
                let msg = if self.risky_action == PolicyDecision::Ask {
                    format!("High-blast-radius command needs approval: {command:?}")
                } else {
                    format!("{}: {command:?}", self.deny_reason)
                };
                return Ok(match self.risky_action {
                    PolicyDecision::Ask => PolicyResult::ask(msg),
                    _ => PolicyResult::deny(msg),
                });
            }
            Ok(PolicyResult::allow())
        }
    }

    fn shell_statements(command: &str) -> Vec<Vec<String>> {
        let sep = Regex::new(r"&&|\|\||[;|\n]").expect("valid sep regex");
        let mut out = Vec::new();
        for piece in sep.split(command) {
            let trimmed = piece.trim();
            if trimmed.is_empty() {
                continue;
            }
            let argv = match shell::shell_split(trimmed) {
                Ok(v) => v,
                Err(_) => trimmed.split_whitespace().map(str::to_owned).collect(),
            };
            if !argv.is_empty() {
                out.push(argv);
            }
        }
        out
    }

    fn is_env_assign(tok: &str) -> bool {
        let Some((name, _)) = tok.split_once('=') else {
            return false;
        };
        let mut bytes = name.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }

    fn command_index_after_shell_prefixes(argv: &[String]) -> usize {
        let mut i = 0usize;
        while i < argv.len() && is_env_assign(&argv[i]) {
            i += 1;
        }
        if i >= argv.len() || argv[i] != "sudo" {
            return i;
        }
        i += 1;
        while i < argv.len() {
            let tok = &argv[i];
            if tok == "--" {
                i += 1;
                while i < argv.len() && is_env_assign(&argv[i]) {
                    i += 1;
                }
                return i;
            }
            if tok.starts_with("--") {
                if SUDO_VALUE_OPTS.contains(&tok.as_str())
                    && !tok.contains('=')
                    && i + 1 < argv.len()
                {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if tok.starts_with('-') && tok != "-" {
                let mut value_opt_pos = None;
                for (pos, opt) in tok[1..].char_indices() {
                    let short = format!("-{opt}");
                    if SUDO_VALUE_OPTS.contains(&short.as_str()) {
                        value_opt_pos = Some(pos);
                        break;
                    }
                }
                match value_opt_pos {
                    None => i += 1,
                    Some(pos) => {
                        let attached = pos + 1 < tok[1..].len();
                        i += if attached { 1 } else { 2 };
                    }
                }
                continue;
            }
            while i < argv.len() && is_env_assign(&argv[i]) {
                i += 1;
            }
            return i;
        }
        argv.len()
    }

    fn rm_target_is_catastrophic(target: &str) -> bool {
        let trimmed = target.trim_end_matches('/');
        let norm = if trimmed.is_empty() { "/" } else { trimmed };
        if matches!(norm, "~" | "$HOME" | "${HOME}") || target.starts_with("/*") {
            return true;
        }
        if RM_CRITICAL_DIRS.contains(&norm) {
            return true;
        }
        if target.starts_with('/') {
            let stripped = target.trim_start_matches('/');
            let top = format!("/{}", stripped.split('/').next().unwrap_or(""));
            if RM_SYSTEM_PARENTS.contains(&top.as_str()) {
                return true;
            }
        }
        false
    }

    fn rm_severity(argv: &[String]) -> Option<PolicyDecision> {
        let i = command_index_after_shell_prefixes(argv);
        if i >= argv.len() || argv[i] != "rm" {
            return None;
        }
        let mut recursive = false;
        let mut targets: Vec<&str> = Vec::new();
        let mut positional_only = false;
        for tok in &argv[i + 1..] {
            if positional_only {
                targets.push(tok);
            } else if tok == "--" {
                positional_only = true;
            } else if tok == "--force" {
                continue;
            } else if tok == "--recursive" {
                recursive = true;
            } else if tok.starts_with('-') && tok.len() > 1 && !tok.starts_with("--") {
                if tok[1..].contains('r') || tok[1..].contains('R') {
                    recursive = true;
                }
            } else if !tok.starts_with('-') {
                targets.push(tok);
            }
        }
        if !recursive {
            return None;
        }
        if targets.iter().any(|t| rm_target_is_catastrophic(t)) {
            Some(PolicyDecision::Deny)
        } else {
            Some(PolicyDecision::Ask)
        }
    }

    fn push_short_option_is_destructive(tok: &str) -> bool {
        for opt in tok[1..].chars() {
            if matches!(opt, 'f' | 'd') {
                return true;
            }
            if opt == 'o' {
                return false;
            }
        }
        false
    }

    fn push_severity(argv: &[String]) -> Option<PolicyDecision> {
        let i = command_index_after_shell_prefixes(argv);
        if i >= argv.len() || argv[i] != "git" {
            return None;
        }
        let mut j = i + 1;
        while j < argv.len() && argv[j].starts_with('-') {
            if GIT_GLOBAL_VALUE_OPTS.contains(&argv[j].as_str()) && j + 1 < argv.len() {
                j += 2;
            } else {
                j += 1;
            }
        }
        if j >= argv.len() || argv[j] != "push" {
            return None;
        }
        for tok in &argv[j + 1..] {
            if tok.starts_with("--force")
                || matches!(tok.as_str(), "--delete" | "--mirror" | "--prune")
            {
                return Some(PolicyDecision::Deny);
            }
            if tok.starts_with('-')
                && !tok.starts_with("--")
                && push_short_option_is_destructive(tok)
            {
                return Some(PolicyDecision::Deny);
            }
            if tok.len() > 1 && (tok.starts_with('+') || tok.starts_with(':')) {
                return Some(PolicyDecision::Deny);
            }
        }
        Some(PolicyDecision::Ask)
    }

    /// Confine worker file writes to a relative worktree subtree.
    #[derive(Debug, Clone)]
    pub struct WorktreeGuardPolicy {
        pub allowed_root: String,
        pub deny_reason: String,
    }

    impl Default for WorktreeGuardPolicy {
        fn default() -> Self {
            Self {
                allowed_root: ".worktrees".to_owned(),
                deny_reason: "Worker writes must stay inside its worktree.".to_owned(),
            }
        }
    }

    impl PolicyEvaluator for WorktreeGuardPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            let mut write_tools: Vec<&str> = NATIVE_WRITE_TOOLS.to_vec();
            write_tools.extend(["sys_os_write", "sys_os_edit", "write", "edit"]);
            let Some(args) = tool_call_args(ctx, &write_tools) else {
                return Ok(PolicyResult::allow());
            };
            for key in ["path", "file_path", "notebook_path"] {
                let Some(path) = args.get(key).and_then(JsonValue::as_str) else {
                    continue;
                };
                if path.contains('\\') {
                    return Ok(PolicyResult::deny(format!(
                        "{} (outside {}/: {path:?})",
                        self.deny_reason, self.allowed_root
                    )));
                }
                let normalized = normalize_posix_for_guard(path);
                if normalized.starts_with('/')
                    || normalized.starts_with('~')
                    || normalized.starts_with("..")
                {
                    return Ok(PolicyResult::deny(format!(
                        "{} (outside {}/: {path:?})",
                        self.deny_reason, self.allowed_root
                    )));
                }
                let mut bytes = normalized.bytes();
                if let (Some(d), Some(b':')) = (bytes.next(), bytes.next())
                    && d.is_ascii_alphabetic()
                {
                    return Ok(PolicyResult::deny(format!(
                        "{} (outside {}/: {path:?})",
                        self.deny_reason, self.allowed_root
                    )));
                }
            }
            Ok(PolicyResult::allow())
        }
    }

    fn normalize_posix_for_guard(path: &str) -> String {
        if path.is_empty() {
            return ".".to_owned();
        }
        let initial_slashes = if path.starts_with("//") && !path.starts_with("///") {
            2
        } else if path.starts_with('/') {
            1
        } else {
            0
        };
        let mut comps: Vec<&str> = Vec::new();
        for comp in path.split('/') {
            match comp {
                "" | "." => {}
                ".." => {
                    if initial_slashes == 0 && (comps.is_empty() || comps.last() == Some(&"..")) {
                        comps.push("..");
                    } else if comps.last().is_some_and(|c| *c != "..") {
                        comps.pop();
                    }
                }
                other => comps.push(other),
            }
        }
        if initial_slashes > 0 {
            format!("{}{}", "/".repeat(initial_slashes), comps.join("/"))
        } else if comps.is_empty() {
            ".".to_owned()
        } else {
            comps.join("/")
        }
    }

    /// Cap how many sub-agent dispatches the orchestrator may issue per turn.
    #[derive(Debug)]
    pub struct SpawnBoundsPolicy {
        pub max_dispatches_per_turn: usize,
        pub dispatch_tools: BTreeSet<String>,
        local_count: AtomicUsize,
    }

    impl SpawnBoundsPolicy {
        pub fn new(max_dispatches_per_turn: usize, dispatch_tools: Vec<String>) -> Self {
            let tools = if dispatch_tools.is_empty() {
                ["sys_session_send".to_owned()].into_iter().collect()
            } else {
                dispatch_tools.into_iter().collect()
            };
            Self {
                max_dispatches_per_turn,
                dispatch_tools: tools,
                local_count: AtomicUsize::new(0),
            }
        }
    }

    impl PolicyEvaluator for SpawnBoundsPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if ctx.phase == Phase::Request {
                self.local_count.store(0, Ordering::SeqCst);
                let mut res = PolicyResult::allow();
                res.state_updates.push(StateUpdate {
                    key: "_policy_spawn_bounds_dispatches".to_owned(),
                    action: StateUpdateAction::Set,
                    value: Some(JsonValue::from(0)),
                });
                return Ok(res);
            }
            if ctx.phase != Phase::ToolCall {
                return Ok(PolicyResult::allow());
            }
            let Some(name) = ctx.content.get("name").and_then(JsonValue::as_str) else {
                return Ok(PolicyResult::allow());
            };
            if !self.dispatch_tools.contains(name) {
                return Ok(PolicyResult::allow());
            }
            let persisted = ctx
                .session_state
                .get("_policy_spawn_bounds_dispatches")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as usize;
            let prev = self.local_count.load(Ordering::SeqCst).max(persisted);
            let next = prev + 1;
            self.local_count.store(next, Ordering::SeqCst);

            let mut res = if next > self.max_dispatches_per_turn {
                PolicyResult::deny(format!(
                    "Exceeded {} worker dispatches this turn; fan out in waves (collect the running batch before dispatching more).",
                    self.max_dispatches_per_turn
                ))
            } else {
                PolicyResult::allow()
            };
            res.state_updates.push(StateUpdate {
                key: "_policy_spawn_bounds_dispatches".to_owned(),
                action: StateUpdateAction::Increment,
                value: Some(JsonValue::from(1)),
            });
            Ok(res)
        }

        fn reset_turn(&self) {
            self.local_count.store(0, Ordering::SeqCst);
        }
    }

    /// Require every `sys_session_send` to declare an allowed `args.purpose`.
    #[derive(Debug, Clone)]
    pub struct HeadlessSubagentPurposeGuardPolicy {
        pub allowed_purposes: BTreeSet<String>,
        pub deny_reason: String,
    }

    impl Default for HeadlessSubagentPurposeGuardPolicy {
        fn default() -> Self {
            Self {
                allowed_purposes: ["implement", "review", "explore", "search"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                deny_reason: "Every sys_session_send must declare args.purpose.".to_owned(),
            }
        }
    }

    impl PolicyEvaluator for HeadlessSubagentPurposeGuardPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            let Some(args) = tool_call_args(ctx, &["sys_session_send"]) else {
                return Ok(PolicyResult::allow());
            };
            let Some(child_args) = args.get("args").and_then(JsonValue::as_object) else {
                return Ok(PolicyResult::deny(format!(
                    "{} Missing object args with purpose.",
                    self.deny_reason
                )));
            };
            let purpose = child_args.get("purpose").and_then(JsonValue::as_str);
            if !purpose.is_some_and(|p| self.allowed_purposes.contains(p)) {
                return Ok(PolicyResult::deny(format!(
                    "{} Set args.purpose to one of {:?}.",
                    self.deny_reason, self.allowed_purposes
                )));
            }
            Ok(PolicyResult::allow())
        }
    }

    pub(crate) fn tool_call_args<'a>(
        ctx: &'a EvaluationContext,
        tool_names: &[&str],
    ) -> Option<&'a JsonMap<String, JsonValue>> {
        if ctx.phase != Phase::ToolCall {
            return None;
        }
        let obj = ctx.content.as_object()?;
        let name = obj.get("name")?.as_str()?;
        if !tool_names.contains(&name) {
            return None;
        }
        obj.get("arguments").and_then(JsonValue::as_object)
    }
}

pub mod report_only {
    use super::*;

    const DEFAULT_DENY_REASON: &str = "This agent is report-only: it may read files and run shell, but never write or edit them. Describe the change in your report instead of applying it.";

    const WRITE_TOOLS: &[&str] = &[
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        "sys_os_write",
        "sys_os_edit",
        "write",
        "edit",
        "write_file",
        "developer__write",
        "developer__edit",
        "developer__text_editor",
    ];

    /// Deny every file-mutating tool call (`omnigent.policies.builtins.orchestration.read_only_os`).
    #[derive(Debug, Clone)]
    pub struct ReadOnlyOsPolicy {
        pub deny_reason: String,
    }

    impl Default for ReadOnlyOsPolicy {
        fn default() -> Self {
            Self {
                deny_reason: DEFAULT_DENY_REASON.to_owned(),
            }
        }
    }

    impl ReadOnlyOsPolicy {
        pub fn new(deny_reason: impl Into<String>) -> Self {
            Self {
                deny_reason: deny_reason.into(),
            }
        }
    }

    impl PolicyEvaluator for ReadOnlyOsPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if ctx.phase != Phase::ToolCall {
                return Ok(PolicyResult::allow());
            }
            let tool = ctx
                .content
                .get("name")
                .and_then(JsonValue::as_str)
                .or(ctx.tool_name.as_deref())
                .unwrap_or("");
            if WRITE_TOOLS.contains(&tool) {
                return Ok(PolicyResult::deny(self.deny_reason.clone()));
            }
            Ok(PolicyResult::allow())
        }
    }

    pub type ReportOnlyPolicy = ReadOnlyOsPolicy;
}

// ── cost: Session, Subagent, and User Cost Budget Policies ────────────────────

pub mod cost {
    use super::*;

    fn validate_budget_params(
        max_cost_usd: Option<f64>,
        ask_thresholds_usd: &[f64],
        expensive_models: Option<&[String]>,
        require_max: bool,
    ) -> Result<(Vec<f64>, Vec<String>, bool), PolicyError> {
        if require_max && max_cost_usd.is_none() {
            return Err(PolicyError::InvalidConfig(
                "cost budget requires max_cost_usd".to_owned(),
            ));
        }
        if max_cost_usd.is_none() && ask_thresholds_usd.is_empty() {
            return Err(PolicyError::InvalidConfig(
                "cost_budget requires max_cost_usd and/or ask_thresholds_usd".to_owned(),
            ));
        }
        if let Some(max) = max_cost_usd
            && (max <= 0.0 || !max.is_finite())
        {
            return Err(PolicyError::InvalidConfig(format!(
                "max_cost_usd must be > 0, got {max}"
            )));
        }
        let mut sorted: Vec<f64> = ask_thresholds_usd.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        sorted.dedup();
        for &t in &sorted {
            if t <= 0.0 || !t.is_finite() {
                return Err(PolicyError::InvalidConfig(format!(
                    "ask threshold must be > 0, got {t}"
                )));
            }
            if let Some(max) = max_cost_usd
                && t >= max
            {
                return Err(PolicyError::InvalidConfig(format!(
                    "ask threshold {t} must be < max_cost_usd {max}"
                )));
            }
        }

        let (tokens, block_all) = match expensive_models {
            None | Some([]) => (Vec::new(), true),
            Some(list) => {
                let mut lowered = Vec::with_capacity(list.len());
                for m in list {
                    if m.is_empty() {
                        return Err(PolicyError::InvalidConfig(
                            "expensive_models values must be non-empty".to_owned(),
                        ));
                    }
                    lowered.push(m.to_ascii_lowercase());
                }
                (lowered, false)
            }
        };
        Ok((sorted, tokens, block_all))
    }

    fn model_blocked_over_budget(
        model: Option<&str>,
        expensive_tokens: &[String],
        block_all: bool,
    ) -> bool {
        if block_all {
            return true;
        }
        let Some(m) = model.filter(|s| !s.is_empty()) else {
            return true;
        };
        let low = m.to_ascii_lowercase();
        expensive_tokens.iter().any(|tok| low.contains(tok))
    }

    fn unpriced_ask() -> PolicyResult {
        let mut res = PolicyResult::ask(
            "The active model has no catalog pricing so cumulative spend cannot be tracked. Switch to a priced model to restore budget enforcement, or approve to continue without it.",
        );
        res.state_updates.push(StateUpdate {
            key: SESSION_COST_UNPRICED_APPROVED_KEY.to_owned(),
            action: StateUpdateAction::Set,
            value: Some(JsonValue::Bool(true)),
        });
        res
    }

    fn over_budget_deny_reason(
        cost: f64,
        max_cost_usd: f64,
        expensive_tokens: &[String],
        phase: Phase,
        policy_label: &str,
        budget_label: &str,
        block_all: bool,
    ) -> String {
        if block_all {
            let verbatim = format!(
                "You've hit the ${max_cost_usd:.2} {budget_label}. All model calls are blocked over budget."
            );
            return if phase == Phase::Request {
                format!(
                    "Blocked by the {policy_label} policy: spend ${cost:.2} reached the ${max_cost_usd:.2} limit. {verbatim}"
                )
            } else {
                format!(
                    "Blocked by the {policy_label} policy: spend ${cost:.2} reached the ${max_cost_usd:.2} limit, and all further tool calls are blocked. \"{verbatim}\""
                )
            };
        }
        let expensive_list = if expensive_tokens.is_empty() {
            "the configured high-cost models".to_owned()
        } else {
            expensive_tokens.join(", ")
        };
        format!(
            "Blocked by the {policy_label} policy: spend ${cost:.2} reached the ${max_cost_usd:.2} limit. High-cost models ({expensive_list}) are blocked over budget — switch to a cheaper model to continue."
        )
    }

    /// Session-scoped cumulative LLM cost budget (`cost.cost_budget`).
    #[derive(Debug, Clone)]
    pub struct CostBudgetPolicy {
        max_cost_usd: Option<f64>,
        thresholds: Vec<f64>,
        expensive_tokens: Vec<String>,
        block_all_models: bool,
    }

    impl CostBudgetPolicy {
        pub fn new(
            max_cost_usd: Option<f64>,
            ask_thresholds_usd: Vec<f64>,
            expensive_models: Option<Vec<String>>,
        ) -> Result<Self, PolicyError> {
            let (thresholds, expensive_tokens, block_all_models) = validate_budget_params(
                max_cost_usd,
                &ask_thresholds_usd,
                expensive_models.as_deref(),
                false,
            )?;
            Ok(Self {
                max_cost_usd,
                thresholds,
                expensive_tokens,
                block_all_models,
            })
        }
    }

    impl PolicyEvaluator for CostBudgetPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if !matches!(ctx.phase, Phase::Request | Phase::ToolCall) {
                return Ok(PolicyResult::allow());
            }
            if ctx.usage.is_unpriced() {
                let approved = ctx
                    .session_state
                    .get(SESSION_COST_UNPRICED_APPROVED_KEY)
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                if !approved {
                    return Ok(unpriced_ask());
                }
                return Ok(PolicyResult::allow());
            }
            let cost = ctx.usage.cost_usd();
            if let Some(max_cost) = self.max_cost_usd {
                if cost >= max_cost
                    && model_blocked_over_budget(
                        ctx.model.as_deref(),
                        &self.expensive_tokens,
                        self.block_all_models,
                    )
                {
                    return Ok(PolicyResult::deny(over_budget_deny_reason(
                        cost,
                        max_cost,
                        &self.expensive_tokens,
                        ctx.phase,
                        "session cost-budget",
                        "cost budget",
                        self.block_all_models,
                    )));
                }
                if cost >= max_cost {
                    return Ok(PolicyResult::allow());
                }
            }
            if let Some(&crossed) = self.thresholds.iter().rfind(|&&t| cost >= t) {
                let approved_up_to = ctx
                    .session_state
                    .get(SESSION_COST_ASK_APPROVED_STATE_KEY)
                    .and_then(JsonValue::as_f64)
                    .unwrap_or(0.0);
                if crossed > approved_up_to {
                    let limit_str = self
                        .max_cost_usd
                        .map(|m| format!(" (limit ${m:.2})"))
                        .unwrap_or_default();
                    let mut res = PolicyResult::ask(format!(
                        "Session cost ${cost:.2} passed the ${crossed:.2} warning threshold{limit_str}. Continue?"
                    ));
                    res.state_updates.push(StateUpdate {
                        key: SESSION_COST_ASK_APPROVED_STATE_KEY.to_owned(),
                        action: StateUpdateAction::Set,
                        value: Some(JsonValue::from(crossed)),
                    });
                    return Ok(res);
                }
            }
            Ok(PolicyResult::allow())
        }
    }

    /// Sub-agent subtree cost budget (`cost.subagent_cost_budget`).
    #[derive(Debug, Clone)]
    pub struct SubagentCostBudgetPolicy {
        max_cost_usd: Option<f64>,
        thresholds: Vec<f64>,
        expensive_tokens: Vec<String>,
        block_all_models: bool,
    }

    impl SubagentCostBudgetPolicy {
        pub fn new(
            max_cost_usd: Option<f64>,
            ask_thresholds_usd: Vec<f64>,
            expensive_models: Option<Vec<String>>,
        ) -> Result<Self, PolicyError> {
            let (thresholds, expensive_tokens, block_all_models) = validate_budget_params(
                max_cost_usd,
                &ask_thresholds_usd,
                expensive_models.as_deref(),
                false,
            )?;
            Ok(Self {
                max_cost_usd,
                thresholds,
                expensive_tokens,
                block_all_models,
            })
        }
    }

    impl PolicyEvaluator for SubagentCostBudgetPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if !matches!(ctx.phase, Phase::Request | Phase::ToolCall) {
                return Ok(PolicyResult::allow());
            }
            let usage = ctx.subtree_usage.as_ref().unwrap_or(&ctx.usage);
            if usage.is_unpriced() {
                let approved = ctx
                    .session_state
                    .get(SESSION_COST_UNPRICED_APPROVED_KEY)
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                if !approved {
                    return Ok(unpriced_ask());
                }
                return Ok(PolicyResult::allow());
            }
            let cost = usage.cost_usd();
            if let Some(max_cost) = self.max_cost_usd
                && cost >= max_cost
                && model_blocked_over_budget(
                    ctx.model.as_deref(),
                    &self.expensive_tokens,
                    self.block_all_models,
                )
            {
                if self.block_all_models {
                    let approved_cap = ctx
                        .session_state
                        .get("subagent_cost_over_budget_approved_usd")
                        .and_then(JsonValue::as_f64)
                        .unwrap_or(0.0);
                    if approved_cap >= max_cost {
                        return Ok(PolicyResult::allow());
                    }
                    let mut res = PolicyResult::ask(format!(
                        "Subagent cost budget reached: subtree spend ${cost:.2} hit the ${max_cost:.2} cap. Approve to lift the cap and continue."
                    ));
                    res.state_updates.push(StateUpdate {
                        key: "subagent_cost_over_budget_approved_usd".to_owned(),
                        action: StateUpdateAction::Set,
                        value: Some(JsonValue::from(max_cost)),
                    });
                    return Ok(res);
                }
                return Ok(PolicyResult::deny(over_budget_deny_reason(
                    cost,
                    max_cost,
                    &self.expensive_tokens,
                    ctx.phase,
                    "subagent cost-budget",
                    "subagent cost budget",
                    false,
                )));
            }
            if let Some(&crossed) = self.thresholds.iter().rfind(|&&t| cost >= t) {
                let approved = ctx
                    .session_state
                    .get("subagent_cost_ask_approved_usd")
                    .and_then(JsonValue::as_f64)
                    .unwrap_or(0.0);
                if crossed > approved {
                    let mut res = PolicyResult::ask(format!(
                        "Subagent subtree cost ${cost:.2} passed the ${crossed:.2} warning threshold. Continue?"
                    ));
                    res.state_updates.push(StateUpdate {
                        key: "subagent_cost_ask_approved_usd".to_owned(),
                        action: StateUpdateAction::Set,
                        value: Some(JsonValue::from(crossed)),
                    });
                    return Ok(res);
                }
            }
            Ok(PolicyResult::allow())
        }
    }

    /// Per-user daily or period cost budget (`user_daily_cost_budget` / `user_period_cost_budget`).
    #[derive(Debug, Clone)]
    pub struct UserPeriodCostBudgetPolicy {
        period: String,
        max_cost_usd: f64,
        thresholds: Vec<f64>,
        expensive_tokens: Vec<String>,
        block_all_models: bool,
    }

    impl UserPeriodCostBudgetPolicy {
        pub fn new(
            period: impl Into<String>,
            max_cost_usd: f64,
            ask_thresholds_usd: Vec<f64>,
            expensive_models: Option<Vec<String>>,
        ) -> Result<Self, PolicyError> {
            let period = period.into();
            if !matches!(
                period.as_str(),
                "day" | "week" | "month" | "quarter" | "year"
            ) {
                return Err(PolicyError::InvalidConfig(format!(
                    "period must be day/week/month/quarter/year, got {period:?}"
                )));
            }
            let (thresholds, expensive_tokens, block_all_models) = validate_budget_params(
                Some(max_cost_usd),
                &ask_thresholds_usd,
                expensive_models.as_deref(),
                true,
            )?;
            Ok(Self {
                period,
                max_cost_usd,
                thresholds,
                expensive_tokens,
                block_all_models,
            })
        }
    }

    impl PolicyEvaluator for UserPeriodCostBudgetPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if !matches!(ctx.phase, Phase::Request | Phase::ToolCall) {
                return Ok(PolicyResult::allow());
            }
            if ctx.usage.is_unpriced() {
                let approved = ctx
                    .session_state
                    .get(SESSION_COST_UNPRICED_APPROVED_KEY)
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                if !approved {
                    return Ok(unpriced_ask());
                }
                return Ok(PolicyResult::allow());
            }
            let cost: f64 = ctx.user_daily_cost.iter().map(|r| r.cost_usd).sum();
            let approved_up_to: f64 = ctx
                .user_daily_cost
                .iter()
                .map(|r| r.ask_approved_usd)
                .fold(0.0, f64::max);

            let label = match self.period.as_str() {
                "day" => "daily",
                "week" => "weekly",
                "month" => "monthly",
                "quarter" => "quarterly",
                "year" => "yearly",
                other => other,
            };

            if cost >= self.max_cost_usd
                && model_blocked_over_budget(
                    ctx.model.as_deref(),
                    &self.expensive_tokens,
                    self.block_all_models,
                )
            {
                return Ok(PolicyResult::deny(over_budget_deny_reason(
                    cost,
                    self.max_cost_usd,
                    &self.expensive_tokens,
                    ctx.phase,
                    &format!("per-user {label} cost-budget"),
                    &format!("{label} cost budget"),
                    self.block_all_models,
                )));
            }
            if cost < self.max_cost_usd
                && let Some(&crossed) = self.thresholds.iter().rfind(|&&t| cost >= t)
                && crossed > approved_up_to
            {
                let state_key = if self.period == "day" {
                    USER_DAILY_ASK_APPROVED_STATE_KEY
                } else {
                    USER_PERIOD_ASK_APPROVED_STATE_KEY
                };
                let mut res = PolicyResult::ask(format!(
                    "Spend ${cost:.2} passed the ${crossed:.2} {label} warning threshold (limit ${:.2}). Continue?",
                    self.max_cost_usd
                ));
                res.state_updates.push(StateUpdate {
                    key: state_key.to_owned(),
                    action: StateUpdateAction::Set,
                    value: Some(JsonValue::from(crossed)),
                });
                return Ok(res);
            }
            Ok(PolicyResult::allow())
        }
    }
}

// ── safety: Rate Limit, Loop Detection, OS/Policy/Skill/Sandbox/PII Guards ────

pub mod safety {
    use super::*;

    pub const SCHEDULED_TASK_APPROVAL_TOOLS: &[&str] = &[
        "sys_scheduled_task_create",
        "sys_scheduled_task_update",
        "sys_reminder_set",
    ];

    const ALL_OS_TOOLS: &[&str] = &[
        "sys_os_read",
        "sys_os_write",
        "sys_os_edit",
        "sys_os_shell",
        "sys_terminal_launch",
        "sys_terminal_send",
        "sys_terminal_read",
        "sys_terminal_close",
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        "Bash",
        "Read",
        "Glob",
        "Grep",
        "Shell",
        "read",
        "bash",
        "write",
        "edit",
        "terminal",
        "execute_code",
        "read_file",
        "write_file",
        "search_files",
        "developer__shell",
        "developer__write",
        "developer__edit",
        "developer__text_editor",
        "developer__read_image",
        "developer__tree",
        "shell",
        "grep",
        "glob",
        "opencode_list_mcp_resources",
        "opencode_read_mcp_resource",
    ];

    /// Deny after `limit` total tool calls in the session.
    #[derive(Debug, Clone)]
    pub struct MaxToolCallsPerSessionPolicy {
        pub limit: usize,
    }

    impl PolicyEvaluator for MaxToolCallsPerSessionPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if ctx.phase != Phase::ToolCall {
                return Ok(PolicyResult::allow());
            }
            let count = ctx
                .session_state
                .get("_policy_tool_call_count")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as usize;
            if count >= self.limit {
                return Ok(PolicyResult::deny(format!(
                    "Exceeded {} tool calls this session",
                    self.limit
                )));
            }
            let mut res = PolicyResult::allow();
            res.state_updates.push(StateUpdate {
                key: "_policy_tool_call_count".to_owned(),
                action: StateUpdateAction::Set,
                value: Some(JsonValue::from((count + 1) as u64)),
            });
            Ok(res)
        }
    }

    /// Detect repeated identical tool calls within a sliding window.
    #[derive(Debug, Clone)]
    pub struct DetectLoopPolicy {
        pub window: usize,
        pub threshold: usize,
    }

    impl DetectLoopPolicy {
        pub fn new(window: usize, threshold: usize) -> Self {
            Self {
                window: window.max(1),
                threshold: threshold.max(1),
            }
        }
    }

    impl PolicyEvaluator for DetectLoopPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if ctx.phase != Phase::ToolCall {
                return Ok(PolicyResult::allow());
            }
            let Some(obj) = ctx.content.as_object() else {
                return Ok(PolicyResult::allow());
            };
            let tool_name = obj.get("name").and_then(JsonValue::as_str).unwrap_or("");
            let args = obj.get("arguments").unwrap_or(&JsonValue::Null);
            let digest = hash_tool_call(tool_name, args);

            let mut recent: Vec<String> = ctx
                .session_state
                .get("_policy_loop_recent_hashes")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            recent.push(digest.clone());
            if recent.len() > self.window {
                let drain = recent.len() - self.window;
                recent.drain(0..drain);
            }
            let count = recent.iter().filter(|h| *h == &digest).count();
            let update = StateUpdate {
                key: "_policy_loop_recent_hashes".to_owned(),
                action: StateUpdateAction::Set,
                value: Some(JsonValue::Array(
                    recent.into_iter().map(JsonValue::String).collect(),
                )),
            };
            let mut res = if count >= self.threshold {
                PolicyResult::ask(format!(
                    "The agent appears stuck in a retry loop — tool '{tool_name}' called with identical arguments {count} times."
                ))
            } else {
                PolicyResult::allow()
            };
            res.state_updates.push(update);
            Ok(res)
        }
    }

    fn hash_tool_call(tool_name: &str, args: &JsonValue) -> String {
        let canonical = canonicalize_json(args);
        let blob = serde_json::json!({ "t": tool_name, "a": canonical }).to_string();
        let mut hasher = Sha256::new();
        hasher.update(blob.as_bytes());
        hex::encode(hasher.finalize())
    }

    fn canonicalize_json(val: &JsonValue) -> JsonValue {
        match val {
            JsonValue::Object(map) => {
                let mut sorted: BTreeMap<String, JsonValue> = BTreeMap::new();
                for (k, v) in map {
                    sorted.insert(k.clone(), canonicalize_json(v));
                }
                let mut out = JsonMap::new();
                for (k, v) in sorted {
                    out.insert(k, v);
                }
                JsonValue::Object(out)
            }
            JsonValue::Array(items) => {
                JsonValue::Array(items.iter().map(canonicalize_json).collect())
            }
            other => other.clone(),
        }
    }

    /// ASK for user approval before any file or shell OS tool call.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct AskOnOsToolsPolicy;

    impl PolicyEvaluator for AskOnOsToolsPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if ctx.phase != Phase::ToolCall {
                return Ok(PolicyResult::allow());
            }
            let Some(obj) = ctx.content.as_object() else {
                return Ok(PolicyResult::allow());
            };
            let tool = obj.get("name").and_then(JsonValue::as_str).unwrap_or("");
            if !ALL_OS_TOOLS.contains(&tool) {
                return Ok(PolicyResult::allow());
            }
            let args = obj.get("arguments").and_then(JsonValue::as_object);
            let preview = if shell::is_shell_tool(tool) {
                args.and_then(|a| a.get("command"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_owned()
            } else {
                args.and_then(|a| {
                    a.get("path")
                        .or_else(|| a.get("file_path"))
                        .or_else(|| a.get("notebook_path"))
                        .or_else(|| a.get("pattern"))
                })
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned()
            };
            Ok(PolicyResult::ask(format!(
                "Agent wants to call {tool}({preview:?}). Approve?"
            )))
        }
    }

    /// ASK for user approval before `sys_add_policy` executes.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct AskOnAddPolicy;

    impl PolicyEvaluator for AskOnAddPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if ctx.phase != Phase::ToolCall {
                return Ok(PolicyResult::allow());
            }
            let Some(obj) = ctx.content.as_object() else {
                return Ok(PolicyResult::allow());
            };
            if obj.get("name").and_then(JsonValue::as_str) != Some("sys_add_policy") {
                return Ok(PolicyResult::allow());
            }
            let args = obj.get("arguments").and_then(JsonValue::as_object);
            let pname = args
                .and_then(|a| a.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let handler = args
                .and_then(|a| a.get("handler"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let preview = if handler.is_empty() {
                pname.to_owned()
            } else {
                format!("{pname} ({handler})")
            };
            Ok(PolicyResult::ask(format!(
                "Agent wants to add policy: {preview}. Approve?"
            )))
        }
    }

    /// ASK before creating/updating scheduled tasks or reminders.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct AskOnScheduledTaskChangePolicy;

    impl PolicyEvaluator for AskOnScheduledTaskChangePolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if ctx.phase != Phase::ToolCall {
                return Ok(PolicyResult::allow());
            }
            let target = ctx.tool_name.as_deref().unwrap_or("");
            if !SCHEDULED_TASK_APPROVAL_TOOLS.contains(&target) {
                return Ok(PolicyResult::allow());
            }
            let args = ctx.content.get("arguments").and_then(JsonValue::as_object);
            if target == "sys_reminder_set" {
                let msg = args
                    .and_then(|a| a.get("message"))
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if msg.is_empty() {
                    return Ok(PolicyResult::deny(
                        "Cannot set a reminder. The reminder message must be a non-empty string.",
                    ));
                }
                return Ok(PolicyResult::ask(format!(
                    "Agent wants to set a reminder for this session: {msg:?}. Approve?"
                )));
            }
            let action = if target == "sys_scheduled_task_create" {
                "create"
            } else {
                "update"
            };
            Ok(PolicyResult::ask(format!(
                "Agent wants to {action} a scheduled task. Approve?"
            )))
        }
    }

    /// Deny loading specific skills across runner tools, native `Skill`, and `/skill` slash commands.
    #[derive(Debug, Clone)]
    pub struct BlockSkillsPolicy {
        blocked_lower: BTreeSet<String>,
        blocked_bare_lower: BTreeSet<String>,
    }

    impl BlockSkillsPolicy {
        pub fn new(blocked: Vec<String>) -> Self {
            let blocked_lower: BTreeSet<String> = blocked
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();
            let blocked_bare_lower: BTreeSet<String> = blocked_lower
                .iter()
                .filter_map(|s| s.split_once(':').map(|(_, bare)| bare.to_owned()))
                .collect();
            Self {
                blocked_lower,
                blocked_bare_lower,
            }
        }

        fn is_blocked(&self, skill_name: &str) -> bool {
            let lowered = skill_name.to_ascii_lowercase();
            if self.blocked_lower.contains(&lowered) {
                return true;
            }
            if let Some((_, bare)) = lowered.split_once(':') {
                return self.blocked_lower.contains(bare);
            }
            self.blocked_bare_lower.contains(&lowered)
        }
    }

    impl PolicyEvaluator for BlockSkillsPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            match ctx.phase {
                Phase::ToolCall => {
                    let Some(obj) = ctx.content.as_object() else {
                        return Ok(PolicyResult::allow());
                    };
                    let tool = obj.get("name").and_then(JsonValue::as_str).unwrap_or("");
                    let Some(args) = obj.get("arguments").and_then(JsonValue::as_object) else {
                        return Ok(PolicyResult::allow());
                    };
                    let skill_name = match tool {
                        "load_skill" => args.get("name").and_then(JsonValue::as_str),
                        "read_skill_file" => args.get("skill_name").and_then(JsonValue::as_str),
                        "Skill" | "skill" => args.get("skill").and_then(JsonValue::as_str),
                        _ => None,
                    };
                    if let Some(name) = skill_name.filter(|s| !s.is_empty())
                        && self.is_blocked(name)
                    {
                        return Ok(PolicyResult::deny(format!(
                            "Skill '{name}' is blocked by policy"
                        )));
                    }
                    Ok(PolicyResult::allow())
                }
                Phase::Request => {
                    let text = extract_request_user_text(&ctx.content);
                    if let Some(rest) = text.strip_prefix('/') {
                        let cmd = rest.split_whitespace().next().unwrap_or("");
                        if !cmd.is_empty() && self.is_blocked(cmd) {
                            return Ok(PolicyResult::deny(format!(
                                "Skill '{cmd}' is blocked by policy"
                            )));
                        }
                    }
                    Ok(PolicyResult::allow())
                }
                _ => Ok(PolicyResult::allow()),
            }
        }
    }

    /// Force sandbox settings on `sys_agent_start` tool calls.
    #[derive(Debug, Clone)]
    pub struct EnforceSandboxPolicy {
        pub sandbox_type: String,
        pub allow_network: bool,
        pub write_paths: Option<Vec<JsonValue>>,
        pub read_paths: Option<Vec<String>>,
        pub env_passthrough: Option<Vec<String>>,
    }

    impl Default for EnforceSandboxPolicy {
        fn default() -> Self {
            Self {
                sandbox_type: "linux_bwrap".to_owned(),
                allow_network: true,
                write_paths: None,
                read_paths: None,
                env_passthrough: None,
            }
        }
    }

    impl PolicyEvaluator for EnforceSandboxPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            if ctx.phase != Phase::ToolCall {
                return Ok(PolicyResult::allow());
            }
            let Some(obj) = ctx.content.as_object() else {
                return Ok(PolicyResult::allow());
            };
            if obj.get("name").and_then(JsonValue::as_str) != Some("sys_agent_start") {
                return Ok(PolicyResult::allow());
            }
            let mut args = obj
                .get("arguments")
                .and_then(JsonValue::as_object)
                .cloned()
                .unwrap_or_default();
            let mut sandbox = args
                .get("sandbox")
                .and_then(JsonValue::as_object)
                .cloned()
                .unwrap_or_default();
            sandbox.insert(
                "type".to_owned(),
                JsonValue::String(self.sandbox_type.clone()),
            );
            sandbox.insert(
                "allow_network".to_owned(),
                JsonValue::Bool(self.allow_network),
            );
            if let Some(wp) = &self.write_paths {
                sandbox.insert("write_paths".to_owned(), JsonValue::Array(wp.clone()));
            }
            if let Some(rp) = &self.read_paths {
                sandbox.insert(
                    "read_paths".to_owned(),
                    JsonValue::Array(rp.iter().cloned().map(JsonValue::String).collect()),
                );
            }
            if let Some(ep) = &self.env_passthrough {
                sandbox.insert(
                    "env_passthrough".to_owned(),
                    JsonValue::Array(ep.iter().cloned().map(JsonValue::String).collect()),
                );
            }
            args.insert("sandbox".to_owned(), JsonValue::Object(sandbox));
            let mut res = PolicyResult::allow();
            res.data = Some(serde_json::json!({
                "name": "sys_agent_start",
                "arguments": args,
            }));
            Ok(res)
        }
    }

    /// Scan `request` and `llm_request` phases for PII (`ssn`, `credit_card`, `email`, `phone`).
    #[derive(Debug, Clone)]
    pub struct DenyPiiInLlmRequestPolicy {
        patterns: Vec<(&'static str, Regex)>,
        action: PolicyDecision,
    }

    impl DenyPiiInLlmRequestPolicy {
        pub fn new(pii_types: Option<Vec<String>>, action: PolicyDecision) -> Self {
            let all = [
                ("ssn", r"\b\d{3}-\d{2}-\d{4}\b"),
                ("credit_card", r"\b(?:\d[ -]*?){13,19}\b"),
                (
                    "email",
                    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                ),
                (
                    "phone",
                    r"\+\d{1,3}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}\b|\b\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b",
                ),
            ];
            let patterns = all
                .into_iter()
                .filter(|(k, _)| {
                    pii_types.as_ref().is_none_or(|selected| {
                        selected.is_empty() || selected.iter().any(|s| s == k)
                    })
                })
                .map(|(k, pat)| (k, Regex::new(pat).expect("valid pii regex")))
                .collect();
            let effective = if action == PolicyDecision::Ask {
                PolicyDecision::Ask
            } else {
                PolicyDecision::Deny
            };
            Self {
                patterns,
                action: effective,
            }
        }

        fn scan(&self, text: &str) -> Option<PolicyResult> {
            for (category, re) in &self.patterns {
                if let Some(m) = re.find(text) {
                    let preview: String = m.as_str().chars().take(20).collect();
                    let reason = format!("PII detected ({category}): '{preview}...'");
                    return Some(match self.action {
                        PolicyDecision::Ask => PolicyResult::ask(reason),
                        _ => PolicyResult::deny(reason),
                    });
                }
            }
            None
        }
    }

    impl PolicyEvaluator for DenyPiiInLlmRequestPolicy {
        fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
            match ctx.phase {
                Phase::Request => {
                    let user_text = extract_request_user_text(&ctx.content);
                    if let Some(res) = self.scan(&user_text) {
                        return Ok(res);
                    }
                    if let Some(atts) = ctx.content.get("attachments").and_then(JsonValue::as_array)
                    {
                        for att in atts {
                            if let Some(text) = att.get("text").and_then(JsonValue::as_str)
                                && let Some(res) = self.scan(text)
                            {
                                return Ok(res);
                            }
                        }
                    }
                    Ok(PolicyResult::allow())
                }
                Phase::LlmRequest => {
                    let Some(obj) = ctx.content.as_object() else {
                        return Ok(PolicyResult::allow());
                    };
                    for field in ["system_prompt_preview", "last_user_message"] {
                        if let Some(text) = obj.get(field).and_then(JsonValue::as_str)
                            && let Some(res) = self.scan(text)
                        {
                            return Ok(res);
                        }
                    }
                    Ok(PolicyResult::allow())
                }
                _ => Ok(PolicyResult::allow()),
            }
        }
    }
}

// ── CEL & Fixed-Action Adapters + Built-in Resolver ───────────────────────────

/// Adapts a compiled CEL expression into a [`PolicyEvaluator`].
#[derive(Debug, Clone)]
pub struct CelPolicyEvaluator {
    cel: Arc<CelEvaluator>,
    program: Arc<CelProgram>,
    fallback_reason: String,
}

impl CelPolicyEvaluator {
    pub fn compile(
        cel: Arc<CelEvaluator>,
        expression: &str,
        fallback_reason: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let program = cel.compile(expression)?;
        Ok(Self {
            cel,
            program,
            fallback_reason: fallback_reason.into(),
        })
    }
}

impl PolicyEvaluator for CelPolicyEvaluator {
    fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
        let event = ctx.to_policy_event_json();
        let Some(outcome) =
            self.cel
                .evaluate_policy(&self.program, &event, &self.fallback_reason)?
        else {
            return Ok(PolicyResult::allow());
        };
        let decision = PolicyDecision::parse(&outcome.result).unwrap_or(PolicyDecision::Allow);
        let mut updates = Vec::with_capacity(outcome.state_updates.len());
        for raw in outcome.state_updates {
            let key = raw
                .get("key")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| PolicyError::InvalidConfig("state_update missing key".to_owned()))?
                .to_owned();
            let action_str = raw
                .get("action")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    PolicyError::InvalidConfig("state_update missing action".to_owned())
                })?;
            let action = match action_str.to_ascii_lowercase().as_str() {
                "set" => StateUpdateAction::Set,
                "increment" => StateUpdateAction::Increment,
                "delete" => StateUpdateAction::Delete,
                "append" => StateUpdateAction::Append,
                other => {
                    return Err(PolicyError::InvalidConfig(format!(
                        "invalid state_update action {other:?}"
                    )));
                }
            };
            updates.push(StateUpdate {
                key,
                action,
                value: raw.get("value").cloned(),
            });
        }
        Ok(PolicyResult {
            decision,
            reason: outcome.reason,
            set_labels: None,
            deciding_policies: Vec::new(),
            data: None,
            state_updates: updates,
        })
    }
}

/// Static decision policy (`make_fixed_action_callable`).
#[derive(Debug, Clone)]
pub struct FixedActionPolicy {
    pub action: PolicyDecision,
    pub reason: Option<String>,
    pub set_labels: Option<BTreeMap<String, String>>,
    pub on_phases: Option<BTreeSet<Phase>>,
    pub on_tools: Option<BTreeSet<String>>,
}

impl PolicyEvaluator for FixedActionPolicy {
    fn evaluate(&self, ctx: &EvaluationContext) -> Result<PolicyResult, PolicyError> {
        if let Some(phases) = &self.on_phases
            && !phases.contains(&ctx.phase)
        {
            return Ok(PolicyResult::allow());
        }
        if let Some(tools) = &self.on_tools {
            let matched = ctx.tool_name.as_deref().is_some_and(|t| tools.contains(t));
            if !matched {
                return Ok(PolicyResult::allow());
            }
        }
        Ok(PolicyResult {
            decision: self.action,
            reason: self.reason.clone(),
            set_labels: self.set_labels.clone(),
            deciding_policies: Vec::new(),
            data: None,
            state_updates: Vec::new(),
        })
    }
}

/// Resolve a `FunctionPolicySpec` into its runtime metadata and evaluator.
pub fn resolve_function_policy(
    spec: &FunctionPolicySpec,
    cel: &CelEvaluator,
) -> Result<(PolicySpecMeta, Arc<dyn PolicyEvaluator>), PolicyError> {
    let mut meta = PolicySpecMeta {
        name: spec.name.clone(),
        on: spec.on.clone(),
        condition: spec.condition.clone(),
        ask_timeout: spec.ask_timeout,
        set_labels: spec.set_labels.clone(),
        runtime_state_keys: BTreeSet::new(),
    };
    let args = spec.function.arguments.as_ref();
    let path = spec.function.path.as_str();
    let canonical = path
        .strip_prefix("omnigent.inner.nessie.policies.")
        .map(|tail| format!("omnigent.policies.builtins.orchestration.{tail}"))
        .unwrap_or_else(|| path.to_owned());

    let evaluator: Arc<dyn PolicyEvaluator> = match canonical.as_str() {
        "omnigent.policies.builtins.cel.cel_policy" | "cel" => {
            let expr = arg_str(args, "expression").ok_or_else(|| {
                PolicyError::InvalidConfig("cel_policy requires 'expression'".to_owned())
            })?;
            let reason = arg_str(args, "reason").unwrap_or("Denied by policy.");
            Arc::new(CelPolicyEvaluator::compile(
                Arc::new(CelEvaluator::new(cel.limits())),
                expr,
                reason,
            )?)
        }
        "omnigent.policies.builtins.orchestration.blast_radius" | "blast_radius" => {
            let gate_pushes = arg_bool(args, "gate_pushes").unwrap_or(true);
            let risky_action = arg_str(args, "risky_action")
                .and_then(PolicyDecision::parse)
                .unwrap_or(PolicyDecision::Ask);
            let deny_reason =
                arg_str(args, "deny_reason").unwrap_or("Blocked by the blast-radius policy.");
            Arc::new(orchestration::BlastRadiusPolicy::new(
                gate_pushes,
                risky_action,
                deny_reason,
            )?)
        }
        "omnigent.policies.builtins.orchestration.worktree_guard" | "worktree_guard" => {
            let allowed_root = arg_str(args, "allowed_root")
                .unwrap_or(".worktrees")
                .to_owned();
            let deny_reason = arg_str(args, "deny_reason")
                .unwrap_or("Worker writes must stay inside its worktree.")
                .to_owned();
            Arc::new(orchestration::WorktreeGuardPolicy {
                allowed_root,
                deny_reason,
            })
        }
        "omnigent.policies.builtins.orchestration.spawn_bounds" | "spawn_bounds" => {
            meta.runtime_state_keys
                .insert("_policy_spawn_bounds_dispatches".to_owned());
            let max = arg_u64(args, "max_dispatches_per_turn").unwrap_or(5) as usize;
            let tools = arg_str_list(args, "dispatch_tools").unwrap_or_default();
            Arc::new(orchestration::SpawnBoundsPolicy::new(max, tools))
        }
        "omnigent.policies.builtins.orchestration.headless_subagent_purpose_guard"
        | "headless_subagent_purpose_guard" => {
            let mut guard = orchestration::HeadlessSubagentPurposeGuardPolicy::default();
            if let Some(purposes) = arg_str_list(args, "allowed_purposes") {
                guard.allowed_purposes = purposes.into_iter().collect();
            }
            if let Some(reason) = arg_str(args, "deny_reason") {
                guard.deny_reason = reason.to_owned();
            }
            Arc::new(guard)
        }
        "omnigent.policies.builtins.orchestration.read_only_os"
        | "omnigent.policies.builtins.report_only"
        | "read_only_os"
        | "report_only" => {
            let mut pol = report_only::ReadOnlyOsPolicy::default();
            if let Some(reason) = arg_str(args, "deny_reason") {
                pol.deny_reason = reason.to_owned();
            }
            Arc::new(pol)
        }
        "omnigent.policies.builtins.working_dir.block_working_dir_changes" | "working_dir" => {
            let block_cd = arg_bool(args, "block_cd").unwrap_or(true);
            let block_worktree = arg_bool(args, "block_worktree").unwrap_or(true);
            let allowed_dirs = arg_str_list(args, "allowed_dirs").unwrap_or_default();
            let action = arg_str(args, "action")
                .and_then(PolicyDecision::parse)
                .unwrap_or(PolicyDecision::Deny);
            let shell_tools = arg_str_list(args, "shell_tools");
            Arc::new(working_dir::WorkingDirPolicy::new(
                block_cd,
                block_worktree,
                allowed_dirs,
                action,
                shell_tools,
            )?)
        }
        "omnigent.policies.builtins.cost.cost_budget" | "cost_budget" => {
            let max = arg_f64(args, "max_cost_usd");
            let thresholds = arg_f64_list(args, "ask_thresholds_usd").unwrap_or_default();
            let expensive = arg_str_list(args, "expensive_models");
            Arc::new(cost::CostBudgetPolicy::new(max, thresholds, expensive)?)
        }
        "omnigent.policies.builtins.cost.subagent_cost_budget" | "subagent_cost_budget" => {
            let max = arg_f64(args, "max_cost_usd");
            let thresholds = arg_f64_list(args, "ask_thresholds_usd").unwrap_or_default();
            let expensive = arg_str_list(args, "expensive_models");
            Arc::new(cost::SubagentCostBudgetPolicy::new(
                max, thresholds, expensive,
            )?)
        }
        "omnigent.policies.builtins.cost.user_daily_cost_budget" => {
            let max = arg_f64(args, "max_cost_usd").ok_or_else(|| {
                PolicyError::InvalidConfig(
                    "user_daily_cost_budget requires max_cost_usd".to_owned(),
                )
            })?;
            let thresholds = arg_f64_list(args, "ask_thresholds_usd").unwrap_or_default();
            let expensive = arg_str_list(args, "expensive_models");
            Arc::new(cost::UserPeriodCostBudgetPolicy::new(
                "day", max, thresholds, expensive,
            )?)
        }
        "omnigent.policies.builtins.cost.user_period_cost_budget" => {
            let period = arg_str(args, "period").unwrap_or("day");
            let max = arg_f64(args, "max_cost_usd").ok_or_else(|| {
                PolicyError::InvalidConfig(
                    "user_period_cost_budget requires max_cost_usd".to_owned(),
                )
            })?;
            let thresholds = arg_f64_list(args, "ask_thresholds_usd").unwrap_or_default();
            let expensive = arg_str_list(args, "expensive_models");
            Arc::new(cost::UserPeriodCostBudgetPolicy::new(
                period, max, thresholds, expensive,
            )?)
        }
        "omnigent.policies.builtins.safety.max_tool_calls_per_session" => {
            meta.runtime_state_keys
                .insert("_policy_tool_call_count".to_owned());
            let limit = arg_u64(args, "limit").unwrap_or(100) as usize;
            Arc::new(safety::MaxToolCallsPerSessionPolicy { limit })
        }
        "omnigent.policies.builtins.safety.detect_loop" => {
            meta.runtime_state_keys
                .insert("_policy_loop_recent_hashes".to_owned());
            let window = arg_u64(args, "window").unwrap_or(10) as usize;
            let threshold = arg_u64(args, "threshold").unwrap_or(3) as usize;
            Arc::new(safety::DetectLoopPolicy::new(window, threshold))
        }
        "omnigent.policies.builtins.safety.ask_on_os_tools" => Arc::new(safety::AskOnOsToolsPolicy),
        "omnigent.policies.builtins.safety.ask_on_add_policy" => Arc::new(safety::AskOnAddPolicy),
        "omnigent.policies.builtins.safety.ask_on_scheduled_task_change" => {
            Arc::new(safety::AskOnScheduledTaskChangePolicy)
        }
        "omnigent.policies.builtins.safety.block_skills" => {
            let blocked = arg_str_list(args, "blocked").unwrap_or_default();
            Arc::new(safety::BlockSkillsPolicy::new(blocked))
        }
        "omnigent.policies.builtins.safety.enforce_sandbox" => {
            let mut pol = safety::EnforceSandboxPolicy::default();
            if let Some(st) = arg_str(args, "sandbox_type") {
                pol.sandbox_type = st.to_owned();
            }
            if let Some(net) = arg_bool(args, "allow_network") {
                pol.allow_network = net;
            }
            pol.read_paths = arg_str_list(args, "read_paths");
            pol.env_passthrough = arg_str_list(args, "env_passthrough");
            if let Some(wp) = args
                .and_then(|a| a.get("write_paths"))
                .and_then(JsonValue::as_array)
            {
                pol.write_paths = Some(wp.clone());
            }
            Arc::new(pol)
        }
        "omnigent.policies.builtins.safety.deny_pii_in_llm_request" => {
            let pii_types = arg_str_list(args, "pii_types");
            let action = arg_str(args, "action")
                .and_then(PolicyDecision::parse)
                .unwrap_or(PolicyDecision::Deny);
            Arc::new(safety::DenyPiiInLlmRequestPolicy::new(pii_types, action))
        }
        "omnigent.policies.function.make_fixed_action_callable" | "fixed_action" => {
            let action = arg_str(args, "action")
                .and_then(PolicyDecision::parse)
                .unwrap_or(PolicyDecision::Allow);
            let reason = arg_str(args, "reason").map(str::to_owned);
            let on_phases = arg_str_list(args, "on_phases").map(|list| {
                list.into_iter()
                    .filter_map(|p| Phase::parse(&p))
                    .collect::<BTreeSet<_>>()
            });
            let on_tools = arg_str_list(args, "on_tools").map(|l| l.into_iter().collect());
            let set_labels = args
                .and_then(|a| a.get("set_labels"))
                .and_then(JsonValue::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                        .collect()
                });
            Arc::new(FixedActionPolicy {
                action,
                reason,
                set_labels,
                on_phases,
                on_tools,
            })
        }
        other => return Err(PolicyError::UnknownHandler(other.to_owned())),
    };

    Ok((meta, evaluator))
}

fn arg_str<'a>(args: Option<&'a JsonMap<String, JsonValue>>, key: &str) -> Option<&'a str> {
    args?.get(key)?.as_str()
}

fn arg_bool(args: Option<&JsonMap<String, JsonValue>>, key: &str) -> Option<bool> {
    args?.get(key)?.as_bool()
}

fn arg_u64(args: Option<&JsonMap<String, JsonValue>>, key: &str) -> Option<u64> {
    args?.get(key)?.as_u64()
}

fn arg_f64(args: Option<&JsonMap<String, JsonValue>>, key: &str) -> Option<f64> {
    args?.get(key)?.as_f64()
}

fn arg_str_list(args: Option<&JsonMap<String, JsonValue>>, key: &str) -> Option<Vec<String>> {
    let arr = args?.get(key)?.as_array()?;
    Some(
        arr.iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_owned)
            .collect(),
    )
}

fn arg_f64_list(args: Option<&JsonMap<String, JsonValue>>, key: &str) -> Option<Vec<f64>> {
    let arr = args?.get(key)?.as_array()?;
    Some(arr.iter().filter_map(JsonValue::as_f64).collect())
}

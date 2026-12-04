//! Policy engine, CEL evaluation, auth, and secret handling for Rust Harness.

pub mod auth;
pub mod cel;
pub mod engine;
pub mod secrets;

pub use auth::{
    AuthError, AuthProviderMode, AuthService, DeviceGrant, DeviceGrantStatus, DeviceGrantStore,
    DevicePollOutcome, GeneratedDeviceCode, JwtClaims, PermissionLevel, PublicSharingMaxLevel,
    SessionAccess, SessionAuthorizationStore, SharingMode, TokenMintOptions, check_session_access,
    delegated_path_allowed, generate_random_token, generate_user_code, hash_password, hmac_digest,
    is_reserved_user, needs_rehash, verify_password, workspace_sharing_blocked,
};
pub use cel::{
    CelError, CelEvaluator, CelLimits, CelMapKey, CelPolicyOutcome, CelProgram, CelValue,
    bindings_from_event_json, extract_request_user_text, is_reserved_state_key,
};
pub use engine::{
    ALLOW_CACHE_FIELD, ActorContext, CelPolicyEvaluator, DEFAULT_ASK_TIMEOUT, EvaluationContext,
    FixedActionPolicy, HookAllowCache, MAX_ALLOW_CACHE_SECONDS, PolicyDecision, PolicyEngine,
    PolicyError, PolicyEvaluator, PolicyResult, PolicySpecMeta, StateUpdate, StateUpdateAction,
    UsageContext, UserDailyCostRecord, cost, git, orchestration, read_bridge_allow_cache,
    report_only, resolve_function_policy, safety, shell, working_dir, write_bridge_allow_cache,
};
pub use secrets::{
    ENVELOPE_PREFIX_V1, KeyringProvider, MAX_SECRET_BYTES, REDACTED, Redactor, SecretCipher,
    SecretContext, SecretError, UnavailableKeyring, redact_secrets, write_file_0600_atomic,
};

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    use rh_core::{
        ConditionValue, FunctionPolicySpec, FunctionRef, GuardrailsSpec, LabelDef, Phase,
        PhaseSelector,
    };
    use serde_json::json;

    use crate::engine::SESSION_COST_ASK_APPROVED_STATE_KEY;

    use super::*;

    // ── CEL tests ─────────────────────────────────────────────────────────────

    #[test]
    fn cel_supports_operators_methods_macros_and_bindings() {
        let cel = CelEvaluator::default();
        let mut bindings = BTreeMap::new();
        bindings.insert(
            "tool".to_owned(),
            CelValue::String("sys_os_shell".to_owned()),
        );
        bindings.insert(
            "args".to_owned(),
            CelValue::map_from_str_pairs([
                ("command", CelValue::String("git status --short".to_owned())),
                (
                    "flags",
                    CelValue::List(vec![
                        CelValue::String("a".to_owned()),
                        CelValue::String("b".to_owned()),
                    ]),
                ),
            ]),
        );
        bindings.insert(
            "path".to_owned(),
            CelValue::String("/workspace/src/main.rs".to_owned()),
        );
        bindings.insert(
            "command".to_owned(),
            CelValue::String("git status --short".to_owned()),
        );
        bindings.insert(
            "session".to_owned(),
            CelValue::String("conv_123".to_owned()),
        );
        bindings.insert(
            "user".to_owned(),
            CelValue::String("alice@example.com".to_owned()),
        );

        assert_eq!(
            cel.evaluate(
                r#"tool in ["sys_os_shell", "Bash"] && command.startsWith("git ") && command.contains("status") && path.endsWith(".rs") && path.matches("^/workspace/.*\\.rs$") && size(args.flags) == 2 && has(args.command) && !has(args.missing) && user == "alice@example.com" && session == "conv_123""#,
                &bindings,
            )
            .unwrap(),
            CelValue::Bool(true)
        );

        // Arithmetic, comparisons, ternary, and comprehension macros.
        assert_eq!(
            cel.evaluate(
                r#"(1 + 2 * 3 - 4 / 2 + 5 % 3) == 7 && 3.5 > 3 && [1, 2, 3].exists(x, x > 2) && [2, 4].all(x, x % 2 == 0) ? "ok" : "bad""#,
                &bindings,
            )
            .unwrap(),
            CelValue::String("ok".to_owned())
        );
    }

    #[test]
    fn cel_logical_operators_preserve_error_absorption_and_bounds() {
        let cel = CelEvaluator::default();
        let bindings = bindings_from_event_json(&json!({"type": "tool_call"}));

        assert_eq!(
            cel.evaluate("true || event.missing_field", &bindings)
                .unwrap(),
            CelValue::Bool(true)
        );
        assert_eq!(
            cel.evaluate("event.missing_field || true", &bindings)
                .unwrap(),
            CelValue::Bool(true)
        );
        assert_eq!(
            cel.evaluate("false && event.missing_field", &bindings)
                .unwrap(),
            CelValue::Bool(false)
        );
        assert_eq!(
            cel.evaluate("event.missing_field && false", &bindings)
                .unwrap(),
            CelValue::Bool(false)
        );
        assert!(
            cel.evaluate("false || event.missing_field", &bindings)
                .is_err()
        );
        assert!(
            cel.evaluate("true && event.missing_field", &bindings)
                .is_err()
        );
        assert!(cel.evaluate("1 || 2", &bindings).is_err());

        // Step budget enforcement.
        let tiny = CelEvaluator::new(CelLimits {
            max_steps: 5,
            ..CelLimits::default()
        });
        let err = tiny
            .evaluate("1 + 2 + 3 + 4 + 5 + 6", &bindings)
            .unwrap_err();
        assert!(matches!(err, CelError::BudgetExceeded { kind: "steps" }));
    }

    #[test]
    fn cel_policy_projects_request_and_rejects_reserved_state_keys() {
        let cel = CelEvaluator::default();
        let prog = cel
            .compile(
                r#"event.type == "request" && event.data.contains("SECRET") ? {"result": "DENY", "reason": "Blocked secret"} : {"result": "ALLOW"}"#,
            )
            .unwrap();
        let event = json!({
            "type": "request",
            "data": {"user_content": "here is SECRET token", "attachments": []},
            "llm_client": "ignored"
        });
        let outcome = cel
            .evaluate_policy(&prog, &event, "Default deny")
            .unwrap()
            .unwrap();
        assert_eq!(outcome.result, "DENY");
        assert_eq!(outcome.reason.as_deref(), Some("Blocked secret"));

        let reserved_prog = cel
            .compile(
                r#"{"result": "ALLOW", "state_updates": [{"key": "_policy_cost_ask_approved_usd", "action": "set", "value": 99}]}"#,
            )
            .unwrap();
        let err = cel
            .evaluate_policy(&reserved_prog, &json!({"type": "request"}), "Default")
            .unwrap_err();
        assert_eq!(err, CelError::ReservedStateKey);
    }

    #[test]
    fn cel_validate_for_all_phases_catches_unguarded_fields() {
        let cel = CelEvaluator::default();
        assert!(
            cel.validate_for_all_phases(
                r#"event.type == "tool_call" && event.data.name == "sys_os_shell" ? {"result": "DENY"} : {"result": "ALLOW"}"#
            )
            .is_ok()
        );
        assert!(
            cel.validate_for_all_phases(r#"event.data.name == "x""#)
                .is_err()
        );
    }

    // ── blast_radius, _shell, _git, working_dir, report_only ──────────────────

    #[test]
    fn blast_radius_respects_gate_pushes_true_and_false() {
        let gated = orchestration::BlastRadiusPolicy::new(
            true,
            PolicyDecision::Ask,
            "Blocked by blast radius",
        )
        .unwrap();
        let ungated = orchestration::BlastRadiusPolicy::new(
            false,
            PolicyDecision::Ask,
            "Blocked by blast radius",
        )
        .unwrap();

        // Catastrophic commands are ALWAYS denied regardless of gate_pushes.
        for cmd in [
            "rm -rf /",
            "sudo -u root rm -r -f /etc",
            "git push --force origin main",
            "git push origin +main",
            "git push --delete origin feat",
            "git reset --hard origin/main",
        ] {
            let ctx = EvaluationContext::tool_call("sys_os_shell", json!({"command": cmd}));
            assert_eq!(
                gated.evaluate(&ctx).unwrap().decision,
                PolicyDecision::Deny,
                "{cmd}"
            );
            assert_eq!(
                ungated.evaluate(&ctx).unwrap().decision,
                PolicyDecision::Deny,
                "{cmd}"
            );
        }

        // Recoverable outward commands ASK when gate_pushes=true, ALLOW when false.
        for cmd in [
            "git push origin feature",
            "rm -rf target/tmp",
            "gh pr merge 42",
            "terraform apply",
        ] {
            let ctx = EvaluationContext::tool_call("Bash", json!({"command": cmd}));
            assert_eq!(
                gated.evaluate(&ctx).unwrap().decision,
                PolicyDecision::Ask,
                "{cmd}"
            );
            assert_eq!(
                ungated.evaluate(&ctx).unwrap().decision,
                PolicyDecision::Allow,
                "{cmd}"
            );
        }

        // Safe local commands always ALLOW.
        let safe = EvaluationContext::tool_call("sys_os_shell", json!({"command": "git status"}));
        assert_eq!(
            gated.evaluate(&safe).unwrap().decision,
            PolicyDecision::Allow
        );
    }

    #[test]
    fn working_dir_blocks_escapes_and_allows_subdirectories() {
        let policy = working_dir::WorkingDirPolicy::new(
            true,
            true,
            vec!["/workspace".to_owned()],
            PolicyDecision::Deny,
            None,
        )
        .unwrap();

        let ok = EvaluationContext::tool_call(
            "sys_os_shell",
            json!({"command": "cd /workspace/sub && ls"}),
        );
        assert_eq!(
            policy.evaluate(&ok).unwrap().decision,
            PolicyDecision::Allow
        );

        for escape in [
            "cd /etc",
            "cd /workspace/../etc",
            "sudo bash -c \"cd /tmp\"",
            "env -S 'cd /etc'",
            "git -C /tmp status",
            "git worktree add ../wt",
            "cd \"/etc",
        ] {
            let ctx = EvaluationContext::tool_call("Bash", json!({"command": escape}));
            assert_eq!(
                policy.evaluate(&ctx).unwrap().decision,
                PolicyDecision::Deny,
                "expected deny for {escape}"
            );
        }
    }

    #[test]
    fn shell_and_git_helpers_parse_wrappers_and_options() {
        let segs = shell::split_command_segments("echo 'a && b' && sudo -u root git push").unwrap();
        assert_eq!(segs, vec!["echo 'a && b'", "sudo -u root git push"]);

        let tokens = shell::shell_split("CI=1 sudo -u root git push").unwrap();
        assert_eq!(shell::real_invocation_tokens(&tokens), vec!["git", "push"]);

        let wrapped = shell::shell_split("bash -lc 'git push origin main'").unwrap();
        assert_eq!(
            shell::unwrap_shell_command(&wrapped).as_deref(),
            Some("git push origin main")
        );

        let mut opts = HashMap::new();
        opts.insert("-C", ("dir", true));
        opts.insert("--all", ("all", false));
        let parsed = git::parse_git_arguments(
            &["-C".into(), "/repo".into(), "--all".into(), "status".into()],
            &opts,
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(parsed.values("dir"), vec!["/repo"]);
        assert!(parsed.has("all"));
        assert_eq!(parsed.operands, vec!["status"]);
    }

    #[test]
    fn report_only_denies_writes_and_allows_reads() {
        let ro = report_only::ReportOnlyPolicy::default();
        for tool in [
            "sys_os_write",
            "sys_os_edit",
            "Write",
            "Edit",
            "MultiEdit",
            "NotebookEdit",
            "write",
            "edit",
        ] {
            let ctx = EvaluationContext::tool_call(tool, json!({"path": "README.md"}));
            assert_eq!(
                ro.evaluate(&ctx).unwrap().decision,
                PolicyDecision::Deny,
                "{tool}"
            );
        }
        let read_ctx = EvaluationContext::tool_call("sys_os_read", json!({"path": "README.md"}));
        assert_eq!(
            ro.evaluate(&read_ctx).unwrap().decision,
            PolicyDecision::Allow
        );
    }

    // ── PolicyEngine, Cost, Safety, Native Allow Cache ────────────────────────

    #[test]
    fn policy_engine_composes_hooks_labels_ask_withholding_and_allow_cache() {
        let mut labels = BTreeMap::new();
        labels.insert(
            "mode".to_owned(),
            LabelDef {
                initial: Some("strict".to_owned()),
                values: Some(vec!["strict".to_owned(), "relaxed".to_owned()]),
            },
        );
        let guardrails = GuardrailsSpec {
            labels: Some(labels),
            policies: Some(vec![
                FunctionPolicySpec {
                    name: "blast_radius".to_owned(),
                    on: Some(vec![PhaseSelector {
                        phase: Phase::ToolCall,
                        tool_name: None,
                    }]),
                    condition: Some(BTreeMap::from([(
                        "mode".to_owned(),
                        ConditionValue::Single("strict".to_owned()),
                    )])),
                    ask_timeout: Some(120),
                    function: FunctionRef {
                        path: "omnigent.policies.builtins.orchestration.blast_radius".to_owned(),
                        arguments: Some(
                            json!({"gate_pushes": true, "risky_action": "ASK"})
                                .as_object()
                                .unwrap()
                                .clone(),
                        ),
                    },
                    set_labels: None,
                    config: None,
                },
                FunctionPolicySpec {
                    name: "cost".to_owned(),
                    on: None,
                    condition: None,
                    ask_timeout: None,
                    function: FunctionRef {
                        path: "omnigent.policies.builtins.cost.cost_budget".to_owned(),
                        arguments: Some(
                            json!({
                                "max_cost_usd": 5.0,
                                "ask_thresholds_usd": [1.0],
                                "expensive_models": ["opus"]
                            })
                            .as_object()
                            .unwrap()
                            .clone(),
                        ),
                    },
                    set_labels: None,
                    config: None,
                },
            ]),
            ask_timeout: DEFAULT_ASK_TIMEOUT,
        };

        let cel = CelEvaluator::default();
        let mut engine = PolicyEngine::from_guardrails("conv_1", &guardrails, &cel, false)
            .unwrap()
            .with_model(Some("opus".to_owned()))
            .with_allow_cache_window(Some(60.0));

        assert_eq!(
            engine.labels().get("mode").map(String::as_str),
            Some("strict")
        );

        // Soft cost threshold crosses $1.0 -> ASK, withholding state update until approved.
        engine.record_usage(1000.0, 500.0, 1500.0, 0.0, 0.0, Some(1.50));
        let ask_res = engine.evaluate_pre_tool("sys_os_read", json!({"path": "a.txt"}));
        assert_eq!(ask_res.decision, PolicyDecision::Ask);
        assert!(
            !engine
                .session_state()
                .contains_key(SESSION_COST_ASK_APPROVED_STATE_KEY)
        );

        engine.approve_ask(&ask_res).unwrap();
        assert_eq!(
            engine
                .session_state()
                .get(SESSION_COST_ASK_APPROVED_STATE_KEY)
                .and_then(|v| v.as_f64()),
            Some(1.0)
        );
        // Now allowed.
        let allow_res = engine.evaluate_pre_tool("sys_os_read", json!({"path": "a.txt"}));
        assert_eq!(allow_res.decision, PolicyDecision::Allow);

        // Post-tool evaluation passes through cleanly.
        let post_res = engine.evaluate_post_tool("sys_os_read", json!("contents"), None);
        assert_eq!(post_res.decision, PolicyDecision::Allow);

        // Crossing $5.0 on opus -> DENY, then switching model to sonnet -> ALLOW.
        engine.record_usage(2000.0, 1000.0, 3000.0, 0.0, 0.0, Some(4.0));
        let deny_res = engine.evaluate_pre_tool("sys_os_read", json!({"path": "a.txt"}));
        assert_eq!(deny_res.decision, PolicyDecision::Deny);
        assert_eq!(deny_res.deciding_policy(), Some("cost"));

        engine = engine.with_model(Some("sonnet".to_owned()));
        let after_downgrade = engine.evaluate_pre_tool("sys_os_read", json!({"path": "a.txt"}));
        assert_eq!(after_downgrade.decision, PolicyDecision::Allow);

        // Native hook allow-cache behavior for empty-policy engine.
        let mut empty_engine = PolicyEngine::new("conv_empty").with_allow_cache_window(Some(600.0));
        let (res, window) = empty_engine.evaluate_native_pre_tool("Read", json!({}), 1000.0, 10.0);
        assert_eq!(res.decision, PolicyDecision::Allow);
        // Capped at MAX_ALLOW_CACHE_SECONDS (300) minus age (10) = 290.
        assert_eq!(window, Some(290.0));
        assert!(empty_engine.allow_cache().is_allowed("conv_empty", 1100.0));
        empty_engine.allow_cache().invalidate("conv_empty");
        assert!(!empty_engine.allow_cache().is_allowed("conv_empty", 1100.0));
    }

    #[test]
    fn safety_policies_rate_limit_loop_pii_and_skills() {
        let rate = safety::MaxToolCallsPerSessionPolicy { limit: 2 };
        let mut ctx = EvaluationContext::tool_call("sys_os_read", json!({"path": "a"}));
        assert_eq!(rate.evaluate(&ctx).unwrap().decision, PolicyDecision::Allow);
        ctx.session_state
            .insert("_policy_tool_call_count".to_owned(), json!(2));
        assert_eq!(rate.evaluate(&ctx).unwrap().decision, PolicyDecision::Deny);

        let skills = safety::BlockSkillsPolicy::new(vec!["myplugin:deploy".to_owned()]);
        assert_eq!(
            skills
                .evaluate(&EvaluationContext::tool_call(
                    "load_skill",
                    json!({"name": "deploy"})
                ))
                .unwrap()
                .decision,
            PolicyDecision::Deny
        );
        assert_eq!(
            skills
                .evaluate(&EvaluationContext::new(
                    Phase::Request,
                    json!({"user_content": "/myplugin:deploy prod"})
                ))
                .unwrap()
                .decision,
            PolicyDecision::Deny
        );

        let pii = safety::DenyPiiInLlmRequestPolicy::new(None, PolicyDecision::Deny);
        assert_eq!(
            pii.evaluate(&EvaluationContext::new(
                Phase::Request,
                json!({"user_content": "my ssn is 123-45-6789"})
            ))
            .unwrap()
            .decision,
            PolicyDecision::Deny
        );
    }

    // ── Auth & Permissions tests ──────────────────────────────────────────────

    struct FakeAuthStore {
        admins: BTreeSet<String>,
        parents: HashMap<String, Option<String>>,
        access: HashMap<(Option<String>, String), SessionAccess>,
    }

    impl SessionAuthorizationStore for FakeAuthStore {
        fn is_admin(&self, user_id: &str) -> bool {
            self.admins.contains(user_id)
        }

        fn parent_conversation_id(&self, conversation_id: &str) -> Result<Option<String>, ()> {
            self.parents.get(conversation_id).cloned().ok_or(())
        }

        fn session_access(
            &self,
            user_id: Option<&str>,
            conversation_id: &str,
        ) -> Option<SessionAccess> {
            self.access
                .get(&(user_id.map(str::to_owned), conversation_id.to_owned()))
                .copied()
        }
    }

    #[test]
    fn argon2_and_hs256_jwt_roundtrip() {
        let auth = AuthService::new(b"0123456789abcdef0123456789abcdef".to_vec());
        let hash = auth.hash_password("correct-horse-battery-staple").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(!auth.needs_rehash(&hash));
        assert!(
            auth.verify_password("correct-horse-battery-staple", &hash)
                .is_ok()
        );
        assert_eq!(
            auth.verify_password("wrong-password", &hash),
            Err(AuthError::InvalidPassword)
        );
        assert_eq!(
            auth.verify_password("anything", "not-a-valid-hash"),
            Err(AuthError::InvalidPassword)
        );

        let token = auth
            .sign_jwt_at(
                "alice@example.com",
                1_700_000_000,
                3600,
                TokenMintOptions {
                    provider: Some("accounts".to_owned()),
                    ..Default::default()
                },
            )
            .unwrap();
        let claims = auth.verify_jwt_at(&token, 1_700_001_000).unwrap();
        assert_eq!(claims.sub, "alice@example.com");
        assert_eq!(claims.provider.as_deref(), Some("accounts"));

        assert_eq!(
            auth.verify_jwt_at(&token, 1_700_003_600),
            Err(AuthError::TokenExpired)
        );
        assert_eq!(
            auth.sign_jwt_at("local", 1_700_000_000, 60, TokenMintOptions::default()),
            Err(AuthError::ReservedUser("local".to_owned()))
        );
    }

    #[test]
    fn device_grants_and_session_permissions() {
        let auth = AuthService::new(b"0123456789abcdef0123456789abcdef".to_vec());
        let store = DeviceGrantStore::new();
        let generated = auth.generate_device_code();

        store
            .create_grant(
                &generated.grant_id,
                &generated.device_code_hash,
                &generated.user_code,
                Some("rh-cli".to_owned()),
                100,
                700,
            )
            .unwrap();
        assert!(matches!(
            store.poll_for_token(&generated.device_code_hash, 105, 5),
            DevicePollOutcome::Pending(_)
        ));
        assert!(matches!(
            store.poll_for_token(&generated.device_code_hash, 107, 5),
            DevicePollOutcome::SlowDown(_)
        ));
        assert!(
            store
                .approve(&generated.grant_id, "alice@example.com", None, 115)
                .is_some()
        );
        assert!(matches!(
            store.poll_for_token(&generated.device_code_hash, 120, 5),
            DevicePollOutcome::Approved(_)
        ));

        let r1_hash = auth.hash_secret("refresh_1");
        assert!(
            store
                .redeem_approved(&generated.grant_id, &r1_hash, 125)
                .is_some()
        );
        let r2_hash = auth.hash_secret("refresh_2");
        assert!(
            store
                .rotate_refresh_token(&generated.grant_id, &r1_hash, &r2_hash, 130, 86400)
                .is_some()
        );
        // Replaying old refresh token revokes the grant.
        assert!(
            store
                .rotate_refresh_token(&generated.grant_id, &r1_hash, "r3", 135, 86400)
                .is_none()
        );
        assert!(store.is_revoked(&generated.grant_id));

        // PermissionLevel ordering & sub-agent delegation.
        assert!(PermissionLevel::Owner > PermissionLevel::Edit);
        assert!(PermissionLevel::Edit > PermissionLevel::Read);
        assert!(PermissionLevel::Read > PermissionLevel::None);

        let mut admins = BTreeSet::new();
        admins.insert("admin@example.com".to_owned());
        let mut parents = HashMap::new();
        parents.insert("root".to_owned(), None);
        parents.insert("child".to_owned(), Some("root".to_owned()));
        let mut access = HashMap::new();
        access.insert(
            (Some("bob@example.com".to_owned()), "root".to_owned()),
            SessionAccess {
                is_admin: false,
                admin_view_enabled: true,
                user_grant_level: Some(PermissionLevel::Read),
                public_grant_level: None,
                public_max_level: PublicSharingMaxLevel::Read,
            },
        );
        let authz_store = FakeAuthStore {
            admins,
            parents,
            access,
        };
        assert!(auth.check_session_access(
            &authz_store,
            Some("bob@example.com"),
            "child",
            PermissionLevel::Read,
            true
        ));
        assert!(!auth.check_session_access(
            &authz_store,
            Some("bob@example.com"),
            "child",
            PermissionLevel::Edit,
            true
        ));
        assert!(auth.check_session_access(
            &authz_store,
            Some("admin@example.com"),
            "child",
            PermissionLevel::Owner,
            true
        ));
        assert!(!auth.check_session_access(
            &authz_store,
            Some("admin@example.com"),
            "child",
            PermissionLevel::Owner,
            false
        ));
        assert!(delegated_path_allowed("/v1/sessions/s1"));
        assert!(!delegated_path_allowed("/auth/users"));
        assert!(workspace_sharing_blocked(Some("/home/alice")));
        assert!(!workspace_sharing_blocked(Some("/home/alice/project")));
    }

    // ── Secrets & Redaction tests ─────────────────────────────────────────────

    #[test]
    fn secret_cipher_roundtrip_context_binding_and_0600_fallback() {
        let dir = std::env::temp_dir().join(format!("rh-policy-test-{}", generate_random_token(8)));
        let key_path = dir.join("master.key");

        let cipher =
            SecretCipher::load_or_init(&UnavailableKeyring, "rust-harness", "local-key", &key_path)
                .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut ctx = SecretContext::new();
        ctx.insert("workspace".to_owned(), "1".to_owned());
        ctx.insert("user".to_owned(), "alice@example.com".to_owned());
        ctx.insert("provider".to_owned(), "github".to_owned());
        ctx.insert("account".to_owned(), "".to_owned());

        let env = cipher.encrypt("ghp_supersecret_token_value", &ctx).unwrap();
        assert!(env.starts_with(ENVELOPE_PREFIX_V1));
        assert_eq!(
            cipher.decrypt(&env, &ctx).unwrap().as_deref(),
            Some("ghp_supersecret_token_value")
        );

        // Reloading from the 0600 file decrypts the same envelope.
        let reloaded =
            SecretCipher::load_or_init(&UnavailableKeyring, "rust-harness", "local-key", &key_path)
                .unwrap();
        assert_eq!(
            reloaded.decrypt(&env, &ctx).unwrap().as_deref(),
            Some("ghp_supersecret_token_value")
        );

        // Wrong context fails authentication cleanly (Ok(None)).
        let mut wrong_ctx = ctx.clone();
        wrong_ctx.insert("user".to_owned(), "mallory@example.com".to_owned());
        assert_eq!(cipher.decrypt(&env, &wrong_ctx).unwrap(), None);

        // Versioned key rotation preserves old ciphertexts.
        let rotated = SecretCipher::with_version(2, [0x42u8; 32])
            .unwrap()
            .add_legacy_key(
                1,
                std::fs::read_to_string(&key_path)
                    .map(|s| hex::decode(s.trim()).unwrap())
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            rotated.decrypt(&env, &ctx).unwrap().as_deref(),
            Some("ghp_supersecret_token_value")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redactor_scrubs_tokens_passwords_api_keys_secrets_and_bearer() {
        let redactor = Redactor::new();
        let input = concat!(
            "TOKEN=tok_abc123 ",
            "DB_PASSWORD=\"s3cr3t!pass\" ",
            "OPENAI_API_KEY=sk-1234567890abcdef ",
            "CLIENT_SECRET: my_secret_val ",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig ",
            "https://alice:hunter2@git.example.com/org/repo.git?token=abc"
        );
        let scrubbed = redactor.redact(input);
        assert!(!scrubbed.contains("tok_abc123"), "{scrubbed}");
        assert!(!scrubbed.contains("s3cr3t!pass"), "{scrubbed}");
        assert!(!scrubbed.contains("sk-1234567890abcdef"), "{scrubbed}");
        assert!(!scrubbed.contains("my_secret_val"), "{scrubbed}");
        assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"), "{scrubbed}");
        assert!(!scrubbed.contains("hunter2"), "{scrubbed}");
        assert!(scrubbed.contains("TOKEN=[REDACTED]"), "{scrubbed}");
        assert!(
            scrubbed.contains("DB_PASSWORD=\"[REDACTED]\""),
            "{scrubbed}"
        );
        assert!(scrubbed.contains("OPENAI_API_KEY=[REDACTED]"), "{scrubbed}");
        assert!(scrubbed.contains("CLIENT_SECRET: [REDACTED]"), "{scrubbed}");
        assert!(
            scrubbed.contains("Bearer [REDACTED]")
                || scrubbed.contains("Authorization: [REDACTED]"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("https://[REDACTED]@git.example.com"),
            "{scrubbed}"
        );

        assert_eq!(
            redactor.redact_url("https://user:pass@example.com/v1/x?a=1#frag"),
            "https://[REDACTED]@example.com/v1/x"
        );
        let err_msg = redactor.redact_error(&"failed with Bearer my_bearer_token_999");
        assert_eq!(err_msg, "failed with Bearer [REDACTED]");
    }
}

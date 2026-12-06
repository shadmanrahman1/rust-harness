use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value as JsonValue, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tower::ServiceExt;
use uuid::Uuid;

use rh_server::{AppState, ServerConfig, build_router, serve_on_listener};

fn temp_config(label: &str) -> (ServerConfig, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("rh-srv-{label}-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        database_uri: Some(format!("sqlite:///{}/chat.db", dir.display())),
        artifact_dir: Some(dir.join("artifacts")),
        config_home: Some(dir.join("config")),
        data_dir: Some(dir.join("data")),
        web_ui_dir: None,
        base_path: String::new(),
        auth_mode: "none".to_string(),
        scheduler_enabled: true,
        hide_cost: false,
    };
    (cfg, dir)
}

async fn json_req(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<JsonValue>,
) -> (StatusCode, JsonValue) {
    let builder = Request::builder().method(method).uri(uri);
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&b).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 10 * 1024 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(JsonValue::Null);
    (status, json)
}

#[tokio::test]
async fn host_picker_and_refresh_share_harness_readiness() {
    let (cfg, _) = temp_config("host-readiness");
    let app = build_router(Arc::new(AppState::from_config(cfg).unwrap()));

    let (status, hosts) = json_req(&app, "GET", "/v1/hosts", None).await;
    assert_eq!(status, StatusCode::OK);
    let initial = &hosts["hosts"][0]["configured_harnesses"];
    assert!(
        initial["antigravity-native"].is_boolean() || initial["antigravity-native"].is_string()
    );
    let id = hosts["hosts"][0]["host_id"].as_str().unwrap();
    let path = format!("/v1/hosts/{id}");
    let (status, refresh) =
        json_req(&app, "POST", &format!("{path}/harnesses/refresh"), None).await;
    assert_eq!(status, StatusCode::OK);

    for id in ["antigravity-native", "opencode-native", "codex-native"] {
        let entry = refresh["harnesses"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["harness"] == id)
            .unwrap();
        let value = &refresh["configured_harnesses"][id];
        assert_eq!(value == true, entry["available"] == true);
        assert!(!value.is_null());
    }

    let (status, host) = json_req(&app, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        host["configured_harnesses"],
        refresh["configured_harnesses"]
    );
    let (_, hosts) = json_req(&app, "GET", "/v1/hosts", None).await;
    assert_eq!(
        hosts["hosts"][0]["configured_harnesses"],
        refresh["configured_harnesses"]
    );
}

#[tokio::test]
async fn child_sessions_report_progress_completion_and_visible_previews() {
    let (cfg, _) = temp_config("child-sessions");
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state.clone());
    let (status, parent) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({"title": "Parent"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let parent_id = parent["id"].as_str().unwrap();
    let mut parent_updates = state.get_or_create_stream(parent_id).await.subscribe();
    let (status, child) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "parent_conversation_id": parent_id, "title": "ui:worker:Check results",
            "labels": {
                "omnigent.last_task_error_code": "",
                "omnigent.last_task_error_message": "",
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let child_id = child["id"].as_str().unwrap();
    assert_eq!(parent.get("parent_session_id"), Some(&JsonValue::Null));
    assert_eq!(child["parent_session_id"], parent_id);
    let slim_url = format!(
        "/v1/sessions/{child_id}?include_items=false&include_liveness=false&include_usage=false"
    );
    let (status, slim) = json_req(&app, "GET", &slim_url, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(slim["parent_session_id"], parent_id);
    assert_eq!(slim["parent_conversation_id"], parent_id);

    let list_url = format!("/v1/sessions/{parent_id}/child_sessions");
    let events_url = format!("/v1/sessions/{child_id}/events");

    let (_, initial) = json_req(&app, "GET", &list_url, None).await;
    assert_eq!(initial["data"][0]["current_task_status"], JsonValue::Null);
    assert_eq!(initial["data"][0]["busy"], false);

    let (status, _) = json_req(
        &app,
        "POST",
        &events_url,
        Some(json!({
            "type": "external_session_status", "data": {"status": "running"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, running) = json_req(&app, "GET", &list_url, None).await;
    assert_eq!(running["data"][0]["current_task_status"], "in_progress");
    assert_eq!(running["data"][0]["busy"], true);
    let mut child_events = Vec::new();
    while let Ok(frame) = parent_updates.try_recv() {
        if frame.event_name.as_deref() == Some("session.child_session.updated") {
            child_events.push(frame.payload);
        }
    }
    assert_eq!(child_events.len(), 1);
    assert_eq!(child_events[0]["conversation_id"], parent_id);
    assert_eq!(child_events[0]["child_session_id"], child_id);
    assert_eq!(
        child_events[0]["child"]["current_task_status"],
        "in_progress"
    );

    let (status, elicitation) = json_req(
        &app,
        "POST",
        &events_url,
        Some(json!({
            "type": "mcp_elicitation", "data": {"message": "Approve review?"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, waiting) = json_req(&app, "GET", &list_url, None).await;
    assert_eq!(waiting["data"][0]["pending_elicitations_count"], 1);
    let resolve_url = format!(
        "/v1/sessions/{child_id}/elicitations/{}/resolve",
        elicitation["elicitation_id"].as_str().unwrap()
    );
    let (status, _) = json_req(
        &app,
        "POST",
        &resolve_url,
        Some(json!({"action": "accept"})),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);

    for (text, meta) in [
        ("  Review\n completed  ", false),
        ("Hidden meta message", true),
    ] {
        let (status, _) = json_req(
            &app,
            "POST",
            &events_url,
            Some(json!({
                "type": "external_conversation_item",
                "data": {"type": "message", "role": "assistant",
                         "is_meta": meta, "content": [{"type": "output_text", "text": text}]},
            })),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    let (status, _) = json_req(
        &app,
        "POST",
        &events_url,
        Some(json!({
            "type": "external_session_status", "data": {"status": "idle"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, completed) = json_req(&app, "GET", &list_url, None).await;
    let summary = &completed["data"][0];
    assert_eq!(summary["id"], child_id);
    assert_eq!(summary["parent_session_id"], parent_id);
    assert_eq!(summary["tool"], "worker");
    assert_eq!(summary["session_name"], "Check results");
    assert_eq!(summary["current_task_status"], "completed");
    assert_eq!(summary["busy"], false);
    assert_eq!(summary["pending_elicitations_count"], 0);
    assert_eq!(summary["last_task_error"], JsonValue::Null);
    assert_eq!(summary["last_message_preview"], "Review completed");
    let mut transitions = Vec::new();
    while let Ok(frame) = parent_updates.try_recv() {
        if frame.event_name.as_deref() == Some("session.child_session.updated") {
            transitions.push(frame.payload["child"].clone());
        }
    }
    assert_eq!(transitions.len(), 3);
    assert_eq!(transitions[0]["pending_elicitations_count"], 1);
    assert_eq!(transitions[1]["pending_elicitations_count"], 0);
    assert_eq!(transitions[2]["current_task_status"], "completed");
    assert_eq!(transitions[2]["last_message_preview"], "Review completed");

    let (_, second_child) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "parent_conversation_id": parent_id,
            "labels": {
                "omnigent.last_task_error_code": "runner_disconnected",
                "omnigent.last_task_error_message": "Runner connection ended",
            },
        })),
    )
    .await;
    let (status, page) = json_req(&app, "GET", &format!("{list_url}?limit=1"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["has_more"], true);
    let after = page["last_id"].as_str().unwrap();
    let (_, final_page) = json_req(
        &app,
        "GET",
        &format!("{list_url}?limit=1&after={after}"),
        None,
    )
    .await;
    assert_eq!(final_page["has_more"], false);
    let rows = [&page["data"][0], &final_page["data"][0]];
    let failed = rows
        .into_iter()
        .find(|row| row["id"] == second_child["id"])
        .unwrap();
    assert_eq!(failed["current_task_status"], "failed");
    assert_eq!(failed["last_task_error"]["code"], "runner_disconnected");
}

#[tokio::test]
async fn workspace_browser_resolves_parent_and_legacy_child_directories() {
    let (mut cfg, dir) = temp_config("workspace-browser");
    let workspace = dir.join("workspace");
    std::fs::create_dir_all(workspace.join("nested")).unwrap();
    std::fs::write(workspace.join("nested/evidence.txt"), "synthetic evidence").unwrap();
    let web_dir = dir.join("web");
    std::fs::create_dir(&web_dir).unwrap();
    std::fs::write(
        web_dir.join("index.html"),
        "<!doctype html><title>Test</title>",
    )
    .unwrap();
    cfg.web_ui_dir = Some(web_dir);
    let app = build_router(Arc::new(AppState::from_config(cfg).unwrap()));
    let (_, parent) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "title": "Parent", "workspace": workspace
        })),
    )
    .await;
    let (_, child) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "title": "Child", "parent_conversation_id": parent["id"],
        })),
    )
    .await;

    for session in [&parent, &child] {
        let id = session["id"].as_str().unwrap();
        let prefix = format!("/v1/sessions/{id}/resources/environments/default");
        let (status, environment) = json_req(&app, "GET", &prefix, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(environment["metadata"]["reachable"]["unconfined"], false);
        let (status, files) = json_req(
            &app,
            "GET",
            &format!("{prefix}/filesystem?limit=1000&order=asc"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(files["object"], "list");
        assert_eq!(files["data"][0]["name"], "nested");
        let (status, file) = json_req(
            &app,
            "GET",
            &format!("{prefix}/filesystem/nested/evidence.txt"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(file["encoding"], "utf-8");
        assert_eq!(file["content"], "synthetic evidence");
        let (status, result) =
            json_req(&app, "GET", &format!("{prefix}/search?q=evidence"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["data"][0]["path"], "nested/evidence.txt");
    }

    let child_id = child["id"].as_str().unwrap();
    let files = format!("/v1/sessions/{child_id}/resources/environments/default/filesystem");
    let (status, _) = json_req(&app, "GET", &format!("{files}?base=host"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = json_req(&app, "GET", &format!("{files}/nested/%2e%2e"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, api_error) = json_req(&app, "GET", "/v1/unimplemented-test", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(api_error["error"]["code"], "not_found");
    assert_eq!(
        json_req(&app, "GET", &format!("/c/{child_id}"), None)
            .await
            .0,
        StatusCode::OK
    );
}

#[cfg(unix)]
#[tokio::test]
async fn retry_session_resumes_existing_native_parent_and_child_terminals() {
    use std::os::unix::fs::PermissionsExt;

    let (cfg, dir) = temp_config("workspace-resume");
    let workspace = dir.join("inherited-workspace");
    std::fs::create_dir(&workspace).unwrap();
    let binary = dir.join("mock-agy");
    std::fs::write(&binary, "#!/bin/sh\nprintf 'harness-terminal %s %s\\n' \"$PWD\" \"$*\"\nwhile IFS= read -r line; do printf '%s\\n' \"$line\"; done\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    state
        .live_runner
        .set_executable_override("antigravity-native", binary.to_string_lossy());
    let app = build_router(state.clone());
    let (_, parent) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "workspace": workspace,
            "labels": { "omnigent.wrapper": "antigravity-native-ui" },
        })),
    )
    .await;
    let (_, child) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "parent_conversation_id": parent["id"],
            "labels": { "omnigent.wrapper": "antigravity-native-ui" },
        })),
    )
    .await;
    for (slot, session) in [&parent, &child].into_iter().enumerate() {
        let id = session["id"].as_str().unwrap();
        let saved = format!("saved-conversation-{slot}");
        state
            .metadata()
            .set_external_session_id(id, &saved)
            .unwrap();
        let endpoint = format!("/v1/sessions/{id}/events");
        let retry = || Some(json!({"type": "retry_session", "data": {}}));
        let mut notifications = state.get_or_create_stream(id).await.subscribe();
        let (status, result) = json_req(&app, "POST", &endpoint, retry()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(result["recovery"], "native_terminal_ready");
        let terminal = format!("/v1/sessions/{id}/resources/terminals");
        let (_, list) = json_req(&app, "GET", &terminal, None).await;
        assert_eq!(list["data"][0]["id"], "terminal_antigravity_main");
        assert_eq!(list["data"][0]["metadata"]["running"], true);
        let ready = notifications.try_recv().unwrap();
        assert_eq!(
            ready.event_name.as_deref(),
            Some("session.resource.created")
        );
        assert!(!ready.terminal);
        assert_eq!(ready.payload["resource"], list["data"][0]);
        assert_eq!(ready.payload["resource"]["session_id"], id);
        let key = rh_pty::TerminalKey::new(id, "antigravity", "main");
        let (scrollback, _, mut output) = state.terminals.attach(&key).unwrap();
        let mut output_text = String::from_utf8_lossy(&scrollback).into_owned();
        timeout(Duration::from_secs(3), async {
            while !output_text.contains(&saved) {
                output_text.push_str(&String::from_utf8_lossy(&output.recv().await.unwrap().data));
            }
        })
        .await
        .unwrap();
        assert!(output_text.contains(&format!("harness-terminal {}", workspace.display())));
        assert!(output_text.contains(&format!("--conversation {saved}")));
        let (_, repeated) = json_req(&app, "POST", &endpoint, retry()).await;
        assert_eq!(repeated["recovery"], "already_connected");
        assert_eq!(notifications.try_recv().unwrap().payload, ready.payload);
        assert_eq!(state.terminals.list_for_conversation(id).len(), 1);
        let (status, _) = json_req(
            &app,
            "DELETE",
            &format!("{terminal}/terminal_antigravity_main"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
}

#[tokio::test]
async fn host_filesystem_paginates_picker_paths_and_reports_missing_directories() {
    let (cfg, dir) = temp_config("host-filesystem-picker");
    let app = build_router(Arc::new(AppState::from_config(cfg).unwrap()));
    let (_, hosts) = json_req(&app, "GET", "/v1/hosts", None).await;
    let host_id = hosts["hosts"][0]["host_id"].as_str().unwrap();
    let base = format!("/v1/hosts/{host_id}/filesystem");

    let (status, home) = json_req(&app, "GET", &format!("{base}?limit=1"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(home["object"], "list");
    assert!(home["data"].is_array());

    let workspace = dir.join("workspace with spaces");
    std::fs::create_dir_all(workspace.join("alpha")).unwrap();
    std::fs::write(workspace.join("beta.txt"), "evidence").unwrap();
    let mut url = reqwest::Url::parse(&format!("http://localhost{base}/")).unwrap();
    {
        let directory = workspace.to_string_lossy().replace('\\', "/");
        let mut segments = url.path_segments_mut().unwrap();
        segments.pop_if_empty();
        segments.extend(directory.trim_start_matches('/').split('/'));
    }
    let (status, first) = json_req(&app, "GET", &format!("{}?limit=1", url.path()), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["data"].as_array().unwrap().len(), 1);
    assert_eq!(first["data"][0]["name"], "alpha");
    assert_eq!(first["data"][0]["type"], "directory");
    assert_eq!(
        std::path::Path::new(first["data"][0]["path"].as_str().unwrap()),
        workspace.join("alpha"),
    );
    assert_eq!(first["has_more"], true);

    url.query_pairs_mut()
        .append_pair("limit", "1")
        .append_pair("after", first["data"][0]["path"].as_str().unwrap());
    let next_route = format!("{}?{}", url.path(), url.query().unwrap());
    let (status, next) = json_req(&app, "GET", &next_route, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(next["data"][0]["name"], "beta.txt");
    assert_eq!(next["data"][0]["type"], "file");
    assert_eq!(next["data"][0]["bytes"], 8);
    assert_eq!(next["has_more"], false);

    url.query_pairs_mut()
        .clear()
        .append_pair("limit", "1")
        .append_pair("before", next["data"][0]["path"].as_str().unwrap());
    let prev_route = format!("{}?{}", url.path(), url.query().unwrap());
    let (_, previous) = json_req(&app, "GET", &prev_route, None).await;
    assert_eq!(previous["data"][0]["name"], "alpha");
    assert_eq!(previous["has_more"], false);

    let (status, empty) = json_req(&app, "GET", &format!("{}/alpha", url.path()), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty["data"], json!([]));
    for invalid in ["beta.txt", "missing"] {
        let (status, _) = json_req(&app, "GET", &format!("{}/{invalid}", url.path()), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, _) = json_req(
        &app,
        "GET",
        "/v1/hosts/00000000000000000000000000000000/filesystem",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn host_worktrees_matches_chat_contract_and_reports_non_repositories() {
    let (cfg, dir) = temp_config("worktree-list");
    let app = build_router(Arc::new(AppState::from_config(cfg).unwrap()));
    let (_, hosts) = json_req(&app, "GET", "/v1/hosts", None).await;
    let host_id = hosts["hosts"][0]["host_id"].as_str().unwrap();
    let repo = dir.join("repo with spaces");
    std::fs::create_dir(&repo).unwrap();
    let mut url =
        reqwest::Url::parse(&format!("http://localhost/v1/hosts/{host_id}/worktrees")).unwrap();
    url.query_pairs_mut()
        .append_pair("path", &repo.to_string_lossy());
    let route = format!("{}?{}", url.path(), url.query().unwrap());

    let (status, failure) = json_req(&app, "GET", &route, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(failure.to_string().contains("not a git repository"));

    let init = tokio::process::Command::new("git")
        .current_dir(&repo)
        .args(["init", "--quiet"])
        .output()
        .await
        .unwrap();
    assert!(init.status.success());
    let (status, page) = json_req(&app, "GET", &route, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["object"], "list");
    let worktrees = page["data"].as_array().unwrap();
    assert_eq!(worktrees.len(), 1);
    assert_eq!(worktrees[0]["is_main"], true);
}

#[tokio::test]
async fn session_journal_matches_chat_contract_for_empty_and_saved_journals() {
    let (cfg, dir) = temp_config("session-journal");
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state.clone());
    let (_, agent) = json_req(
        &app,
        "POST",
        "/api/agents",
        Some(json!({"name": "journal-agent"})),
    )
    .await;
    let (status, session) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "agent_id": agent["id"],
            "title": "Journal example",
            "workspace": dir,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let session_id = session["id"].as_str().unwrap();
    let route = format!("/v1/sessions/{session_id}/journal");
    let (status, empty) =
        json_req(&app, "GET", &format!("{route}?order=desc&limit=100"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        empty,
        json!({
            "object": "list", "data": [], "first_id": null, "last_id": null, "has_more": false,
        })
    );

    let plan_id = Uuid::new_v4();
    let status_id = Uuid::new_v4();
    let workflow_id = Uuid::new_v4();
    let plan = json!({"source": "workflow", "steps": [{"id": "review", "name": "Review"}]});
    let status_entry = json!({"status": "done", "text": "Reviewed"});
    let session_bytes = rh_db::uuid_to_bytes(session_id).unwrap();
    state
        .db
        .with_immediate_tx("seed_session_journal", |tx| {
            for (position, id, kind, step, content) in [
                (0, plan_id, 5, None, &plan),
                (1, status_id, 1, Some("review"), &status_entry),
            ] {
                tx.execute(
                    "INSERT INTO session_journal_entries
                 (workspace_id, conversation_id, position, created_at, id, kind, workflow_id,
                  step, content, idempotency_key)
                 VALUES (?1, ?2, ?3, 1700000000, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rh_db::rusqlite::params![
                        rh_db::DEFAULT_WORKSPACE_ID,
                        session_bytes.as_slice(),
                        position,
                        id.as_bytes().as_slice(),
                        kind,
                        workflow_id.as_bytes().as_slice(),
                        step,
                        rh_db::encode(Some(&content.to_string()))?,
                        id.simple().to_string(),
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let (status, newest) =
        json_req(&app, "GET", &format!("{route}?order=desc&limit=1"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(newest["first_id"], status_id.simple().to_string());
    assert_eq!(newest["last_id"], status_id.simple().to_string());
    assert_eq!(newest["has_more"], true);
    assert_eq!(newest["data"][0]["kind"], "status");
    assert_eq!(newest["data"][0]["content"], status_entry);
    assert_eq!(newest["data"][0]["author"]["type"], "agent");

    let older_url = format!("{route}?order=desc&after={}", status_id.simple());
    let (status, older) = json_req(&app, "GET", &older_url, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(older["first_id"], plan_id.simple().to_string());
    assert_eq!(older["has_more"], false);
    assert_eq!(older["data"][0]["kind"], "plan");
    assert_eq!(older["data"][0]["content"], plan);
    assert_eq!(older["data"][0]["author"]["type"], "omnigent");
    assert_eq!(
        older["data"][0]["workflow_id"],
        workflow_id.simple().to_string()
    );

    let filtered_url = format!("{route}?kind=status&step=review");
    let (status, filtered) = json_req(&app, "GET", &filtered_url, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(filtered["data"], newest["data"]);
    let stale_url = format!("{route}?after={}", Uuid::new_v4().simple());
    let (status, stale) = json_req(&app, "GET", &stale_url, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(stale.to_string().contains("stale_cursor"));
}

#[tokio::test]
async fn health_info_branding_agents_sessions_fork_and_restart_reopen() {
    let (cfg, dir) = temp_config("core");
    let state = Arc::new(AppState::from_config(cfg.clone()).unwrap());
    let app = build_router(state.clone());

    // 1. Health, info, version, branding
    let (st, health) = json_req(&app, "GET", "/health?session_id=nonexistent", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["status"], "ok");
    assert_eq!(health["service"], "rust-harness");
    assert_eq!(health["session"]["runner_online"], true);

    let (st, info) = json_req(&app, "GET", "/v1/info", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(info["server_version"], "0.24.0");
    assert_eq!(info["product_name"], "Rust Harness");
    assert!(
        info["installable_harnesses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "claude-native")
    );

    let logo_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/branding/logo/dark")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logo_resp.status(), StatusCode::OK);
    let logo_ct = logo_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(logo_ct, "image/svg+xml");

    let (st, hosts_resp) = json_req(&app, "GET", "/v1/hosts", None).await;
    assert_eq!(st, StatusCode::OK);
    let hosts = hosts_resp["hosts"].as_array().unwrap();
    assert!(!hosts.is_empty(), "expected local host seeded");
    let first_host_id = hosts[0]["host_id"].as_str().unwrap();
    assert_eq!(hosts[0]["status"], "online");
    let (st, host_detail) =
        json_req(&app, "GET", &format!("/v1/hosts/{first_host_id}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(host_detail["host_id"], first_host_id);

    // 2. Agent CRUD + Session create + Events + Fork + Policy + Scheduler
    let (st, agent) = json_req(
        &app,
        "POST",
        "/api/agents",
        Some(json!({"name": "test-agent", "description": "demo"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let agent_id = agent["id"].as_str().unwrap().to_string();

    let (st, user_agents) = json_req(&app, "GET", "/v1/agents?scope=user&limit=50", None).await;
    assert_eq!(st, StatusCode::OK);
    let ulist = user_agents["data"].as_array().unwrap();
    assert!(
        ulist
            .iter()
            .any(|a| a["id"] == agent_id && a["kind"] == "user"),
        "expected user-scoped agent {agent_id} in /v1/agents?scope=user"
    );

    let (st, session) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "agent_id": agent_id,
            "title": "Primary session",
            "workspace": dir.to_string_lossy(),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = session["id"].as_str().unwrap().to_string();

    // Post single message + batch external items
    let (st, ack) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/events"),
        Some(json!({
            "type": "message",
            "data": {"role": "user", "content": [{"type": "input_text", "text": "findneedle_token"}]}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(ack["queued"], true);

    // Reject > 100 events in batch
    let too_many: Vec<JsonValue> = (0..101)
        .map(|i| json!({"type": "external_conversation_item", "data": {"type": "message", "role": "user", "text": format!("m{i}")}}))
        .collect();
    let (st, _) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/events"),
        Some(JsonValue::Array(too_many)),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Unknown event fails 400
    let (st, _) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/events"),
        Some(json!({"type": "nonexistent_event", "data": {}})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Fork session
    let (st, forked) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/fork"),
        Some(json!({"title": "Forked branch"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "fork failed: {forked}");
    assert_eq!(forked["items"].as_array().unwrap().len(), 1);

    // Policy evaluate
    let (st, pol_res) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/policies/evaluate"),
        Some(json!({"phase": "tool_call", "tool_name": "sys_os_read", "data": {"path": "a.txt"}})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pol_res["decision"], "ALLOW");

    // SDK-03 extensions discovery + SDK-04 ConnectRPC workspace RPC
    let (st, ext_list) = json_req(&app, "GET", "/v1/extensions", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ext_list["object"], "list");
    assert!(ext_list["data"].is_array());

    let (st, wf) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/workspace/WorkspaceService/WriteFile"),
        Some(json!({"path": "connect_rpc.txt", "content": "hello-rpc"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "WriteFile failed: {wf}");
    let (st, rf) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/workspace/WorkspaceService/ReadFile"),
        Some(json!({"path": "connect_rpc.txt"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rf["content"], "hello-rpc");

    // Scheduled task RRULE floor validation + manual fire
    let (st, _) = json_req(
        &app,
        "POST",
        "/v1/scheduled-tasks",
        Some(json!({"name": "too-fast", "prompt": "hi", "rrule": "FREQ=MINUTELY;INTERVAL=2", "agent_id": agent_id})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, task) = json_req(
        &app,
        "POST",
        "/v1/scheduled-tasks",
        Some(json!({"name": "hourly", "prompt": "check status", "rrule": "FREQ=HOURLY;INTERVAL=1", "agent_id": agent_id})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let tid = task["id"].as_str().unwrap().to_string();
    let (st, run) = json_req(
        &app,
        "POST",
        &format!("/v1/scheduled-tasks/{tid}/fire"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(run["status"], "succeeded");

    // 3. Drop state & reopen DB (crash/restart simulation) and verify persistence + FTS search
    drop(app);
    drop(state);

    let state2 = Arc::new(AppState::from_config(cfg).unwrap());
    let app2 = build_router(state2);
    let (st, reopened) = json_req(&app2, "GET", &format!("/v1/sessions/{sid}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reopened["items"].as_array().unwrap().len(), 1);

    let (st, search) = json_req(&app2, "GET", "/v1/sessions/search?q=findneedle_token", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!search["data"].as_array().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn live_tcp_sse_tail_no_replay_elicitation_and_ws_terminal() {
    let (cfg, dir) = temp_config("tcp");
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = serve_on_listener(listener, state).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Create session & post historical item BEFORE connecting SSE stream
    let created: JsonValue = client
        .post(format!("{base}/v1/sessions"))
        .json(&json!({"title": "SSE + WS test", "workspace": dir.to_string_lossy()}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = created["id"].as_str().unwrap().to_string();

    client
        .post(format!("{base}/v1/sessions/{sid}/events"))
        .json(&json!({"type": "message", "data": {"role": "user", "content": [{"type": "input_text", "text": "history-before-sse"}]}}))
        .send()
        .await
        .unwrap();

    // Connect live SSE stream
    let mut sse_resp = client
        .get(format!("{base}/v1/sessions/{sid}/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    // Trigger elicitation + resolve + terminal stop_session
    let elicit: JsonValue = client
        .post(format!("{base}/v1/sessions/{sid}/events"))
        .json(&json!({"type": "mcp_elicitation", "data": {"message": "Allow file write?"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let eid = elicit["elicitation_id"].as_str().unwrap();

    let resolve_resp = client
        .post(format!(
            "{base}/v1/sessions/{sid}/elicitations/{eid}/resolve"
        ))
        .json(&json!({"action": "accept"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resolve_resp.status(), reqwest::StatusCode::ACCEPTED);

    client
        .post(format!("{base}/v1/sessions/{sid}/events"))
        .json(&json!({"type": "stop_session", "data": {}}))
        .send()
        .await
        .unwrap();

    let mut collected = String::new();
    let read_res = timeout(Duration::from_secs(5), async {
        while let Some(chunk) = sse_resp.chunk().await.unwrap() {
            collected.push_str(&String::from_utf8_lossy(&chunk));
            if collected.contains("[DONE]") {
                break;
            }
        }
    })
    .await;
    assert!(
        read_res.is_ok(),
        "timed out waiting for SSE [DONE]; got: {collected}"
    );
    assert!(
        !collected.contains("history-before-sse"),
        "SSE stream must NOT replay historical items: {collected}"
    );
    assert!(collected.contains("response.elicitation_request"));
    assert!(collected.contains("response.elicitation_resolved"));
    assert!(collected.contains("event: response.elicitation_request\ndata: "));
    assert!(collected.contains("[DONE]"));

    // Create terminal & verify WebSocket upgrade handshake on /attach
    let term_resp = client
        .post(format!("{base}/v1/sessions/{sid}/resources/terminals"))
        .json(&json!({"terminal_name": "main", "cols": 80, "rows": 24}))
        .send()
        .await
        .unwrap();
    assert_eq!(term_resp.status(), reqwest::StatusCode::CREATED);

    let mut ws_stream = TcpStream::connect(addr).await.unwrap();
    let upgrade_req = format!(
        "GET /v1/sessions/{sid}/resources/terminals/main/attach HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    ws_stream.write_all(upgrade_req.as_bytes()).await.unwrap();
    let mut ws_buf = [0u8; 512];
    let n = timeout(Duration::from_secs(3), ws_stream.read(&mut ws_buf))
        .await
        .unwrap()
        .unwrap();
    let handshake = String::from_utf8_lossy(&ws_buf[..n]);
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got: {handshake}"
    );
    drop(ws_stream);

    // Workspace FS write + search
    let write_resp = client
        .put(format!("{base}/v1/sessions/{sid}/filesystem"))
        .json(&json!({"path": "hello.txt", "content": "rust harness server test"}))
        .send()
        .await
        .unwrap();
    assert_eq!(write_resp.status(), reqwest::StatusCode::OK);

    let search_resp: JsonValue = client
        .get(format!("{base}/v1/sessions/{sid}/content-search?q=harness"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_resp["matches"].as_array().unwrap().len(), 1);

    // OAuth device grant flow
    let dev_code: JsonValue = client
        .post(format!("{base}/oauth/device"))
        .json(&json!({"client_id": "rh-cli"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let grant_id = dev_code["grant_id"].as_str().unwrap();
    let device_code = dev_code["device_code"].as_str().unwrap();

    client
        .post(format!("{base}/oauth/device/approve"))
        .json(&json!({"grant_id": grant_id, "user_id": "alice@example.com"}))
        .send()
        .await
        .unwrap();

    let tok: JsonValue = client
        .post(format!("{base}/oauth/token"))
        .json(&json!({"device_code": device_code}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(tok["access_token"].as_str().is_some());

    server_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn platform_routes_crud_and_persistence() {
    let (cfg, dir) = temp_config("platform");
    let state = Arc::new(AppState::from_config(cfg.clone()).unwrap());
    let app = build_router(state.clone());

    // Projects CRUD
    let (st, proj) = json_req(
        &app,
        "POST",
        "/v1/projects",
        Some(json!({"name": "Alpha", "config": {"visibility": "private", "icon": "A", "muted": true}})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pid = proj["id"].as_str().unwrap().to_string();

    let (st, list_proj) = json_req(&app, "GET", "/v1/projects", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_proj["data"].as_array().unwrap().len(), 1);

    let (st, sidebar_projects) = json_req(&app, "GET", "/v1/sessions/projects", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        sidebar_projects,
        json!([{"id": pid, "name": "Alpha", "icon": "A", "muted": true}])
    );

    // Session + comments + permissions + memory + workflow + gadget + policy + preferences + browser action
    let (st, sess) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({"title": "Platform session", "project_id": pid})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = sess["id"].as_str().unwrap().to_string();

    let (st, cmt) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/comments"),
        Some(json!({"path": "src/lib.rs", "start_index": 1, "end_index": 5, "body": "LGTM"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(cmt["body"], "LGTM");

    let (st, _) = json_req(
        &app,
        "PUT",
        &format!("/v1/sessions/{sid}/permissions"),
        Some(json!({"user_id": "bob@example.com", "level": 2})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = json_req(
        &app,
        "POST",
        "/v1/memory",
        Some(json!({"path": "prefs/style", "content": "concise", "description": "style"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, mem_hits) = json_req(&app, "GET", "/v1/memory/search?q=concise", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mem_hits["memories"].as_array().unwrap().len(), 1);

    let (st, wf) = json_req(
        &app,
        "POST",
        "/v1/workflows",
        Some(json!({"name": "deploy-check", "description": "smoke", "plan": "1. test"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(wf["name"], "deploy-check");

    let (st, gad) = json_req(
        &app,
        "POST",
        "/v1/gadgets",
        Some(json!({"name": "status-card", "code": "export default () => null;"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let gid = gad["id"].as_str().unwrap().to_string();
    let (st, pub_gad) = json_req(&app, "POST", &format!("/v1/gadgets/{gid}/publish"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pub_gad["published"], true);

    let (st, _) = json_req(
        &app,
        "POST",
        "/v1/policies",
        Some(json!({"name": "deny-rm", "type": "python", "handler": "false"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = json_req(
        &app,
        "POST",
        "/v1/preferences/shared/operations",
        Some(json!({"key": "theme", "value": "dark"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, ba) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/browser/action_request"),
        Some(json!({"action": "click", "selector": "#ok"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let aid = ba["action_id"].as_str().unwrap().to_string();
    let (st, claimed) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/browser/action_claim/{aid}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(claimed["status"], "claimed");
    let (st, completed) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/browser/action_result/{aid}"),
        Some(json!({"ok": true, "value": 42})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(completed["status"], "completed");

    let (st, ui_open) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/ui/open-file"),
        Some(json!({"path": "src/lib.rs"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ui_open["ok"], true);

    // DB-08 artifact store upload -> content fetch -> copy -> delete
    let boundary = "----rhboundary77";
    let mp_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"note.txt\"\r\nContent-Type: text/plain\r\n\r\nartifact-hello\r\n--{boundary}--\r\n"
    );
    let up_req = Request::builder()
        .method("POST")
        .uri(format!("/v1/sessions/{sid}/resources/files"))
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(mp_body))
        .unwrap();
    let up_resp = app.clone().oneshot(up_req).await.unwrap();
    let up_status = up_resp.status();
    let up_bytes = axum::body::to_bytes(up_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let up_text = String::from_utf8_lossy(&up_bytes);
    assert_eq!(up_status, StatusCode::CREATED, "upload failed: {up_text}");
    let up_json: JsonValue = serde_json::from_slice(&up_bytes).unwrap();
    let fid = up_json["id"].as_str().unwrap().to_string();

    let dl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/sessions/{sid}/resources/files/{fid}/content"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let dl_bytes = axum::body::to_bytes(dl_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(&dl_bytes[..], b"artifact-hello");

    let (st, sid2_json) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({"title": "Copy target"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid2 = sid2_json["id"].as_str().unwrap().to_string();
    let (st, copied) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid2}/resources/files:copy"),
        Some(json!({"source_session_id": sid})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(copied["copied"].as_array().unwrap().len(), 1);

    let (st, deleted) = json_req(
        &app,
        "DELETE",
        &format!("/v1/sessions/{sid}/resources/files/{fid}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(deleted["deleted"], true);

    // Reopen DB and verify SQLite-backed platform rows survived
    drop(app);
    drop(state);
    let state2 = Arc::new(AppState::from_config(cfg).unwrap());
    let app2 = build_router(state2);

    let (st, proj2) = json_req(&app2, "GET", &format!("/v1/projects/{pid}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(proj2["name"], "Alpha");

    let (st, prefs) = json_req(&app2, "GET", "/v1/preferences/shared", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(prefs["items"][0]["key"], "theme");
    assert_eq!(prefs["items"][0]["value"], "dark");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn base_path_and_static_web_ui_serving() {
    let (mut cfg, dir) = temp_config("basepath");
    cfg.base_path = "/rh".to_string();
    let static_dir = dir.join("web-ui");
    std::fs::create_dir_all(&static_dir).unwrap();
    std::fs::write(
        static_dir.join("index.html"),
        "<!doctype html><html><body>Rust Harness static fixture</body></html>",
    )
    .unwrap();
    cfg.web_ui_dir = Some(static_dir);
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state);

    let (st, health) = json_req(&app, "GET", "/rh/health", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["status"], "ok");

    let (st, info) = json_req(&app, "GET", "/rh/v1/info", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(info["base_path"], "/rh");

    let root_resp = app
        .clone()
        .oneshot(Request::builder().uri("/rh/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(root_resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(root_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("Rust Harness static fixture"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn live_runner_restart_recovery_and_bundle_agent_endpoint() {
    let (cfg, dir) = temp_config("recovery");

    // Prepare a debby-style agent bundle directory without spec_version in root config
    let bundle_dir = dir.join("debby-bundle");
    std::fs::create_dir_all(bundle_dir.join("agents/gemini")).unwrap();
    std::fs::write(
        bundle_dir.join("config.yaml"),
        "name: debby-test\nprompt: Moderate cleanly.\nspawn: true\nexecutor:\n  type: omnigent\n  config:\n    harness: codex-native\n",
    )
    .unwrap();
    std::fs::write(
        bundle_dir.join("agents/gemini/config.yaml"),
        "spec_version: 1\nname: gemini\nexecutor:\n  type: omnigent\n  config:\n    harness: antigravity-native\n  model: Gemini 4 Hydrogen (Low)\n",
    )
    .unwrap();

    let state = Arc::new(AppState::from_config(cfg.clone()).unwrap());
    let app = build_router(state.clone());

    let (st, agent_json) = json_req(
        &app,
        "POST",
        "/v1/agents",
        Some(json!({
            "name": "debby-test",
            "kind": "user",
            "bundle_location": bundle_dir.to_string_lossy(),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let aid = agent_json["id"].as_str().unwrap().to_string();

    let (st, sess) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({ "agent_id": aid, "title": "Recovery check" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = sess["id"].as_str().unwrap().to_string();

    // Verify /v1/sessions/{id}/agent returns loaded bundle & subagents
    let (st, sess_agent) = json_req(&app, "GET", &format!("/v1/sessions/{sid}/agent"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sess_agent["harness"], "codex-native");
    assert_eq!(
        sess_agent["config"]["executor"]["config"]["harness"],
        "codex-native"
    );

    let (status, entries) = json_req(&app, "GET", "/v1/agents?scope=user", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        entries["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| { row["id"] == aid && row["harness"] == "codex-native" })
    );
    assert_eq!(
        sess_agent["config"]["sub_agents"]["gemini"]["model"],
        "Gemini 4 Hydrogen (Low)"
    );

    // Also verify `<name>.yaml` tarball with `executor: { harness: ... }` (historical DB style)
    let legacy_src = dir.join("legacy-src");
    std::fs::create_dir_all(&legacy_src).unwrap();
    std::fs::write(
        legacy_src.join("antigravity-legacy-ui.yaml"),
        "name: antigravity-legacy-ui\nexecutor:\n  harness: antigravity-native\nspawn: true\n",
    )
    .unwrap();
    let archive_dest = dir.join("artifacts/legacy-agy/abc123sha");
    std::fs::create_dir_all(archive_dest.parent().unwrap()).unwrap();
    let tar_status = std::process::Command::new("tar")
        .args(["-czf"])
        .arg(&archive_dest)
        .args(["-C"])
        .arg(&legacy_src)
        .arg("./antigravity-legacy-ui.yaml")
        .status()
        .unwrap();
    assert!(tar_status.success());

    let leg_agent = state
        .agents()
        .create(rh_db::CreateAgentParams {
            agent_id: rh_db::generate_uuid_hex(),
            name: "antigravity-legacy-ui".to_string(),
            kind: Some("server".to_string()),
            bundle_location: "legacy-agy/abc123sha".to_string(),
            description: None,
            created_by: None,
        })
        .unwrap();
    let leg_id = leg_agent.id.as_str();
    let (status, entries) = json_req(&app, "GET", "/v1/agents", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        entries["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| { row["id"] == leg_id && row["harness"] == "antigravity-native" })
    );
    let (status, legacy_agent) = json_req(&app, "GET", &format!("/v1/agents/{leg_id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy_agent["harness"], "antigravity-native");
    let (st, leg_cfg) = json_req(&app, "GET", &format!("/v1/agents/{leg_id}/config"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        leg_cfg["config"]["executor"]["config"]["harness"],
        "antigravity-native"
    );

    // Simulate interrupted turn left in `running` state before restart
    assert!(state.metadata().set_live_status(&sid, "running").unwrap());
    drop(app);
    drop(state);

    let state2 = Arc::new(AppState::from_config(cfg).unwrap());
    let meta_after = state2.metadata().get(&sid).unwrap().unwrap();
    assert_eq!(meta_after.live_status.as_deref(), Some("idle"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn live_runner_streams_ndjson_resumes_queues_and_cancels_process_tree() {
    use std::os::unix::fs::PermissionsExt;

    let (cfg, dir) = temp_config("live");
    let script_path = dir.join("mock-codex.sh");
    let args_log = dir.join("args.log");
    let child_pid_file = dir.join("grandchild.pid");

    let script = format!(
        r#"#!/bin/sh
echo "ARGV: $*" >> "{args_log}"
if printf '%s' "$*" | grep -q "HANG_NOW"; then
  sleep 60 &
  echo $! > "{child_pid_file}"
  echo '{{"type":"thread.started","thread_id":"019d7001-0000-7000-8000-000000000002"}}'
  wait
  exit 0
fi
if printf '%s' "$*" | grep -q "SLOW_ONE"; then
  sleep 0.5
fi
if printf '%s' "$*" | grep -q "exec resume"; then
  echo '{{"type":"item.completed","item":{{"id":"msg_r","type":"agent_message","text":"resumed reply"}}}}'
  echo '{{"type":"turn.completed","usage":{{"input_tokens":5,"output_tokens":2}}}}'
  exit 0
fi
echo '{{"type":"thread.started","thread_id":"019d7001-0000-7000-8000-000000000001"}}'
echo '{{"type":"item.started","item":{{"id":"cmd_1","type":"command_execution","command":"echo hi"}}}}'
echo '{{"type":"item.completed","item":{{"id":"cmd_1","type":"command_execution","command":"echo hi","exit_code":0,"aggregated_output":"hi"}}}}'
echo '{{"type":"item.completed","item":{{"id":"msg_1","type":"agent_message","text":"first reply"}}}}'
echo '{{"type":"turn.completed","usage":{{"input_tokens":12,"cached_input_tokens":4,"output_tokens":3}}}}'
"#,
        args_log = args_log.display(),
        child_pid_file = child_pid_file.display(),
    );
    std::fs::write(&script_path, script).unwrap();
    let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&script_path, perms).unwrap();

    let state = Arc::new(AppState::from_config(cfg).unwrap());
    state
        .live_runner
        .set_executable_override("codex-native", script_path.to_string_lossy().into_owned());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_state = state.clone();
    let server_handle = tokio::spawn(async move {
        let _ = serve_on_listener(listener, server_state).await;
    });

    let client = reqwest::Client::new();
    let sess: JsonValue = client
        .post(format!("{base}/v1/sessions"))
        .json(&json!({
            "title": "Live Runner E2E",
            "harness_override": "codex-native",
            "model_override": "gpt-5.4",
            "workspace": dir.to_string_lossy(),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = sess["id"].as_str().unwrap().to_string();

    // 1. Stream SSE and send turn 1 ("SLOW_ONE") + overlapping turn 2
    let mut sse_resp = client
        .get(format!("{base}/v1/sessions/{sid}/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    let r1: JsonValue = client
        .post(format!("{base}/v1/sessions/{sid}/events"))
        .json(&json!({"type": "message", "data": {"role": "user", "text": "SLOW_ONE"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["queued"], true);
    assert!(r1["item_id"].is_string());

    // Wait briefly so runner is confirmed active, then enqueue overlapping message 2
    timeout(Duration::from_secs(2), async {
        while !state.live_runner.is_running(&sid).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let r2: JsonValue = client
        .post(format!("{base}/v1/sessions/{sid}/events"))
        .json(&json!({"type": "message", "data": {"role": "user", "text": "SECOND_MSG"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["queued"], true);
    assert!(
        r2["pending_id"].is_string(),
        "expected pending_id while running: {r2}"
    );

    // Collect SSE until first turn finishes
    let mut sse_buf = String::new();
    timeout(Duration::from_secs(5), async {
        while let Some(chunk) = sse_resp.chunk().await.unwrap() {
            sse_buf.push_str(&String::from_utf8_lossy(&chunk));
            if sse_buf.contains("[DONE]") {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(
        sse_buf.contains("response.output_text.delta"),
        "missing text delta in SSE: {sse_buf}"
    );
    assert!(sse_buf.contains("first reply"));

    // Wait until queued turn 2 finishes too and runner becomes idle
    timeout(Duration::from_secs(5), async {
        while state.live_runner.is_running(&sid).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let after: JsonValue = client
        .get(format!("{base}/v1/sessions/{sid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        after["external_session_id"],
        "019d7001-0000-7000-8000-000000000001"
    );
    let items = after["items"].as_array().unwrap();
    let assistant_texts: Vec<&str> = items
        .iter()
        .filter(|i| i["type"] == "message" && i["role"] == "assistant")
        .filter_map(|i| i["content"][0]["text"].as_str())
        .collect();
    assert_eq!(assistant_texts, vec!["first reply", "resumed reply"]);

    let args_contents = std::fs::read_to_string(&args_log).unwrap();
    assert!(
        args_contents.contains("exec resume --json --skip-git-repo-check")
            && args_contents.contains("019d7001-0000-7000-8000-000000000001"),
        "expected resume args on turn 2: {args_contents}"
    );

    // 2. Cancellation & grandchild process-tree kill
    let _ = client
        .post(format!("{base}/v1/sessions/{sid}/events"))
        .json(&json!({"type": "message", "data": {"role": "user", "text": "HANG_NOW"}}))
        .send()
        .await
        .unwrap();

    timeout(Duration::from_secs(3), async {
        while !child_pid_file.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let grandchild_pid: i32 = std::fs::read_to_string(&child_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    let cancel_resp = client
        .post(format!("{base}/v1/sessions/{sid}/events"))
        .json(&json!({"type": "interrupt", "data": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), reqwest::StatusCode::ACCEPTED);

    // Verify grandchild PID is killed within 3s
    timeout(Duration::from_secs(3), async {
        loop {
            let dead = std::process::Command::new("kill")
                .args(["-0", &grandchild_pid.to_string()])
                .output()
                .map(|o| !o.status.success())
                .unwrap_or(true);
            if dead {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    let after_cancel: JsonValue = client
        .get(format!("{base}/v1/sessions/{sid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_cancel["status"], "idle");

    server_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ui_bootstrap_routes_builtin_agents_and_request_id_parity() {
    let (cfg, _) = temp_config("ui-bootstrap-parity");
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state);

    // 1. Every HTTP response emits x-request-id
    let raw_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw_resp.status(), StatusCode::OK);
    assert!(
        raw_resp.headers().get("x-request-id").is_some(),
        "x-request-id response header missing"
    );

    // 2. Fresh DB seeds built-in server agents with deterministic IDs and harnesses
    let (st, agents) = json_req(&app, "GET", "/v1/agents", None).await;
    assert_eq!(st, StatusCode::OK);
    let rows = agents["data"].as_array().unwrap();
    for expected in [
        "antigravity-native-ui",
        "codex-native-ui",
        "opencode-native-ui",
        "copilot",
    ] {
        let row = rows
            .iter()
            .find(|r| r["name"] == expected)
            .unwrap_or_else(|| panic!("missing seeded built-in agent {expected}"));
        assert_eq!(row["builtin"], true);
        assert!(row["harness"].as_str().is_some());
    }

    // 3. Sidebar shared visibility & UI bootstrap endpoints never 400/404/405
    let (st, shared) = json_req(&app, "GET", "/v1/sessions?visibility=shared", None).await;
    assert_eq!(st, StatusCode::OK, "shared sessions failed: {shared}");
    assert!(shared["data"].is_array());

    let (st, order) = json_req(&app, "GET", "/v1/projects/order", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(order["sort_mode"], "alphabetical");
    let (st, order2) = json_req(
        &app,
        "PUT",
        "/v1/projects/order",
        Some(json!({"ordered_project_ids": ["p1", "p2"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(order2["sort_mode"], "manual");

    let (st, tz) = json_req(
        &app,
        "PUT",
        "/v1/scheduled-tasks/default-timezone",
        Some(json!({"timezone": "UTC"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tz["timezone"], "UTC");

    let (st, st_inbox) = json_req(&app, "GET", "/v1/scheduled-tasks/inbox", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(st_inbox["data"].is_array());

    let (st, st_list) = json_req(&app, "GET", "/v1/scheduled-tasks", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(st_list["scheduled_tasks"].is_array());

    let (st, inbox) = json_req(&app, "GET", "/v1/inbox/items", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(inbox["data"].is_array());
    assert_eq!(inbox["unread_count"], 0);

    let (st, marked) = json_req(&app, "POST", "/v1/inbox/items/mark-read", Some(json!({}))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(marked["marked_ids"].is_array());

    let (st, policies) = json_req(&app, "GET", "/v1/policies", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(policies["object"], "list");
    assert!(policies["data"].is_array());

    let (st, harnesses) = json_req(&app, "GET", "/v1/harnesses", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(harnesses["data"].as_array().is_some_and(|a| !a.is_empty()));
    assert!(harnesses["setup_steps"].is_object());

    let (st, sharing) = json_req(&app, "GET", "/v1/sharing", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sharing["object"], "sharing");
    assert_eq!(sharing["editable"], true);
    let (st, sharing2) = json_req(
        &app,
        "PUT",
        "/v1/sharing",
        Some(json!({"public_sharing": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sharing2["public_sharing_enabled"], true);

    let (st, shelf) = json_req(&app, "GET", "/v1/gadgets/shelf", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(shelf["object"], "list");

    let (st, mcp_svc) = json_req(&app, "GET", "/v1/mcp-registry/services", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_svc["object"], "list");

    let (st, hosts) = json_req(&app, "GET", "/v1/hosts", None).await;
    assert_eq!(st, StatusCode::OK);
    let hid = hosts["hosts"][0]["host_id"].as_str().unwrap();
    let (st, models) = json_req(
        &app,
        "GET",
        &format!("/v1/hosts/{hid}/harnesses/codex-native/model-options"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(models["models"].as_array().is_some_and(|m| !m.is_empty()));

    let (st, sess) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({"title": "PR+Journal"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = sess["id"].as_str().unwrap();
    let (st, prs) = json_req(
        &app,
        "GET",
        &format!("/v1/sessions/{sid}/pull-requests"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(prs["object"], "list");

    let (st, sg) = json_req(&app, "GET", &format!("/v1/gadgets/sessions/{sid}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sg["object"], "list");

    let (st, je) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/journal"),
        Some(json!({"kind": "status", "step": "verify", "data": {"ok": true}})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(je["kind"], "status");
}

#[cfg(unix)]
#[tokio::test]
async fn live_runner_handles_lingering_fd_partial_error_tool_steps_and_pwd() {
    use std::os::unix::fs::PermissionsExt;

    let (cfg, dir) = temp_config("live-runner-stream-edge-cases");
    let ws = dir.join("custom_workspace");
    std::fs::create_dir_all(&ws).unwrap();
    let state = Arc::new(AppState::from_config(cfg).unwrap());

    // Helper to write executable mock harness scripts
    let write_script = |name: &str, body: &str| {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        let mut perms = std::fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&p, perms).unwrap();
        p.to_string_lossy().into_owned()
    };

    let app = build_router(state.clone());
    let (_, agents) = json_req(&app, "GET", "/v1/agents", None).await;
    let agy_id = agents["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "antigravity-native-ui")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let oc_id = agents["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "opencode-native-ui")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Case 1: Antigravity emits terminal `result` SUCCESS while background `sleep 30` holds stdout FD open,
    // AND verifies PWD matches session workspace!
    let pwd_record = dir.join("recorded_pwd.txt");
    let agy_ok_script = write_script(
        "mock_agy_lingering.sh",
        &format!(
            concat!(
                "#!/bin/sh\nprintf '%s' \"$PWD\" > '{}'\n(sleep 30) &\n",
                "echo '{{\"event\":\"init\",\"conversation_id\":\"c1\",\"init\":{{\"model\":\"test-model\"}}}}'\n",
                "echo '{{\"event\":\"step_update\",\"step_update\":{{\"conversation_id\":\"c1\",\"step_index\":2,\"step_type\":\"tool\",\"state\":\"ACTIVE\",\"tool_name\":\"read_file\",\"tool_info\":{{\"parameters\":{{\"Path\":\"sample.txt\"}}}}}}}}'\n",
                "sleep 0.5\n",
                "echo '{{\"event\":\"step_update\",\"step_update\":{{\"conversation_id\":\"c1\",\"step_index\":2,\"step_type\":\"tool\",\"state\":\"DONE\",\"tool_name\":\"read_file\",\"tool_info\":{{\"output\":\"1 lines, 23 bytes\"}}}}}}'\n",
                "echo '{{\"event\":\"step_update\",\"step_update\":{{\"conversation_id\":\"c1\",\"step_type\":\"agent_response\",\"text_delta\":\"Finished \"}}}}'\n",
                "echo '{{\"event\":\"result\",\"result\":{{\"conversation_id\":\"c1\",\"status\":\"SUCCESS\",\"response\":\"Finished cleanly\"}}}}'\n",
                "sleep 30\n",
            ),
            pwd_record.display()
        ),
    );
    state
        .live_runner
        .set_executable_override("antigravity-native", agy_ok_script);

    let (st, s1) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(
            json!({"title": "AgyLingeringFD", "agent_id": agy_id, "workspace": ws,
                    "labels": {"omnigent.ui": "chat"}}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid1 = s1["id"].as_str().unwrap().to_string();
    let t0 = std::time::Instant::now();
    let (st, _) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid1}/events"),
        Some(json!({"type": "message", "data": {"role": "user", "content": [{"type": "input_text", "text": "go"}]}})),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let (_, health) = json_req(&app, "GET", &format!("/health?session_id={sid1}"), None).await;
    assert_eq!(health["session"]["runner_online"], true);
    let mut got_ok = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (_, items) = json_req(&app, "GET", &format!("/v1/sessions/{sid1}/items"), None).await;
        let data = items["data"].as_array().unwrap();
        if data
            .iter()
            .any(|it| it["role"] == "assistant" && it.to_string().contains("Finished cleanly"))
        {
            let tools: Vec<_> = data
                .iter()
                .filter(|item| item["call_id"] == "agy:c1:2")
                .map(|item| (&item["type"], &item["status"]))
                .collect();
            assert_eq!(
                tools,
                vec![
                    (&json!("function_call"), &json!("completed")),
                    (&json!("function_call_output"), &json!("completed")),
                ]
            );
            got_ok = true;
            break;
        }
    }
    assert!(
        got_ok,
        "expected fast completion despite lingering stdout FD"
    );
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(5),
        "turn waited too long: {:?}",
        t0.elapsed()
    );
    assert_eq!(
        std::fs::read_to_string(&pwd_record).unwrap(),
        ws.to_string_lossy()
    );

    // Case 2: Explicit failure AFTER partial text output MUST NOT be masked as success!
    let agy_fail_script = write_script(
        "mock_agy_partial_error.sh",
        "#!/bin/sh\necho '{\"event\":\"step_update\",\"step_update\":{\"conversation_id\":\"c2\",\"step_type\":\"agent_response\",\"text_delta\":\"Partial output before crash\"}}'\necho '{\"event\":\"result\",\"result\":{\"conversation_id\":\"c2\",\"status\":\"ERROR\",\"response\":\"Partial output before crash\",\"error\":\"upstream rate limit\"}}'\nexit 0\n",
    );
    state
        .live_runner
        .set_executable_override("antigravity-native", agy_fail_script);
    let (st, s2) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(
            json!({"title": "AgyPartialError", "agent_id": agy_id, "workspace": ws,
                    "labels": {"omnigent.ui": "chat"}}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid2 = s2["id"].as_str().unwrap().to_string();
    let (st, _) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid2}/events"),
        Some(json!({"type": "message", "data": {"role": "user", "content": [{"type": "input_text", "text": "fail"}]}})),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let mut saw_error_item = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (_, items) = json_req(&app, "GET", &format!("/v1/sessions/{sid2}/items"), None).await;
        if items["data"].as_array().is_some_and(|a| {
            a.iter().any(|it| {
                it["status"] == "failed" || it.to_string().contains("upstream rate limit")
            })
        }) {
            saw_error_item = true;
            break;
        }
    }
    assert!(
        saw_error_item,
        "explicit error after partial text output was masked!"
    );

    // Case 3: OpenCode intermediate tool-calls `step_finish` MUST NOT stop early; waits for final `stop`
    let oc_multi_step = write_script(
        "mock_oc_multistep.sh",
        "#!/bin/sh\necho '{\"type\":\"tool_use\",\"sessionID\":\"oc1\",\"part\":{\"callID\":\"t1\",\"tool\":\"read\",\"state\":{\"status\":\"completed\",\"input\":{\"path\":\"SPEC.md\"}}}}'\necho '{\"type\":\"step_finish\",\"sessionID\":\"oc1\",\"part\":{\"reason\":\"tool-calls\",\"tokens\":{\"input\":10,\"output\":5}}}'\nsleep 0.2\necho '{\"type\":\"text\",\"sessionID\":\"oc1\",\"part\":{\"text\":\"All 4 fixtures written cleanly\"}}'\necho '{\"type\":\"step_finish\",\"sessionID\":\"oc1\",\"part\":{\"reason\":\"stop\",\"tokens\":{\"input\":20,\"output\":10}}}'\n(sleep 30) &\nsleep 30\n",
    );
    state
        .live_runner
        .set_executable_override("opencode-native", oc_multi_step);
    let (st, s3) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({"title": "OcMultiStep", "agent_id": oc_id, "workspace": ws})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid3 = s3["id"].as_str().unwrap().to_string();
    let (st, _) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid3}/events"),
        Some(json!({"type": "message", "data": {"role": "user", "content": [{"type": "input_text", "text": "edit"}]}})),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let mut oc_done = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (_, items) = json_req(&app, "GET", &format!("/v1/sessions/{sid3}/items"), None).await;
        if items["data"].as_array().is_some_and(|a| {
            a.iter().any(|it| {
                it["role"] == "assistant"
                    && it.to_string().contains("All 4 fixtures written cleanly")
            })
        }) {
            oc_done = true;
            break;
        }
    }
    assert!(
        oc_done,
        "OpenCode multi-step tool_use -> stop did not complete cleanly"
    );
}

#[tokio::test]
async fn environment_changes_github_info_sharing_and_sdk_bridge_dispatch() {
    use axum::routing::post as axum_post;

    // 1. Spin up a deterministic mock HTTP API implementing Anthropic Messages + OpenAI Responses + Chat Completions
    let mock_router = axum::Router::new()
        .route(
            "/v1/messages",
            axum_post(|axum::Json(body): axum::Json<JsonValue>| async move {
                let model = body
                    .get("model")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("claude-sonnet-4-5")
                    .to_string();
                if model == "force-mismatch-model" {
                    return axum::Json(json!({
                        "id": "msg_bad",
                        "type": "message",
                        "role": "assistant",
                        "model": "wrong-swapped-model",
                        "content": [{ "type": "text", "text": "swapped" }]
                    }));
                }
                axum::Json(json!({
                    "id": "msg_ok",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [{ "type": "text", "text": "CLAUDE_SDK_LIVE_BRIDGE_OK" }],
                    "usage": { "input_tokens": 12, "output_tokens": 6 }
                }))
            }),
        )
        .route(
            "/responses",
            axum_post(|axum::Json(body): axum::Json<JsonValue>| async move {
                let model = body
                    .get("model")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("gpt-5.4")
                    .to_string();
                axum::Json(json!({
                    "id": "resp_ok",
                    "model": model,
                    "output_text": "OPENAI_AGENTS_SDK_BRIDGE_OK",
                    "usage": { "input_tokens": 9, "output_tokens": 5 }
                }))
            }),
        )
        .route(
            "/chat/completions",
            axum_post(|axum::Json(body): axum::Json<JsonValue>| async move {
                let model = body
                    .get("model")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("mock-model")
                    .to_string();
                axum::Json(json!({
                    "id": "cmpl_ok",
                    "model": model,
                    "choices": [{ "message": { "role": "assistant", "content": "GENERIC_SDK_BRIDGE_OK" } }]
                }))
            }),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_base = format!("http://{mock_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    let (cfg, dir) = temp_config("sdk-step2");
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state.clone());
    let ws = dir.join("ws_sdk");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("hello.txt"), "hello").unwrap();

    // Verify Step 2 endpoints: /changes, /resources/github, ?base=host 404 on absent file, page_boundary, sharing, project object
    let (st_list, list_body) = json_req(&app, "GET", "/v1/sessions", None).await;
    assert_eq!(st_list, StatusCode::OK);
    assert!(list_body.as_object().unwrap().contains_key("page_boundary"));

    let (st_sh, sh_body) = json_req(&app, "GET", "/v1/sharing", None).await;
    assert_eq!(st_sh, StatusCode::OK);
    assert_eq!(sh_body["public_sharing_enabled"], true);
    assert_eq!(sh_body["sibling_session_destinations"], "any_host");
    assert_eq!(sh_body["public_sharing_max_level_options"], json!(["read"]));

    let (st_pr, pr_body) = json_req(
        &app,
        "POST",
        "/v1/projects",
        Some(json!({ "name": "Contract Proj" })),
    )
    .await;
    assert_eq!(st_pr, StatusCode::CREATED);
    assert_eq!(pr_body["object"], "project");

    let (st_s, sess) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({ "title": "EnvCheck", "workspace": ws.to_string_lossy() })),
    )
    .await;
    assert_eq!(st_s, StatusCode::CREATED);
    let sid = sess["id"].as_str().unwrap();

    let (st_ch, ch_body) = json_req(
        &app,
        "GET",
        &format!("/v1/sessions/{sid}/resources/environments/default/changes"),
        None,
    )
    .await;
    assert_eq!(st_ch, StatusCode::OK);
    assert_eq!(ch_body["object"], "list");
    assert_eq!(ch_body["has_more"], false);

    let (st_gh, gh_body) = json_req(
        &app,
        "GET",
        &format!("/v1/sessions/{sid}/resources/github"),
        None,
    )
    .await;
    assert_eq!(st_gh, StatusCode::OK);
    assert_eq!(gh_body["object"], "session.github.info");

    let (st_missing_host, _) = json_req(
        &app,
        "GET",
        &format!("/v1/sessions/{sid}/resources/environments/default/filesystem/nonexistent_rh_probe_xyz/labels?base=host"),
        None,
    )
    .await;
    assert_eq!(st_missing_host, StatusCode::NOT_FOUND);

    // Override SDK bridges to our local mock server and verify claude-sdk, openai-agents, codex, pi, antigravity, and strict ADR-005 rejection
    for h in [
        "claude-sdk",
        "openai-agents",
        "codex",
        "pi",
        "antigravity",
        "cursor",
        "goose",
        "qwen",
        "hermes",
    ] {
        state.live_runner.set_executable_override(h, &mock_base);
    }

    for (harness, model, expected_text) in [
        (
            "claude-sdk",
            "claude-sonnet-4-5",
            "CLAUDE_SDK_LIVE_BRIDGE_OK",
        ),
        ("openai-agents", "gpt-5.4", "OPENAI_AGENTS_SDK_BRIDGE_OK"),
        ("codex", "gpt-5.4", "GENERIC_SDK_BRIDGE_OK"),
        ("pi", "pi-default", "GENERIC_SDK_BRIDGE_OK"),
        ("goose", "goose-default", "GENERIC_SDK_BRIDGE_OK"),
    ] {
        let (st_c, s_obj) = json_req(
            &app,
            "POST",
            "/v1/sessions",
            Some(json!({
                "title": format!("SDK {harness}"),
                "workspace": ws.to_string_lossy(),
                "model_override": model,
                "harness_override": harness,
            })),
        )
        .await;
        assert_eq!(st_c, StatusCode::CREATED);
        let sdk_sid = s_obj["id"].as_str().unwrap();
        let (st_e, _) = json_req(
            &app,
            "POST",
            &format!("/v1/sessions/{sdk_sid}/events"),
            Some(json!({
                "type": "message",
                "data": { "role": "user", "content": [{ "type": "input_text", "text": "ping sdk" }] }
            })),
        )
        .await;
        assert_eq!(st_e, StatusCode::ACCEPTED);

        let mut got_reply = String::new();
        for _ in 0..80 {
            let (_, items) =
                json_req(&app, "GET", &format!("/v1/sessions/{sdk_sid}/items"), None).await;
            let text = items.to_string();
            if text.contains(expected_text) {
                got_reply = text;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            got_reply.contains(expected_text),
            "expected {expected_text} for {harness}, got: {got_reply}"
        );
    }

    // ADR-005 silent model swap MUST fail closed (never succeed with wrong model)
    let (_, bad_s) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "title": "SDK Model Swap Reject",
            "workspace": ws.to_string_lossy(),
            "model_override": "force-mismatch-model",
            "harness_override": "claude-sdk",
        })),
    )
    .await;
    let bad_sid = bad_s["id"].as_str().unwrap();
    let _ = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{bad_sid}/events"),
        Some(json!({
            "type": "message",
            "data": { "role": "user", "content": [{ "type": "input_text", "text": "ping mismatch" }] }
        })),
    )
    .await;
    let mut saw_error = false;
    for _ in 0..80 {
        let (_, meta) = json_req(&app, "GET", &format!("/v1/sessions/{bad_sid}"), None).await;
        if meta["status"] == "failed" {
            saw_error = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        saw_error,
        "ADR-005 silent model substitution must transition session to error"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn antigravity_live_turn_wires_isolated_mcp_config_and_refreshes_legacy_python_bridge() {
    use std::os::unix::fs::PermissionsExt;

    let (cfg, dir) = temp_config("agy-mcp-bridge");
    let data_dir = cfg.data_dir.clone().unwrap();
    let ws = dir.join("ws_agy_mcp");
    std::fs::create_dir_all(&ws).unwrap();

    let mock_agy = dir.join("mock-agy.sh");
    let capture_file = dir.join("captured_mcp_config.json");
    let script = format!(
        r#"#!/bin/sh
GDIR=""
for a in "$@"; do
  case "$a" in --gemini_dir=*) GDIR="${{a#--gemini_dir=}}" ;; esac
done
if [ -z "$GDIR" ] || [ ! -f "$GDIR/config/mcp_config.json" ]; then
  echo 'missing gemini_dir or mcp_config.json' >&2
  exit 2
fi
cp "$GDIR/config/mcp_config.json" "{}"
echo '{{"event":"init","conversation_id":"agy-conv-mcp-1"}}'
echo '{{"event":"result","result":{{"conversation_id":"agy-conv-mcp-1","status":"SUCCESS","response":"AGY_MCP_WIRED_OK"}}}}'
"#,
        capture_file.display()
    );
    std::fs::write(&mock_agy, script).unwrap();
    let mut perms = std::fs::metadata(&mock_agy).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&mock_agy, perms).unwrap();

    let state = Arc::new(AppState::from_config(cfg).unwrap());
    state
        .live_runner
        .set_executable_override("antigravity-native", mock_agy.to_string_lossy());
    let app = build_router(state.clone());

    let (st, created) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "title": "Agy MCP Session",
            "workspace": ws.to_string_lossy(),
            "harness_override": "antigravity-native",
            "labels": {"omnigent.ui": "chat"},
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = created["id"].as_str().unwrap();

    let legacy_cfg_dir = data_dir
        .join("antigravity-native")
        .join(sid)
        .join("agy-home/.gemini/config");
    std::fs::create_dir_all(&legacy_cfg_dir).unwrap();
    std::fs::write(
        legacy_cfg_dir.join("mcp_config.json"),
        r#"{"mcpServers":{"omnigent":{"command":"/old/uv/python","args":["-m","omnigent"]}}}"#,
    )
    .unwrap();

    let (ev_st, _) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/events"),
        Some(json!({
            "type": "message",
            "data": { "role": "user", "content": [{ "type": "input_text", "text": "check mcp" }] }
        })),
    )
    .await;
    assert_eq!(ev_st, StatusCode::ACCEPTED);

    let mut reply_ok = false;
    for _ in 0..80 {
        let (_, items) = json_req(&app, "GET", &format!("/v1/sessions/{sid}/items"), None).await;
        if items.to_string().contains("AGY_MCP_WIRED_OK") {
            reply_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        reply_ok,
        "mock agy should succeed with --gemini_dir MCP config"
    );

    let captured_raw = std::fs::read_to_string(&capture_file).unwrap();
    let captured: JsonValue = serde_json::from_str(&captured_raw).unwrap();
    let omni = &captured["mcpServers"]["omnigent"];
    assert!(
        !omni["command"]
            .as_str()
            .unwrap_or("")
            .contains("/old/uv/python"),
        "stale legacy Python MCP command must be replaced: {captured_raw}"
    );
    let args = omni["args"].as_array().unwrap();
    assert_eq!(args[0], "mcp-serve");
    assert_eq!(args[1], "--server");
    assert!(!args[2].as_str().unwrap().contains("0.0.0.0"));
    assert_eq!(args[3], "--session-id");
    assert_eq!(args[4], sid);
    assert_eq!(
        omni["env"]["OMNIGENT_DATA_DIR"].as_str(),
        Some(data_dir.to_string_lossy().as_ref())
    );
    assert!(
        omni["env"]["TMPDIR"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "TMPDIR should be pinned in isolated mcp_config.json env: {captured_raw}"
    );

    let settings_raw = std::fs::read_to_string(
        data_dir
            .join("antigravity-native")
            .join(sid)
            .join("agy-home/.gemini/antigravity-cli/settings.json"),
    )
    .unwrap();
    assert!(settings_raw.contains("mcp(omnigent/*)"));

    let _ = std::fs::remove_dir_all(&dir);
}

async fn send_ws_masked_text(stream: &mut TcpStream, text: &str) {
    let payload = text.as_bytes();
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x81);
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    frame.extend_from_slice(&mask);
    for (idx, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[idx % 4]);
    }
    stream.write_all(&frame).await.unwrap();
}

async fn recv_ws_text_frame(stream: &mut TcpStream) -> JsonValue {
    loop {
        let mut hdr = [0u8; 2];
        timeout(Duration::from_secs(5), stream.read_exact(&mut hdr))
            .await
            .expect("timed out reading ws header")
            .unwrap();
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7f;
        let len: usize = match len_code {
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).await.unwrap();
                u16::from_be_bytes(ext) as usize
            }
            127 => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).await.unwrap();
                u64::from_be_bytes(ext) as usize
            }
            n => n as usize,
        };
        let mask = if masked {
            let mut m = [0u8; 4];
            stream.read_exact(&mut m).await.unwrap();
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        if let Some(m) = mask {
            for (idx, b) in payload.iter_mut().enumerate() {
                *b ^= m[idx % 4];
            }
        }
        if opcode == 0x01 {
            return serde_json::from_slice(&payload).unwrap();
        }
        if opcode == 0x08 {
            panic!("unexpected ws close frame");
        }
    }
}

#[tokio::test]
async fn ws_updates_watch_snapshot_child_inheritance_parent_sse_and_delete() {
    let (cfg, dir) = temp_config("ws-updates-child");
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = serve_on_listener(listener, state).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let parent: JsonValue = client
        .post(format!("{base}/v1/sessions"))
        .json(&json!({ "title": "WS Parent", "workspace": dir.to_string_lossy() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let parent_id = parent["id"].as_str().unwrap().to_string();
    let parent_host_id = parent["host_id"].as_str().unwrap().to_string();
    assert!(!parent_host_id.is_empty());
    assert_eq!(parent["runner_online"], true);

    let mut ws = TcpStream::connect(addr).await.unwrap();
    let upgrade_req = format!(
        "GET /v1/sessions/updates HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(upgrade_req.as_bytes()).await.unwrap();
    let mut hdr_buf = Vec::new();
    let mut byte = [0u8; 1];
    timeout(Duration::from_secs(3), async {
        while !hdr_buf.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut byte).await.unwrap();
            hdr_buf.push(byte[0]);
        }
    })
    .await
    .unwrap();
    let handshake = String::from_utf8_lossy(&hdr_buf);
    assert!(handshake.starts_with("HTTP/1.1 101"), "{handshake}");

    send_ws_masked_text(
        &mut ws,
        &json!({ "type": "watch", "session_ids": [parent_id] }).to_string(),
    )
    .await;
    let snap = recv_ws_text_frame(&mut ws).await;
    assert_eq!(snap["type"], "snapshot");
    assert!(
        snap["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == parent_id),
        "snapshot missing parent: {snap}"
    );

    let mut sse_resp = client
        .get(format!("{base}/v1/sessions/{parent_id}/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    // Create child omitting host_id, workspace, and labels to verify inheritance + native UI labels + notifications
    let child_resp = client
        .post(format!("{base}/v1/sessions"))
        .json(&json!({
            "title": "Inherited Child",
            "parent_conversation_id": parent_id,
            "harness_override": "antigravity-native",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(child_resp.status(), reqwest::StatusCode::CREATED);
    let child: JsonValue = child_resp.json().await.unwrap();
    let child_id = child["id"].as_str().unwrap().to_string();
    assert_eq!(child["host_id"].as_str(), Some(parent_host_id.as_str()));
    assert_eq!(
        child["workspace"].as_str(),
        Some(dir.to_string_lossy().as_ref())
    );
    assert_eq!(child["runner_online"], true);
    assert_eq!(child["labels"]["omnigent.ui"], "terminal");
    assert_eq!(child["labels"]["omnigent.wrapper"], "antigravity-native-ui");

    let changed = recv_ws_text_frame(&mut ws).await;
    assert_eq!(changed["type"], "changed");
    assert!(
        changed["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == child_id && row["parent_session_id"] == parent_id),
        "changed frame missing child row: {changed}"
    );

    let mut sse_buf = String::new();
    let sse_ok = timeout(Duration::from_secs(5), async {
        while let Some(chunk) = sse_resp.chunk().await.unwrap() {
            sse_buf.push_str(&String::from_utf8_lossy(&chunk));
            if sse_buf.contains("session.created") {
                break;
            }
        }
    })
    .await;
    assert!(
        sse_ok.is_ok(),
        "parent SSE missed session.created: {sse_buf}"
    );
    assert!(sse_buf.contains(&child_id), "{sse_buf}");

    let status_resp = client
        .post(format!("{base}/v1/sessions/{child_id}/events"))
        .json(&json!({ "type": "external_session_status", "data": { "status": "running" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), reqwest::StatusCode::ACCEPTED);

    let sse_upd_ok = timeout(Duration::from_secs(5), async {
        while let Some(chunk) = sse_resp.chunk().await.unwrap() {
            sse_buf.push_str(&String::from_utf8_lossy(&chunk));
            if sse_buf.contains("session.child_session.updated") {
                break;
            }
        }
    })
    .await;
    assert!(
        sse_upd_ok.is_ok(),
        "parent SSE missed session.child_session.updated: {sse_buf}"
    );

    let del_resp = client
        .delete(format!("{base}/v1/sessions/{child_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), reqwest::StatusCode::OK);

    let removed = recv_ws_text_frame(&mut ws).await;
    assert_eq!(removed["type"], "removed");
    assert!(
        removed["ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id.as_str() == Some(child_id.as_str())),
        "removed frame missing child_id: {removed}"
    );

    drop(ws);
    server_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn antigravity_pty_transcript_sync_is_idempotent_and_clears_failed_status() {
    let (cfg, dir) = temp_config("agy-pty-sync");
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state.clone());

    let (st, created) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "title": "Agy PTY Sync",
            "workspace": dir.to_string_lossy(),
            "harness_override": "antigravity-native",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = created["id"].as_str().unwrap().to_string();

    state
        .conversations()
        .append_items(
            &sid,
            &[
                rh_db::NewConversationItem {
                    item_type: "message".to_string(),
                    status: Some("completed".to_string()),
                    response_id: "hist-u".to_string(),
                    data: json!({
                        "type": "message",
                        "role": "user",
                        "content": [
                            { "type": "input_image", "file_id": "img1", "filename": "shot.png" },
                            { "type": "input_text", "text": "Historical prompt" }
                        ],
                    }),
                    created_by: Some("local".to_string()),
                    stable_id: None,
                    replaces_pending_id: None,
                },
                rh_db::NewConversationItem {
                    item_type: "message".to_string(),
                    status: Some("completed".to_string()),
                    response_id: "hist-a".to_string(),
                    data: json!({
                        "type": "message",
                        "role": "assistant",
                        "content": [{ "type": "output_text", "text": "Historical reply" }],
                    }),
                    created_by: Some("runner".to_string()),
                    stable_id: None,
                    replaces_pending_id: None,
                },
            ],
        )
        .unwrap();
    state.metadata().set_live_status(&sid, "failed").unwrap();

    let transcript_path = dir.join("transcript_full.jsonl");
    let lines = [
        json!({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-05T14:58:00Z",
            "content": "<USER_REQUEST>\nHistorical prompt\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nt=1\n</ADDITIONAL_METADATA>"
        }),
        json!({
            "step_index": 1,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-05T14:58:05Z",
            "model": "gemini-4-neon-high",
            "content": "Historical reply"
        }),
        json!({
            "step_index": 2,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-05T15:00:00Z",
            "content": "<USER_REQUEST>\nspawn child worker\n</USER_REQUEST>"
        }),
        json!({
            "step_index": 3,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-05T15:00:02Z",
            "model": "gemini-4-neon-high",
            "content": "",
            "tool_calls": [{ "name": "call_mcp_tool", "args": { "ToolName": "sys_session_create" } }]
        }),
        json!({
            "step_index": 4,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-05T15:00:08Z",
            "model": "gemini-4-neon-high",
            "content": "Spawned Hydrogen High child worker."
        }),
        json!({
            "step_index": 2,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-05T15:01:00Z",
            "content": "<USER_REQUEST>\nfollow-up after collision\n</USER_REQUEST>"
        }),
        json!({
            "step_index": 5,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-05T15:01:05Z",
            "model": "gemini-4-neon-high",
            "content": "Follow-up reply."
        }),
    ];
    let body = lines
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&transcript_path, format!("{body}\n")).unwrap();

    let first = rh_server::live_runner::sync_antigravity_transcript_once(
        &state,
        &sid,
        "conv-ext-1",
        &transcript_path,
        true,
    )
    .await;
    assert_eq!(first.appended_items, 4);
    assert_eq!(first.latest_status.as_deref(), Some("idle"));
    assert_eq!(first.reported_model.as_deref(), Some("gemini-4-neon-high"));

    let second = rh_server::live_runner::sync_antigravity_transcript_once(
        &state,
        &sid,
        "conv-ext-1",
        &transcript_path,
        true,
    )
    .await;
    assert_eq!(second.appended_items, 0);

    let (_, session) = json_req(&app, "GET", &format!("/v1/sessions/{sid}"), None).await;
    assert_eq!(session["status"], "idle");
    assert_eq!(session["reported_model"], "gemini-4-neon-high");
    let items = session["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        6,
        "expected 2 historical + 4 new items (no unpaired function_calls): {items:?}"
    );
    assert!(
        items.iter().all(|it| it["type"] == "message"),
        "expected no unpaired function_call spam: {items:?}"
    );
    assert_eq!(items[2]["role"], "user");
    assert_eq!(items[2]["content"][0]["text"], "spawn child worker");
    assert_eq!(items[3]["role"], "assistant");
    assert_eq!(
        items[3]["content"][0]["text"],
        "Spawned Hydrogen High child worker."
    );
    assert_eq!(items[4]["role"], "user");
    assert_eq!(items[4]["content"][0]["text"], "follow-up after collision");
    assert_eq!(items[5]["role"], "assistant");
    assert_eq!(items[5]["content"][0]["text"], "Follow-up reply.");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn chatpage_sse_emits_session_input_consumed_and_valid_snapshot_fields() {
    let (cfg, dir) = temp_config("chatpage-sse-contract");
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    state.live_runner.set_executable_override(
        "antigravity-native",
        dir.join("missing-agy").to_string_lossy().into_owned(),
    );
    let app = build_router(state.clone());

    let (_, agents) = json_req(&app, "GET", "/v1/agents", None).await;
    let agy_id = agents["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "antigravity-native-ui")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, created) = json_req(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "title": "ChatPage SSE Contract",
            "agent_id": agy_id,
            "model_override": "gemini-4-hydrogen-high",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = created["id"].as_str().unwrap().to_string();

    // Subscribe to the live SSE channel before posting / syncing items.
    let tx = state.get_or_create_stream(&sid).await;
    let mut rx = tx.subscribe();

    // 1. User message posted with string content normalizes to input_text[] and emits session.input.consumed.
    let (st, posted) = json_req(
        &app,
        "POST",
        &format!("/v1/sessions/{sid}/events"),
        Some(json!({
            "type": "message",
            "data": { "role": "user", "content": "hello from chat" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let post_item_id = posted["item_id"].as_str().unwrap().to_string();

    let frame = rx.recv().await.unwrap();
    assert_eq!(frame.event_name.as_deref(), Some("session.input.consumed"));
    assert_eq!(frame.payload["type"], "session.input.consumed");
    assert_eq!(frame.payload["data"]["item_id"], post_item_id);
    assert_eq!(frame.payload["data"]["type"], "message");
    assert_eq!(frame.payload["data"]["data"]["role"], "user");
    assert_eq!(
        frame.payload["data"]["data"]["content"][0]["type"],
        "input_text"
    );
    assert_eq!(
        frame.payload["data"]["data"]["content"][0]["text"],
        "hello from chat"
    );

    // 2. Terminal-typed Antigravity USER_INPUT + PLANNER_RESPONSE emits:
    //    session.model, session.input.consumed (for user), response.output_item.done (for assistant).
    let transcript_path = dir.join("transcript_full.jsonl");
    let lines = [
        json!({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-06T16:00:00Z",
            "content": "<USER_REQUEST>\ntyped in terminal\n</USER_REQUEST>"
        }),
        json!({
            "step_index": 1,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-06T16:00:05Z",
            "model": "gemini-4-hydrogen-high",
            "content": "Reply from terminal."
        }),
    ];
    let body = lines
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&transcript_path, format!("{body}\n")).unwrap();

    // Wait briefly in case the live turn spawned on POST finished or isn't running.
    for _ in 0..20 {
        if !state.live_runner.is_running(&sid).await {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    while rx.try_recv().is_ok() {}

    let sync_res = rh_server::live_runner::sync_antigravity_transcript_once(
        &state,
        &sid,
        "conv-ext-sse",
        &transcript_path,
        true,
    )
    .await;
    assert_eq!(sync_res.appended_items, 2);

    let mut frames = Vec::new();
    while let Ok(f) = rx.try_recv() {
        frames.push(f);
    }
    assert!(
        frames.iter().any(|f| {
            f.event_name.as_deref() == Some("session.model")
                && f.payload["model"] == "gemini-4-hydrogen-high"
        }),
        "expected session.model SSE frame, got: {frames:?}"
    );
    let user_idx = frames
        .iter()
        .position(|f| {
            f.event_name.as_deref() == Some("session.input.consumed")
                && f.payload["data"]["data"]["role"] == "user"
                && f.payload["data"]["data"]["content"][0]["text"] == "typed in terminal"
        })
        .expect("expected session.input.consumed SSE frame for terminal user query");
    let asst_idx = frames
        .iter()
        .position(|f| {
            f.event_name.as_deref() == Some("response.output_item.done")
                && f.payload["item"]["role"] == "assistant"
                && f.payload["item"]["content"][0]["text"] == "Reply from terminal."
        })
        .expect("expected response.output_item.done SSE frame for assistant reply");
    assert!(
        user_idx < asst_idx,
        "terminal user query must arrive on SSE before assistant reply"
    );

    // 3. Snapshot returns llm_model, harness, and pending_inputs.content as MessageContentBlock[].
    state
        .pending_inputs
        .write()
        .await
        .entry(rh_db::normalize_uuid(&sid))
        .or_default()
        .push(rh_server::state::PendingInputEntry {
            pending_id: "pending_test_1".to_string(),
            content: json!({
                "type": "message",
                "role": "user",
                "content": [{ "type": "input_text", "text": "queued follow-up" }]
            }),
            created_by: Some("local".to_string()),
            created_at: 1_700_000_000,
        });

    let (_, session) = json_req(&app, "GET", &format!("/v1/sessions/{sid}"), None).await;
    assert_eq!(session["llm_model"], "gemini-4-hydrogen-high");
    assert_eq!(session["harness"], "antigravity-native");
    let pending = session["pending_inputs"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["pending_id"], "pending_test_1");
    assert!(
        pending[0]["content"].is_array(),
        "pending_inputs.content must be MessageContentBlock[], got: {:?}",
        pending[0]["content"]
    );
    assert_eq!(pending[0]["content"][0]["type"], "input_text");
    assert_eq!(pending[0]["content"][0]["text"], "queued follow-up");

    let _ = std::fs::remove_dir_all(&dir);
}

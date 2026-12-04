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
    assert!(ext_list.get("extensions").is_some());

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
        Some(json!({"name": "Alpha", "config": {"visibility": "private"}})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pid = proj["id"].as_str().unwrap().to_string();

    let (st, list_proj) = json_req(&app, "GET", "/v1/projects", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_proj["data"].as_array().unwrap().len(), 1);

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
    let static_dir = std::path::PathBuf::from("../../../omnigent/server/static/web-ui");
    let has_built_spa = static_dir.join("index.html").is_file();
    assert!(
        has_built_spa,
        "expected built SPA at {}",
        static_dir.display()
    );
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
    assert!(html.to_ascii_lowercase().contains("<!doctype html"));

    let _ = std::fs::remove_dir_all(&dir);
}

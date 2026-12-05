//! Omnigent-compatible stdio MCP server exposing parent/child delegation tools (`sys_*`).

use std::io::{self, BufRead, BufReader, Write};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{Value as JsonValue, json};
use tokio::sync::mpsc;

const DEFAULT_WAIT_SECS: u64 = 180;

/// Run the JSON-RPC 2.0 stdio MCP server forwarding tool calls to `server_url`.
pub async fn run_mcp_serve(server_url: &str, session_id: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let (tx, mut rx) = mpsc::unbounded_channel::<(JsonValue, bool)>();

    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        while let Ok(Some((msg, framed))) = read_stdio_message(&mut reader) {
            if tx.send((msg, framed)).is_err() {
                break;
            }
        }
    });

    let stdout = io::stdout();
    while let Some((msg, framed)) = rx.recv().await {
        if let Some(resp) = handle_rpc_request(&client, server_url, session_id, &msg).await {
            let mut out = stdout.lock();
            write_stdio_message(&mut out, &resp, framed)?;
        }
    }
    Ok(())
}

fn read_stdio_message<R: BufRead>(reader: &mut R) -> io::Result<Option<(JsonValue, bool)>> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') {
            return match serde_json::from_str::<JsonValue>(trimmed) {
                Ok(v) => Ok(Some((v, false))),
                Err(_) => continue,
            };
        }

        // Content-Length LSP/MCP header framing.
        let mut content_length: Option<usize> = None;
        let mut header_line = trimmed.to_string();
        loop {
            if let Some((k, v)) = header_line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_length = v.trim().parse::<usize>().ok();
            }
            line.clear();
            let hn = reader.read_line(&mut line)?;
            if hn == 0 {
                return Ok(None);
            }
            let next_trim = line.trim();
            if next_trim.is_empty() {
                break;
            }
            header_line = next_trim.to_string();
        }
        let Some(len) = content_length else {
            continue;
        };
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        if let Ok(v) = serde_json::from_slice::<JsonValue>(&buf) {
            return Ok(Some((v, true)));
        }
    }
}

fn write_stdio_message<W: Write>(writer: &mut W, msg: &JsonValue, framed: bool) -> io::Result<()> {
    let serialized = serde_json::to_string(msg).unwrap_or_else(|_| "{}".to_string());
    if framed {
        write!(
            writer,
            "Content-Length: {}\r\n\r\n{}",
            serialized.len(),
            serialized
        )?;
    } else {
        writeln!(writer, "{serialized}")?;
    }
    writer.flush()
}

/// Handle a single JSON-RPC 2.0 MCP message and return an optional response.
pub async fn handle_rpc_request(
    client: &reqwest::Client,
    server_url: &str,
    session_id: &str,
    req: &JsonValue,
) -> Option<JsonValue> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }

    let result = match method {
        "initialize" => {
            let proto = params
                .get("protocolVersion")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("2024-11-05");
            Ok(json!({
                "protocolVersion": proto,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "omnigent-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => {
            let name = params.get("name").and_then(JsonValue::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            Ok(dispatch_tool_call(client, server_url, session_id, name, &args).await)
        }
        other => Err((-32601, format!("method not found: {other}"))),
    };

    match result {
        Ok(res) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": res,
        })),
        Err((code, msg)) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": msg },
        })),
    }
}

fn mcp_tool_definitions() -> Vec<JsonValue> {
    vec![
        json!({
            "name": "sys_agent_list",
            "description": "List available agents and any configured sub-agent profiles in the current session bundle.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "sys_session_create",
            "description": "Create a child worker session under this parent session and optionally send an initial message.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "agent": { "type": "string" },
                    "agent_id": { "type": "string" },
                    "sub_agent_name": { "type": "string" },
                    "harness": { "type": "string" },
                    "harness_override": { "type": "string" },
                    "model": { "type": "string" },
                    "model_override": { "type": "string" },
                    "reasoning_effort": { "type": "string" },
                    "workspace": { "type": "string" },
                    "permission_mode": { "type": "string" },
                    "message": { "type": "string" },
                    "prompt": { "type": "string" },
                    "wait": { "type": "boolean" },
                    "timeout_secs": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "sys_session_send",
            "description": "Send a message to an existing session_id, or create/resume a named worker child session by (agent/sub_agent_name + title).",
            "inputSchema": {
                "type": "object",
                "required": ["message"],
                "properties": {
                    "session_id": { "type": "string" },
                    "agent": { "type": "string" },
                    "sub_agent_name": { "type": "string" },
                    "title": { "type": "string" },
                    "model": { "type": "string" },
                    "args": { "type": "object" },
                    "message": { "type": "string" },
                    "wait": { "type": "boolean" },
                    "timeout_secs": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "sys_read_inbox",
            "description": "Collect latest child worker statuses and assistant responses under the current parent session.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "sys_session_list",
            "description": "List sessions on the server, optionally restricted to children of the current session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer" },
                    "children_only": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "sys_session_get_info",
            "description": "Get current status, harness, model, reported_model, workspace, and external_session_id for a session.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id"],
                "properties": { "session_id": { "type": "string" } }
            }
        }),
        json!({
            "name": "sys_session_get_history",
            "description": "Fetch recorded messages and tool calls for a session.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "sys_session_close",
            "description": "Stop an active session and clear its pending queue.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id"],
                "properties": { "session_id": { "type": "string" } }
            }
        }),
        json!({
            "name": "sys_list_models",
            "description": "List available harnesses, capabilities, and supported model IDs (e.g. gemini-4-hydrogen-high) on the Rust Harness server.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "harness": { "type": "string" }
                }
            }
        }),
    ]
}

async fn dispatch_tool_call(
    client: &reqwest::Client,
    server_url: &str,
    parent_session_id: &str,
    name: &str,
    args: &JsonValue,
) -> JsonValue {
    let base = server_url.trim_end_matches('/');
    let res = match name {
        "sys_agent_list" => tool_agent_list(client, base, parent_session_id).await,
        "sys_session_create" => tool_session_create(client, base, parent_session_id, args).await,
        "sys_session_send" => tool_session_send(client, base, parent_session_id, args).await,
        "sys_read_inbox" => tool_read_inbox(client, base, parent_session_id).await,
        "sys_session_list" => tool_session_list(client, base, parent_session_id, args).await,
        "sys_session_get_info" => tool_session_get_info(client, base, args).await,
        "sys_session_get_history" => tool_session_get_history(client, base, args).await,
        "sys_session_close" => tool_session_close(client, base, args).await,
        "sys_list_models" => tool_list_models(client, base, args).await,
        other => Err(format!("unknown MCP tool {other:?}")),
    };
    match res {
        Ok(payload) => json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()),
            }],
            "isError": false,
        }),
        Err(err) => json!({
            "content": [{ "type": "text", "text": err }],
            "isError": true,
        }),
    }
}

async fn tool_agent_list(
    client: &reqwest::Client,
    base: &str,
    parent_session_id: &str,
) -> Result<JsonValue, String> {
    let agents: JsonValue = client
        .get(format!("{base}/v1/agents"))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    let session_agent: Option<JsonValue> = match client
        .get(format!("{base}/v1/sessions/{parent_session_id}/agent"))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r.json().await.ok(),
        _ => None,
    };
    Ok(json!({
        "agents": agents.get("data").cloned().unwrap_or(agents),
        "session_sub_agents": session_agent
            .as_ref()
            .and_then(|s| s.get("config").and_then(|c| c.get("sub_agents")))
            .cloned()
            .unwrap_or_else(|| json!({})),
    }))
}

async fn tool_session_create(
    client: &reqwest::Client,
    base: &str,
    parent_session_id: &str,
    args: &JsonValue,
) -> Result<JsonValue, String> {
    let parent_info: Option<JsonValue> = client
        .get(format!("{base}/v1/sessions/{parent_session_id}"))
        .send()
        .await
        .ok()
        .and_then(|_| None);
    let mut workspace = args
        .get("workspace")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    if workspace.is_none()
        && let Ok(resp) = client
            .get(format!("{base}/v1/sessions/{parent_session_id}"))
            .send()
            .await
        && resp.status().is_success()
        && let Ok(val) = resp.json::<JsonValue>().await
    {
        workspace = val
            .get("workspace")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
    }
    let _ = parent_info;

    let mut body = serde_json::Map::new();
    body.insert(
        "parent_conversation_id".to_string(),
        json!(parent_session_id),
    );
    if let Some(title) = args.get("title").and_then(JsonValue::as_str) {
        body.insert("title".to_string(), json!(title));
    }
    if let Some(raw_agent) = args
        .get("agent_id")
        .or_else(|| args.get("agent"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let mut resolved_id = raw_agent.to_string();
        if let Ok(resp) = client.get(format!("{base}/v1/agents")).send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<JsonValue>().await
            && let Some(arr) = val.get("data").and_then(JsonValue::as_array)
            && let Some(found) = arr.iter().find(|a| {
                a.get("id").and_then(JsonValue::as_str) == Some(raw_agent)
                    || a.get("name")
                        .and_then(JsonValue::as_str)
                        .is_some_and(|n| n.eq_ignore_ascii_case(raw_agent))
            })
            && let Some(id_str) = found.get("id").and_then(JsonValue::as_str)
        {
            resolved_id = id_str.to_string();
        }
        body.insert("agent_id".to_string(), json!(resolved_id));
    }
    if let Some(sub) = args.get("sub_agent_name").and_then(JsonValue::as_str) {
        body.insert("sub_agent_name".to_string(), json!(sub));
    }
    if let Some(h) = args
        .get("harness_override")
        .or_else(|| args.get("harness"))
        .and_then(JsonValue::as_str)
    {
        body.insert("harness_override".to_string(), json!(h));
    }
    if let Some(m) = args
        .get("model_override")
        .or_else(|| args.get("model"))
        .and_then(JsonValue::as_str)
    {
        body.insert("model_override".to_string(), json!(m));
    }
    if let Some(eff) = args.get("reasoning_effort").and_then(JsonValue::as_str) {
        body.insert("reasoning_effort".to_string(), json!(eff));
    }
    if let Some(ws) = workspace {
        body.insert("workspace".to_string(), json!(ws));
    }
    if let Some(pm) = args.get("permission_mode").and_then(JsonValue::as_str) {
        body.insert("labels".to_string(), json!({ "permission_mode": pm }));
    }

    let resp = client
        .post(format!("{base}/v1/sessions"))
        .json(&JsonValue::Object(body))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let created: JsonValue = resp.json().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("create session failed ({status}): {created}"));
    }

    let child_id = created
        .get("id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "created session missing id".to_string())?
        .to_string();

    if let Some(prompt) = args
        .get("message")
        .or_else(|| args.get("prompt"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let wait = args
            .get("wait")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(JsonValue::as_u64)
            .unwrap_or(DEFAULT_WAIT_SECS);
        return send_and_optionally_wait(client, base, &child_id, prompt, wait, timeout_secs).await;
    }

    Ok(created)
}

async fn tool_session_send(
    client: &reqwest::Client,
    base: &str,
    parent_session_id: &str,
    args: &JsonValue,
) -> Result<JsonValue, String> {
    let prompt = args
        .get("message")
        .or_else(|| args.get("prompt"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing required 'message'".to_string())?;
    let wait = args
        .get("wait")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(JsonValue::as_u64)
        .unwrap_or(DEFAULT_WAIT_SECS);

    let target_id = if let Some(sid) = args.get("session_id").and_then(JsonValue::as_str) {
        sid.to_string()
    } else {
        resolve_or_create_named_child(client, base, parent_session_id, args).await?
    };

    send_and_optionally_wait(client, base, &target_id, prompt, wait, timeout_secs).await
}

async fn resolve_or_create_named_child(
    client: &reqwest::Client,
    base: &str,
    parent_session_id: &str,
    args: &JsonValue,
) -> Result<String, String> {
    let agent = args
        .get("sub_agent_name")
        .or_else(|| args.get("agent"))
        .or_else(|| args.get("worker"))
        .and_then(JsonValue::as_str);
    let title = args.get("title").and_then(JsonValue::as_str);
    if agent.is_none() && title.is_none() {
        return Err("missing required 'session_id' (or 'agent'/'title')".to_string());
    }

    if let Ok(r) = client
        .get(format!(
            "{base}/v1/sessions/{parent_session_id}/child_sessions"
        ))
        .send()
        .await
        && r.status().is_success()
        && let Ok(val) = r.json::<JsonValue>().await
        && let Some(children) = val.get("data").and_then(JsonValue::as_array)
    {
        for child in children {
            let title_match =
                title.is_none_or(|t| child.get("title").and_then(JsonValue::as_str) == Some(t));
            if title_match && let Some(cid) = child.get("id").and_then(JsonValue::as_str) {
                return Ok(cid.to_string());
            }
        }
    }

    let mut create_args = serde_json::Map::new();
    if let Some(a) = agent {
        create_args.insert("sub_agent_name".to_string(), json!(a));
    }
    if let Some(t) = title {
        create_args.insert("title".to_string(), json!(t));
    }
    let nested = args.get("args").and_then(JsonValue::as_object);
    if let Some(m) = nested
        .and_then(|o| o.get("model"))
        .or_else(|| args.get("model"))
        .or_else(|| args.get("model_override"))
        .and_then(JsonValue::as_str)
    {
        create_args.insert("model_override".to_string(), json!(m));
    }
    if let Some(h) = nested
        .and_then(|o| o.get("harness"))
        .or_else(|| args.get("harness"))
        .or_else(|| args.get("harness_override"))
        .and_then(JsonValue::as_str)
    {
        create_args.insert("harness_override".to_string(), json!(h));
    }
    create_args.insert("wait".to_string(), json!(false));
    let created = tool_session_create(
        client,
        base,
        parent_session_id,
        &JsonValue::Object(create_args),
    )
    .await?;
    created
        .get("id")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .ok_or_else(|| "created child session missing id".to_string())
}

async fn tool_read_inbox(
    client: &reqwest::Client,
    base: &str,
    parent_session_id: &str,
) -> Result<JsonValue, String> {
    let val: JsonValue = client
        .get(format!(
            "{base}/v1/sessions/{parent_session_id}/child_sessions"
        ))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    let children = val
        .get("data")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let mut results = Vec::new();
    for child in children {
        let Some(cid) = child.get("id").and_then(JsonValue::as_str) else {
            continue;
        };
        if let Ok(r) = client.get(format!("{base}/v1/sessions/{cid}")).send().await
            && r.status().is_success()
            && let Ok(full) = r.json::<JsonValue>().await
        {
            let last_reply = full
                .get("items")
                .and_then(JsonValue::as_array)
                .and_then(|arr| {
                    arr.iter()
                        .rev()
                        .find(|it| it["type"] == "message" && it["role"] == "assistant")
                        .and_then(|it| it["content"][0]["text"].as_str())
                        .map(str::to_string)
                });
            results.push(json!({
                "session_id": cid,
                "title": full.get("title"),
                "status": full.get("status"),
                "harness_override": full.get("harness_override"),
                "model_override": full.get("model_override"),
                "reported_model": full.get("reported_model"),
                "reply": last_reply,
            }));
        }
    }
    Ok(json!({ "results": results }))
}

async fn send_and_optionally_wait(
    client: &reqwest::Client,
    base: &str,
    target_id: &str,
    prompt: &str,
    wait: bool,
    timeout_secs: u64,
) -> Result<JsonValue, String> {
    let before: JsonValue = client
        .get(format!("{base}/v1/sessions/{target_id}"))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    let before_count = before
        .get("items")
        .and_then(JsonValue::as_array)
        .map(|a| a.len())
        .unwrap_or(0);

    let send_resp = client
        .post(format!("{base}/v1/sessions/{target_id}/events"))
        .json(&json!({
            "type": "message",
            "data": {
                "role": "user",
                "content": [{ "type": "input_text", "text": prompt }],
            }
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let st = send_resp.status();
    let ack: JsonValue = send_resp.json().await.map_err(|e| e.to_string())?;
    if !st.is_success() {
        return Err(format!("send message failed ({st}): {ack}"));
    }
    if !wait {
        return Ok(json!({ "session_id": target_id, "ack": ack }));
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut latest = before;
    while Instant::now() < deadline {
        if let Ok(r) = client
            .get(format!("{base}/v1/sessions/{target_id}"))
            .send()
            .await
            && r.status().is_success()
            && let Ok(val) = r.json::<JsonValue>().await
        {
            let status_str = val.get("status").and_then(JsonValue::as_str).unwrap_or("");
            let items = val.get("items").and_then(JsonValue::as_array);
            let new_assistant = items.is_some_and(|arr| {
                arr.len() > before_count
                    && arr[before_count..]
                        .iter()
                        .any(|it| it["type"] == "message" && it["role"] == "assistant")
            });
            let done = status_str == "failed" || (status_str != "running" && new_assistant);
            latest = val;
            if done {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    let reply_text = latest
        .get("items")
        .and_then(JsonValue::as_array)
        .and_then(|arr| {
            arr.iter()
                .rev()
                .find(|it| it["type"] == "message" && it["role"] == "assistant")
                .and_then(|it| {
                    it.get("content")
                        .and_then(JsonValue::as_array)
                        .and_then(|c| c.first())
                        .and_then(|b| b.get("text"))
                        .and_then(JsonValue::as_str)
                })
        })
        .map(str::to_string);

    Ok(json!({
        "session_id": target_id,
        "status": latest.get("status"),
        "harness_override": latest.get("harness_override"),
        "model_override": latest.get("model_override"),
        "reported_model": latest.get("reported_model"),
        "external_session_id": latest.get("external_session_id"),
        "reply": reply_text,
    }))
}

async fn tool_session_list(
    client: &reqwest::Client,
    base: &str,
    parent_session_id: &str,
    args: &JsonValue,
) -> Result<JsonValue, String> {
    let limit = args.get("limit").and_then(JsonValue::as_u64).unwrap_or(20);
    let children_only = args
        .get("children_only")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let url = if children_only {
        format!("{base}/v1/sessions/{parent_session_id}/child_sessions")
    } else {
        format!("{base}/v1/sessions?limit={limit}")
    };
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    resp.json().await.map_err(|e| e.to_string())
}

async fn tool_session_get_info(
    client: &reqwest::Client,
    base: &str,
    args: &JsonValue,
) -> Result<JsonValue, String> {
    let sid = args
        .get("session_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing required 'session_id'".to_string())?;
    let val: JsonValue = client
        .get(format!("{base}/v1/sessions/{sid}"))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "id": val.get("id"),
        "title": val.get("title"),
        "status": val.get("status"),
        "agent_id": val.get("agent_id"),
        "workspace": val.get("workspace"),
        "harness_override": val.get("harness_override"),
        "model_override": val.get("model_override"),
        "reasoning_effort": val.get("reasoning_effort"),
        "reported_model": val.get("reported_model"),
        "external_session_id": val.get("external_session_id"),
        "item_count": val.get("items").and_then(JsonValue::as_array).map(|a| a.len()).unwrap_or(0),
    }))
}

async fn tool_session_get_history(
    client: &reqwest::Client,
    base: &str,
    args: &JsonValue,
) -> Result<JsonValue, String> {
    let sid = args
        .get("session_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing required 'session_id'".to_string())?;
    let limit = args.get("limit").and_then(JsonValue::as_u64).unwrap_or(50);
    let resp = client
        .get(format!(
            "{base}/v1/sessions/{sid}/items?limit={limit}&order=asc"
        ))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    resp.json().await.map_err(|e| e.to_string())
}

async fn tool_session_close(
    client: &reqwest::Client,
    base: &str,
    args: &JsonValue,
) -> Result<JsonValue, String> {
    let sid = args
        .get("session_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing required 'session_id'".to_string())?;
    let resp = client
        .post(format!("{base}/v1/sessions/{sid}/events"))
        .json(&json!({ "type": "stop_session", "data": {} }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    resp.json().await.map_err(|e| e.to_string())
}

async fn tool_list_models(
    client: &reqwest::Client,
    base: &str,
    args: &JsonValue,
) -> Result<JsonValue, String> {
    if let Some(h) = args
        .get("harness")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let resp = client
            .get(format!("{base}/v1/hosts/local/harnesses/{h}/model-options"))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        return resp.json().await.map_err(|e| e.to_string());
    }
    let resp = client
        .get(format!("{base}/v1/harnesses"))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let mut harnesses_val: JsonValue = resp.json().await.map_err(|e| e.to_string())?;
    let mut models_by_harness = serde_json::Map::new();
    for h in [
        "antigravity-native",
        "codex-native",
        "opencode-native",
        "claude-native",
        "acp:github-copilot-cli",
    ] {
        if let Ok(r) = client
            .get(format!("{base}/v1/hosts/local/harnesses/{h}/model-options"))
            .send()
            .await
            && r.status().is_success()
            && let Ok(v) = r.json::<JsonValue>().await
            && let Some(models) = v.get("models")
        {
            models_by_harness.insert(h.to_string(), models.clone());
        }
    }
    if let Some(obj) = harnesses_val.as_object_mut() {
        obj.insert(
            "models_by_harness".to_string(),
            JsonValue::Object(models_by_harness),
        );
    }
    Ok(harnesses_val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rh_server::{AppState, ServerConfig, serve_on_listener};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn mcp_serve_handles_handshake_tools_and_child_session_lifecycle() {
        let dir = std::env::temp_dir().join(format!("rh-mcp-test-{}", rh_db::generate_uuid_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            database_uri: Some(format!("sqlite:///{}/chat.db", dir.display())),
            artifact_dir: Some(dir.join("artifacts")),
            config_home: Some(dir.join("config")),
            data_dir: Some(dir.join("data")),
            ..Default::default()
        };
        let state = Arc::new(AppState::from_config(cfg).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let srv_state = state.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_on_listener(listener, srv_state).await;
        });

        let client = reqwest::Client::new();
        let parent: JsonValue = client
            .post(format!("{base}/v1/sessions"))
            .json(&json!({ "title": "Supervisor", "workspace": dir.to_string_lossy() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let parent_id = parent["id"].as_str().unwrap().to_string();

        // 1. Handshake & notification suppression (default + client-negotiated protocolVersion)
        let init = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
        )
        .await
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "omnigent-mcp");
        assert_eq!(init["result"]["protocolVersion"], "2024-11-05");

        let init_negotiated = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26" }
            }),
        )
        .await
        .unwrap();
        assert_eq!(init_negotiated["result"]["protocolVersion"], "2025-03-26");

        let notif = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await;
        assert!(notif.is_none());

        // 2. tools/list contains all 8 sys_* tools
        let listed = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        )
        .await
        .unwrap();
        let tool_names: Vec<&str> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "sys_agent_list",
            "sys_session_create",
            "sys_session_send",
            "sys_session_list",
            "sys_session_get_info",
            "sys_session_get_history",
            "sys_session_close",
            "sys_list_models",
        ] {
            assert!(tool_names.contains(&expected), "missing {expected}");
        }

        // 3. Create child session via sys_session_create
        let created_call = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "sys_session_create",
                    "arguments": { "title": "Child Worker" }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(created_call["result"]["isError"], false);
        let child_payload: JsonValue = serde_json::from_str(
            created_call["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let child_id = child_payload["id"].as_str().unwrap().to_string();
        assert_eq!(child_payload["parent_conversation_id"], parent_id);

        // 4. Send message with wait=false + fetch info + close
        let send_call = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "sys_session_send",
                    "arguments": {
                        "session_id": child_id,
                        "message": "check workspace",
                        "wait": false
                    }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(send_call["result"]["isError"], false);

        let info_call = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "sys_session_get_info",
                    "arguments": { "session_id": child_id }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(info_call["result"]["isError"], false);
        let info_payload: JsonValue =
            serde_json::from_str(info_call["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(info_payload["item_count"], 1);

        let close_call = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "sys_session_close",
                    "arguments": { "session_id": child_id }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(close_call["result"]["isError"], false);

        // 5. sys_list_models returns model options including gemini-4-hydrogen-high
        let agy_models_call = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "sys_list_models",
                    "arguments": { "harness": "antigravity-native" }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(agy_models_call["result"]["isError"], false);
        let agy_models_payload: JsonValue = serde_json::from_str(
            agy_models_call["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert!(
            agy_models_payload["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == "gemini-4-hydrogen-high")
        );

        let all_models_call = handle_rpc_request(
            &client,
            &base,
            &parent_id,
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "sys_list_models",
                    "arguments": {}
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(all_models_call["result"]["isError"], false);
        let all_models_payload: JsonValue = serde_json::from_str(
            all_models_call["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert!(
            all_models_payload["models_by_harness"]["antigravity-native"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == "gemini-4-hydrogen-high")
        );

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

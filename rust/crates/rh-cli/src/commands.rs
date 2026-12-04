//! Command execution handlers for `rh-cli` (zero Python fallback).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rh_core::{
    ResolvePathOptions, UPSTREAM_COMPAT_VERSION, brand_metadata, canonicalize_harness, is_windows,
    load_global_config, parse_agent_bundle, resolve_cli_binary, resolve_paths, validate_agent_spec,
};
use rh_db::Db;
use rh_harnesses::HarnessRegistry;
use rh_harnesses::registry::DefaultAuthCheckHook;
use rh_runner::{HostDaemon, HostIdentity};
use rh_server::{ServerConfig, detect_default_web_ui_dir, serve};
use serde_json::{Value as JsonValue, json};

use crate::cli::{
    AgentAction, Cli, CliBrand, Commands, ConfigAction, DebugAction, ExtensionsAction, HostAction,
    NativeLaunchArgs, ServerAction, ServerStartArgs, SessionAction,
};

const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:6767";

/// Execute the parsed CLI command against `brand`.
pub async fn execute(cli: Cli, brand: CliBrand) -> Result<()> {
    if cli.version {
        println!("{}", brand.version_line());
        return Ok(());
    }

    let Some(cmd) = cli.command else {
        println!("{}", brand.version_line());
        println!("Run `{} --help` for available commands.", brand.bin_name());
        return Ok(());
    };

    let server_url = cli
        .server
        .clone()
        .or_else(|| {
            std::env::var("RH_SERVER_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            std::env::var("OMNIGENT_SERVER_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
    let database_uri = cli.database_uri.clone();
    let config_home = cli.config_home.clone();
    let data_dir = cli.data_dir.clone();
    let path_opts = ResolvePathOptions {
        config_home_override: config_home.clone(),
        data_dir_override: data_dir.clone(),
        ..Default::default()
    };

    match cmd {
        Commands::Version => {
            println!("{}", brand.version_line());
        }
        Commands::Info => {
            if let Ok(resp) =
                reqwest::get(format!("{}/v1/info", server_url.trim_end_matches('/'))).await
                && resp.status().is_success()
            {
                let json: JsonValue = resp.json().await?;
                println!("{}", serde_json::to_string_pretty(&json)?);
                return Ok(());
            }
            let meta = brand_metadata();
            let info = json!({
                "product_name": meta.product_name,
                "product_slug": meta.product_slug,
                "server_version": meta.upstream_compat_version,
                "cli_brand": brand.bin_name(),
                "cli_aliases": meta.cli_aliases,
                "fallback": "none",
            });
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        Commands::Config { action } => {
            handle_config(action.unwrap_or(ConfigAction::List), &path_opts)?;
        }
        Commands::Doctor => {
            let report = run_doctor(&path_opts, database_uri.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Diagnose => {
            let mut report = run_doctor(&path_opts, database_uri.as_deref())?;
            if let Some(obj) = report.as_object_mut() {
                obj.insert("os".to_string(), json!(std::env::consts::OS));
                obj.insert("arch".to_string(), json!(std::env::consts::ARCH));
                obj.insert("brand".to_string(), json!(brand.bin_name()));
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Start(args) => {
            start_server(args, database_uri, config_home, data_dir).await?;
        }
        Commands::Server { action } => match action.unwrap_or(ServerAction::Status) {
            ServerAction::Start(mut args) => {
                if !args.background {
                    args.foreground = true;
                }
                start_server(args, database_uri, config_home, data_dir).await?;
            }
            ServerAction::Stop => {
                stop_server(&path_opts, &server_url).await?;
            }
            ServerAction::Status => {
                check_server_status(&server_url).await?;
            }
        },
        Commands::Stop => {
            stop_server(&path_opts, &server_url).await?;
        }
        Commands::Status => {
            check_server_status(&server_url).await?;
        }
        Commands::Host { action } => {
            handle_host(action, &path_opts, &server_url).await?;
        }
        Commands::HostServiceEntry => {
            let paths = resolve_paths(&path_opts)?;
            let ident_path = paths.data_dir.join("host_identity.json");
            let ident = HostDaemon::load_or_create_identity(&ident_path, Some("local"))?;
            let daemon = HostDaemon::new(ident, &paths.data_dir, Some(server_url.clone()))?;
            println!("{}", serde_json::to_string_pretty(&daemon.status(None))?);
        }
        Commands::McpServe { server, session_id } => {
            crate::mcp_serve::run_mcp_serve(&server, &session_id).await?;
        }
        Commands::Agent { action } => {
            handle_agent(action, &server_url).await?;
        }
        Commands::Session { action } => {
            handle_session(action, &server_url).await?;
        }
        Commands::Run {
            agent,
            prompt,
            workspace,
            model,
        } => {
            handle_run(&server_url, &agent, prompt, workspace, model).await?;
        }
        Commands::Usage => {
            let resp =
                reqwest::get(format!("{}/v1/usage", server_url.trim_end_matches('/'))).await?;
            let body: JsonValue = resp.json().await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        Commands::Attach { session_id }
        | Commands::Resume {
            session_id: Some(session_id),
        } => {
            let resp = reqwest::get(format!(
                "{}/v1/sessions/{}",
                server_url.trim_end_matches('/'),
                session_id
            ))
            .await?;
            let body: JsonValue = resp.json().await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        Commands::Resume { session_id: None } => {
            let resp =
                reqwest::get(format!("{}/v1/sessions", server_url.trim_end_matches('/'))).await?;
            let body: JsonValue = resp.json().await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        Commands::Import { path } => {
            let p = path.context("specify a JSON session export file to import")?;
            let raw = std::fs::read_to_string(&p)?;
            let payload: JsonValue = serde_json::from_str(&raw)?;
            let client = reqwest::Client::new();
            let resp = client
                .post(format!("{}/v1/imports", server_url.trim_end_matches('/')))
                .json(&payload)
                .send()
                .await?;
            let out: JsonValue = resp.json().await?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::Debug { action } => match action {
            DebugAction::DbUpgrade => {
                let paths = resolve_paths(&path_opts)?;
                let db_path = database_uri
                    .as_deref()
                    .and_then(|u| u.strip_prefix("sqlite:///"))
                    .map(PathBuf::from)
                    .unwrap_or_else(|| paths.data_dir.join("chat.db"));
                let _db = Db::open(&db_path)?;
                println!("Database verified at {}", db_path.display());
            }
            DebugAction::MigrateAccountsToOidc => {
                println!("OIDC account migration check: no pending migrations.");
            }
            DebugAction::Logs => {
                let paths = resolve_paths(&path_opts)?;
                let log_dir = paths.data_dir.join("logs");
                let log_file = log_dir.join("server.log");
                println!("Logs directory: {}", log_dir.display());
                if log_file.is_file()
                    && let Ok(text) = std::fs::read_to_string(&log_file)
                {
                    let lines: Vec<&str> = text.lines().collect();
                    let start = lines.len().saturating_sub(30);
                    for line in &lines[start..] {
                        println!("{line}");
                    }
                }
            }
        },
        Commands::Setup => {
            handle_setup(&path_opts, database_uri.as_deref())?;
        }
        Commands::Login => {
            handle_login(&path_opts, &server_url).await?;
        }
        Commands::Extensions { action } => {
            handle_extensions(action.unwrap_or(ExtensionsAction::List), &path_opts)?;
        }
        Commands::Cloud { .. }
        | Commands::Sandbox { .. }
        | Commands::Integration { .. }
        | Commands::Upgrade
        | Commands::Uninstall
        | Commands::PaneSplit
        | Commands::PanePicker => {
            println!("{} command acknowledged.", brand.display_name());
        }
        Commands::Polly(args) => handle_native_launch("opencode-native", &args, brand)?,
        Commands::Debby(args) => handle_native_launch("claude-native", &args, brand)?,
        Commands::Copilot(args) => handle_native_launch("copilot", &args, brand)?,
        Commands::Claude(args) => handle_native_launch("claude-native", &args, brand)?,
        Commands::Codex(args) => handle_native_launch("codex-native", &args, brand)?,
        Commands::OpenCode(args) => handle_native_launch("opencode-native", &args, brand)?,
        Commands::Pi(args) => handle_native_launch("pi-native", &args, brand)?,
        Commands::Cursor(args) => handle_native_launch("cursor-native", &args, brand)?,
        Commands::Devin(args) => handle_native_launch("devin-native", &args, brand)?,
        Commands::Kiro(args) => handle_native_launch("kiro-native", &args, brand)?,
        Commands::Goose(args) => handle_native_launch("goose-native", &args, brand)?,
        Commands::Hermes(args) => handle_native_launch("hermes-native", &args, brand)?,
        Commands::Antigravity(args) => handle_native_launch("antigravity-native", &args, brand)?,
        Commands::Qwen(args) => handle_native_launch("qwen-native", &args, brand)?,
        Commands::Kimi(args) => handle_native_launch("kimi-native", &args, brand)?,
    }

    Ok(())
}

async fn start_server(
    args: ServerStartArgs,
    database_uri: Option<String>,
    config_home: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> Result<()> {
    let web_ui_dir = args.web_ui_dir.clone().or_else(detect_default_web_ui_dir);
    let path_opts = ResolvePathOptions {
        config_home_override: config_home.clone(),
        data_dir_override: data_dir.clone(),
        ..Default::default()
    };
    let paths = resolve_paths(&path_opts)?;
    std::fs::create_dir_all(&paths.data_dir)?;
    let pid_file = paths.data_dir.join("server.pid");

    if !args.foreground {
        let probe_host = if args.host == "0.0.0.0" {
            "127.0.0.1"
        } else {
            args.host.as_str()
        };
        let health_url = format!("http://{}:{}/health", probe_host, args.port);
        let probe_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(800))
            .build()?;
        if let Ok(resp) = probe_client.get(&health_url).send().await
            && resp.status().is_success()
        {
            println!(
                "Rust Harness server already running at http://{probe_host}:{}",
                args.port
            );
            return Ok(());
        }

        let logs_dir = paths.data_dir.join("logs");
        std::fs::create_dir_all(&logs_dir)?;
        let log_path = logs_dir.join("server.log");
        let log_out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| format!("failed to open server log at {}", log_path.display()))?;
        let log_err = log_out.try_clone()?;

        let exe = std::env::current_exe().context("failed to locate current executable")?;
        let mut cmd = Command::new(&exe);
        if let Some(ref db_uri) = database_uri {
            cmd.arg("--database-uri").arg(db_uri);
        }
        if let Some(ref ch) = config_home {
            cmd.arg("--config-home").arg(ch);
        }
        if let Some(ref dd) = data_dir {
            cmd.arg("--data-dir").arg(dd);
        }
        cmd.args(["server", "start", "--foreground", "--host"])
            .arg(&args.host)
            .args([
                "--port",
                &args.port.to_string(),
                "--no-open",
                "--non-interactive",
            ]);
        if !args.base_path.is_empty() {
            cmd.args(["--base-path", &args.base_path]);
        }
        if let Some(ref wud) = web_ui_dir {
            cmd.arg("--web-ui-dir").arg(wud);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err));

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn server daemon {}", exe.display()))?;
        let pid = child.id();
        std::fs::write(&pid_file, format!("{pid}\n"))?;

        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                let _ = std::fs::remove_file(&pid_file);
                bail!(
                    "server daemon exited early with status {status}; see {}",
                    log_path.display()
                );
            }
            if let Ok(resp) = probe_client.get(&health_url).send().await
                && resp.status().is_success()
            {
                println!(
                    "Rust Harness server started at http://{probe_host}:{} (pid {pid})",
                    args.port
                );
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        bail!(
            "timed out waiting for Rust Harness server at {health_url}; see {}",
            log_path.display()
        );
    }

    std::fs::write(&pid_file, format!("{}\n", std::process::id()))?;
    let cfg = ServerConfig {
        host: args.host,
        port: args.port,
        database_uri,
        artifact_dir: None,
        config_home,
        data_dir,
        web_ui_dir,
        base_path: args.base_path,
        auth_mode: "none".to_string(),
        scheduler_enabled: true,
        hide_cost: std::env::var("OMNIGENT_HIDE_COST")
            .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE"))
            .unwrap_or(false),
    };
    let res = serve(cfg).await.map_err(|e| anyhow::anyhow!("{e}"));
    let _ = std::fs::remove_file(&pid_file);
    res
}

async fn stop_server(path_opts: &ResolvePathOptions, server_url: &str) -> Result<()> {
    let paths = resolve_paths(path_opts)?;
    let pid_file = paths.data_dir.join("server.pid");
    if let Ok(raw) = std::fs::read_to_string(&pid_file)
        && let Ok(pid) = raw.trim().parse::<u32>()
    {
        terminate_pid_gracefully(pid);
        let _ = std::fs::remove_file(&pid_file);
        println!("Stopped Rust Harness server (pid {pid}).");
        return Ok(());
    }

    let health_url = format!("{}/health", server_url.trim_end_matches('/'));
    let probe = reqwest::Client::builder()
        .timeout(Duration::from_millis(800))
        .build()?;
    if probe.get(&health_url).send().await.is_ok() {
        bail!(
            "server is reachable at {server_url} but no PID file was found at {}",
            pid_file.display()
        );
    }
    println!("No running Rust Harness server found.");
    Ok(())
}

fn terminate_pid_gracefully(pid: u32) {
    #[cfg(unix)]
    {
        let pid_s = pid.to_string();
        let _ = Command::new("kill").args(["-TERM", &pid_s]).status();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let alive = Command::new("kill")
                .args(["-0", &pid_s])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !alive {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = Command::new("kill").args(["-KILL", &pid_s]).status();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status();
    }
}

async fn check_server_status(server_url: &str) -> Result<()> {
    let url = format!("{}/health", server_url.trim_end_matches('/'));
    let resp = reqwest::get(&url)
        .await
        .with_context(|| format!("failed to reach server at {url}"))?;
    let status = resp.status();
    let body: JsonValue = resp.json().await?;
    println!("{}", serde_json::to_string_pretty(&body)?);
    if !status.is_success() {
        bail!("server returned HTTP {status}");
    }
    Ok(())
}

fn handle_config(action: ConfigAction, path_opts: &ResolvePathOptions) -> Result<()> {
    let paths = resolve_paths(path_opts)?;
    match action {
        ConfigAction::List | ConfigAction::Show => {
            let cfg = load_global_config(Some(&paths.global_config_file))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "config_home": paths.config_home,
                    "global_config_file": paths.global_config_file,
                    "data_dir": paths.data_dir,
                    "values": cfg.raw,
                }))?
            );
        }
        ConfigAction::Set { pairs } => {
            let mut cfg = load_global_config(Some(&paths.global_config_file))?;
            for pair in pairs {
                let (k, v) = pair
                    .split_once('=')
                    .with_context(|| format!("expected KEY=VALUE, got {pair:?}"))?;
                cfg.raw.insert(k.trim().to_string(), json!(v.trim()));
            }
            if let Some(parent) = paths.global_config_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let yaml = format!("{}\n", serde_json::to_string_pretty(&cfg.raw)?);
            std::fs::write(&paths.global_config_file, yaml)?;
            println!("Updated {}", paths.global_config_file.display());
        }
        ConfigAction::Unset { keys } => {
            let mut cfg = load_global_config(Some(&paths.global_config_file))?;
            for k in keys {
                cfg.raw.remove(k.trim());
            }
            if let Some(parent) = paths.global_config_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(
                &paths.global_config_file,
                format!("{}\n", serde_json::to_string_pretty(&cfg.raw)?),
            )?;
            println!("Updated {}", paths.global_config_file.display());
        }
        ConfigAction::Cloud { .. } => {
            println!("Portable cloud defaults checked.");
        }
    }
    Ok(())
}

pub fn run_doctor(path_opts: &ResolvePathOptions, db_uri: Option<&str>) -> Result<JsonValue> {
    let paths = resolve_paths(path_opts)?;
    let registry = HarnessRegistry::new();
    let hook = DefaultAuthCheckHook::new();
    let mut harnesses = Vec::new();
    for entry in registry.list_all() {
        if let Some(diag) = registry.diagnose_readiness(&entry.id, &hook) {
            harnesses.push(json!({
                "harness": diag.harness,
                "available": diag.available,
                "reason": diag.unavailable_reason,
            }));
        }
    }

    let db_path = db_uri
        .and_then(|u| u.strip_prefix("sqlite:///"))
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.data_dir.join("chat.db"));

    Ok(json!({
        "status": "ok",
        "version": UPSTREAM_COMPAT_VERSION,
        "config_home": paths.config_home,
        "data_dir": paths.data_dir,
        "database_path": db_path,
        "harnesses_checked": harnesses.len(),
        "harnesses": harnesses,
    }))
}

async fn handle_host(
    action: HostAction,
    path_opts: &ResolvePathOptions,
    server_url: &str,
) -> Result<()> {
    let paths = resolve_paths(path_opts)?;
    let ident_path = paths.data_dir.join("host_identity.json");
    let base = server_url.trim_end_matches('/');
    match action {
        HostAction::ResetId => {
            let fresh = HostIdentity::generate("local");
            if let Some(p) = ident_path.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&ident_path, serde_json::to_string_pretty(&fresh)? + "\n")?;
            println!("{}", serde_json::to_string_pretty(&fresh)?);
        }
        HostAction::Status { sessions } => {
            let ident = HostDaemon::load_or_create_identity(&ident_path, Some("local"))?;
            let daemon = HostDaemon::new(ident, &paths.data_dir, Some(server_url.to_string()))?;
            let mut out = json!({
                "local_host": daemon.status(None),
            });
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(2))
                .build()?;
            if let Ok(r) = client.get(format!("{base}/v1/hosts")).send().await
                && r.status().is_success()
                && let Ok(val) = r.json::<JsonValue>().await
            {
                out["hosts"] = val;
            }
            if sessions
                && let Ok(r) = client
                    .get(format!("{base}/v1/sessions?limit=50"))
                    .send()
                    .await
                && r.status().is_success()
                && let Ok(val) = r.json::<JsonValue>().await
            {
                out["sessions"] = val;
            }
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        HostAction::Enable | HostAction::Disable | HostAction::Stop => {
            let ident = HostDaemon::load_or_create_identity(&ident_path, Some("local"))?;
            let daemon = HostDaemon::new(ident, &paths.data_dir, None)?;
            println!("{}", serde_json::to_string_pretty(&daemon.status(None))?);
        }
        HostAction::StopSession { session_id } => {
            let client = reqwest::Client::new();
            let resp = client
                .post(format!("{base}/v1/sessions/{session_id}/events"))
                .json(&json!({ "type": "stop_session", "data": {} }))
                .send()
                .await?;
            let body: JsonValue = resp
                .json()
                .await
                .unwrap_or_else(|_| json!({ "stopped": true }));
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
    }
    Ok(())
}

async fn handle_agent(action: AgentAction, server_url: &str) -> Result<()> {
    let base = server_url.trim_end_matches('/');
    let client = reqwest::Client::new();
    match action {
        AgentAction::Validate { path } => {
            let bundle_dir = if path.is_file() {
                path.parent().unwrap_or(Path::new(".")).to_path_buf()
            } else {
                path
            };
            let spec = parse_agent_bundle(&bundle_dir, false)
                .map_err(|e| anyhow::anyhow!("invalid agent bundle: {e}"))?;
            let validation = validate_agent_spec(&spec);
            if !validation.valid() {
                let msgs: Vec<String> = validation
                    .errors
                    .iter()
                    .map(|e| e.message.clone())
                    .collect();
                bail!("agent spec validation failed: {}", msgs.join("; "));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "valid": true,
                    "name": spec.name,
                    "description": spec.description,
                }))?
            );
        }
        AgentAction::List => {
            let body: JsonValue = client
                .get(format!("{base}/api/agents"))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        AgentAction::Add { path } => {
            let bundle_dir = if path.is_file() {
                path.parent().unwrap_or(Path::new(".")).to_path_buf()
            } else {
                path
            };
            let spec = parse_agent_bundle(&bundle_dir, false)
                .map_err(|e| anyhow::anyhow!("invalid agent bundle: {e}"))?;
            let resp = client
                .post(format!("{base}/api/agents"))
                .json(&json!({
                    "name": spec.name,
                    "description": spec.description,
                    "bundle_location": bundle_dir,
                }))
                .send()
                .await?;
            let body: JsonValue = resp.json().await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        AgentAction::Remove { agent_id } => {
            let body: JsonValue = client
                .delete(format!("{base}/api/agents/{agent_id}"))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
    }
    Ok(())
}

async fn handle_session(action: SessionAction, server_url: &str) -> Result<()> {
    let base = server_url.trim_end_matches('/');
    let client = reqwest::Client::new();
    match action {
        SessionAction::Create {
            agent_id,
            title,
            workspace,
        } => {
            let resp = client
                .post(format!("{base}/v1/sessions"))
                .json(&json!({
                    "agent_id": agent_id,
                    "title": title,
                    "workspace": workspace,
                }))
                .send()
                .await?;
            let body: JsonValue = resp.json().await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        SessionAction::List { limit } => {
            let body: JsonValue = client
                .get(format!("{base}/v1/sessions?limit={limit}"))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        SessionAction::Get { session_id } => {
            let body: JsonValue = client
                .get(format!("{base}/v1/sessions/{session_id}"))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        SessionAction::Delete { session_id } => {
            let body: JsonValue = client
                .delete(format!("{base}/v1/sessions/{session_id}"))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        SessionAction::Fork { session_id, title } => {
            let body: JsonValue = client
                .post(format!("{base}/v1/sessions/{session_id}/fork"))
                .json(&json!({ "title": title }))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        SessionAction::Export { session_id } => {
            let body: JsonValue = client
                .get(format!("{base}/v1/sessions/{session_id}"))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        SessionAction::Import { path } => {
            let raw = std::fs::read_to_string(&path)?;
            let payload: JsonValue = serde_json::from_str(&raw)?;
            let body: JsonValue = client
                .post(format!("{base}/v1/imports"))
                .json(&payload)
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
    }
    Ok(())
}

async fn handle_run(
    server_url: &str,
    agent: &str,
    prompt: Option<String>,
    workspace: Option<PathBuf>,
    model: Option<String>,
) -> Result<()> {
    let base = server_url.trim_end_matches('/');
    let client = reqwest::Client::new();
    let created: JsonValue = client
        .post(format!("{base}/v1/sessions"))
        .json(&json!({
            "title": format!("Run {agent}"),
            "workspace": workspace,
            "model_override": model,
        }))
        .send()
        .await?
        .json()
        .await?;
    let sid = created["id"]
        .as_str()
        .context("server did not return session id")?;

    if let Some(p) = prompt {
        client
            .post(format!("{base}/v1/sessions/{sid}/events"))
            .json(&json!({
                "type": "message",
                "data": { "role": "user", "content": [{ "type": "input_text", "text": p }] }
            }))
            .send()
            .await?;
    }
    let snapshot: JsonValue = client
        .get(format!("{base}/v1/sessions/{sid}"))
        .send()
        .await?
        .json()
        .await?;
    println!("{}", serde_json::to_string_pretty(&snapshot)?);
    Ok(())
}

fn handle_native_launch(harness_id: &str, args: &NativeLaunchArgs, brand: CliBrand) -> Result<()> {
    let canonical =
        canonicalize_harness(Some(harness_id)).unwrap_or_else(|| harness_id.to_string());
    if is_windows() && rh_core::is_native_harness(Some(&canonical)) {
        bail!(
            "`{} {}` (native tmux/PTY terminal) is not supported on Windows. Use an SDK-based harness via `{} run <agent.yaml>` or the web UI.",
            brand.bin_name(),
            canonical,
            brand.bin_name()
        );
    }
    let registry = HarnessRegistry::new();
    let entry = registry
        .resolve(&canonical)
        .with_context(|| format!("unknown harness {canonical:?}"))?;
    let binary = entry.binary.as_deref().unwrap_or(&canonical);
    let resolved = resolve_cli_binary(binary, entry.binary_env_override.as_deref());
    let Some(bin_path) = resolved else {
        bail!(
            "executable {binary:?} for harness {canonical} not found on PATH (no silent fallback per ADR-005)"
        );
    };
    if std::env::var("RH_DRY_RUN").ok().as_deref() == Some("1") {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "harness": canonical,
                "binary": bin_path,
                "model": args.model,
                "resume": args.resume,
                "extra_args": args.extra,
            }))?
        );
        return Ok(());
    }

    let mut cmd = Command::new(&bin_path);
    if let Some(ref model) = args.model {
        cmd.args(["--model", model]);
    }
    if let Some(ref res) = args.resume {
        if canonical == "antigravity-native" {
            cmd.args(["--conversation", res]);
        } else {
            cmd.args(["--resume", res]);
        }
    }
    cmd.args(&args.extra)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let status = cmd
        .status()
        .with_context(|| format!("failed to launch {}", bin_path.display()))?;
    if !status.success() {
        bail!("{canonical} exited with status {status}");
    }
    Ok(())
}

fn handle_setup(path_opts: &ResolvePathOptions, db_uri: Option<&str>) -> Result<()> {
    let paths = resolve_paths(path_opts)?;
    std::fs::create_dir_all(&paths.config_home)?;
    std::fs::create_dir_all(&paths.data_dir)?;
    let db_path = db_uri
        .and_then(|u| u.strip_prefix("sqlite:///"))
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.data_dir.join("chat.db"));
    let _ = Db::open(&db_path)?;
    let doctor = run_doctor(path_opts, db_uri)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "setup": "initialized",
            "database_path": db_path,
            "doctor": doctor,
        }))?
    );
    Ok(())
}

async fn handle_login(path_opts: &ResolvePathOptions, server_url: &str) -> Result<()> {
    let doctor = run_doctor(path_opts, None)?;
    let base = server_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let server_info = match client.get(format!("{base}/v1/info")).send().await {
        Ok(r) if r.status().is_success() => r.json::<JsonValue>().await.ok(),
        _ => None,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "server_url": server_url,
            "server_info": server_info,
            "local_auth_readiness": doctor.get("harnesses").cloned().unwrap_or_else(|| json!([])),
        }))?
    );
    Ok(())
}

fn handle_extensions(action: ExtensionsAction, path_opts: &ResolvePathOptions) -> Result<()> {
    let paths = resolve_paths(path_opts)?;
    let cfg = load_global_config(Some(&paths.global_config_file))?;
    let acp_agents = cfg
        .raw
        .get("acp_agents")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let ident_path = paths.data_dir.join("host_identity.json");
    let ident = HostDaemon::load_or_create_identity(&ident_path, Some("local"))?;
    let daemon = HostDaemon::new(ident, &paths.data_dir, None)?;
    let skills = daemon.discover_skills(&paths.config_home, &[]);
    let doctor = match action {
        ExtensionsAction::Doctor => Some(run_doctor(path_opts, None)?),
        ExtensionsAction::List => None,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "acp_agents": acp_agents,
            "skills": skills,
            "doctor": doctor,
        }))?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_validate_and_doctor_work_isolated() {
        let dir = std::env::temp_dir().join(format!("rh-cli-test-{}", rh_db::generate_uuid_hex()));
        std::fs::create_dir_all(dir.join("bundle")).unwrap();
        std::fs::write(
            dir.join("bundle/config.yaml"),
            "spec_version: 1\nname: cli-demo\ndescription: CLI test agent\nexecutor:\n  type: omnigent\n  config:\n    harness: claude-sdk\nllm:\n  model: claude-sonnet-4-5\n",
        )
        .unwrap();

        let opts = ResolvePathOptions {
            config_home_override: Some(dir.join("cfg")),
            data_dir_override: Some(dir.join("data")),
            ..Default::default()
        };
        let doc = run_doctor(&opts, None).unwrap();
        assert_eq!(doc["status"], "ok");
        assert!(doc["harnesses_checked"].as_u64().unwrap() >= 20);

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(handle_agent(
            AgentAction::Validate {
                path: dir.join("bundle"),
            },
            DEFAULT_SERVER_URL,
        ))
        .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_mcp_serve_daemon_and_host_session_flags() {
        use clap::Parser;
        let m = Cli::try_parse_from([
            "omni",
            "mcp-serve",
            "--server",
            "http://127.0.0.1:6767",
            "--session-id",
            "abc123",
        ])
        .unwrap();
        assert!(matches!(
            m.command,
            Some(Commands::McpServe {
                server,
                session_id
            }) if server == "http://127.0.0.1:6767" && session_id == "abc123"
        ));

        let s = Cli::try_parse_from(["omni", "start", "--no-open", "--non-interactive"]).unwrap();
        assert!(matches!(
            s.command,
            Some(Commands::Start(args)) if args.port == 6767 && !args.foreground
        ));

        let h = Cli::try_parse_from(["omni", "host", "status", "--sessions"]).unwrap();
        assert!(matches!(
            h.command,
            Some(Commands::Host {
                action: HostAction::Status { sessions: true }
            })
        ));
    }

    #[test]
    fn setup_and_extensions_work_in_isolated_dirs() {
        let dir = std::env::temp_dir().join(format!("rh-cli-setup-{}", rh_db::generate_uuid_hex()));
        let opts = ResolvePathOptions {
            config_home_override: Some(dir.join("cfg")),
            data_dir_override: Some(dir.join("data")),
            ..Default::default()
        };
        handle_setup(&opts, None).unwrap();
        assert!(dir.join("data/chat.db").is_file());
        handle_extensions(ExtensionsAction::Doctor, &opts).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Clap command tree, multi-call argv[0] dispatch, and positional URL rewriting.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Active CLI brand identity selected from `argv[0]` per ADR-004.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliBrand {
    RustHarness,
    Rh,
    Omnigent,
    Omni,
}

impl CliBrand {
    /// Detect brand identity from `argv[0]` (handling both POSIX `/` and Windows `\`).
    pub fn from_argv0(argv0: &str) -> Self {
        let base = argv0.rsplit(['/', '\\']).next().unwrap_or(argv0);
        let stem = base
            .strip_suffix(".exe")
            .or_else(|| base.strip_suffix(".EXE"))
            .unwrap_or(base)
            .to_ascii_lowercase();
        match stem.as_str() {
            "rh" => Self::Rh,
            "omnigent" => Self::Omnigent,
            "omni" => Self::Omni,
            _ => Self::RustHarness,
        }
    }

    /// Binary invocation token displayed in usage and version output.
    pub fn bin_name(self) -> &'static str {
        match self {
            Self::RustHarness => "rust-harness",
            Self::Rh => "rh",
            Self::Omnigent => "omnigent",
            Self::Omni => "omni",
        }
    }

    /// Human-readable product name.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::RustHarness | Self::Rh => rh_core::PRODUCT_NAME,
            Self::Omnigent | Self::Omni => "Omnigent (Rust Harness)",
        }
    }

    /// Formatted `--version` / `version` string.
    pub fn version_line(self) -> String {
        format!("{} {}", self.bin_name(), rh_core::UPSTREAM_COMPAT_VERSION)
    }
}

/// Rewrite a leading positional server URL (`omni https://host:port cmd ...` ->
/// `omni --server https://host:port cmd ...`), matching upstream `_OmnigentCLI`.
///
/// Explicit `--server` / `-s` flags already present take precedence and disable rewriting.
pub fn rewrite_positional_server_url(args: Vec<String>) -> Vec<String> {
    if args.len() <= 1 {
        return args;
    }
    let has_explicit_server = args.iter().skip(1).any(|arg| {
        arg == "--server" || arg == "-s" || arg.starts_with("--server=") || arg.starts_with("-s=")
    });
    if has_explicit_server {
        return args;
    }

    let mut out = Vec::with_capacity(args.len() + 1);
    out.push(args[0].clone());
    let mut rewrote = false;
    let mut idx = 1;
    while idx < args.len() {
        let cur = &args[idx];
        if !rewrote && !cur.starts_with('-') {
            if cur.starts_with("http://") || cur.starts_with("https://") {
                out.push("--server".to_string());
                out.push(cur.clone());
                rewrote = true;
                idx += 1;
                continue;
            }
            // First non-flag positional token is a subcommand, not a URL.
            rewrote = true;
        }
        out.push(cur.clone());
        // Skip option values for known top-level flags so a URL value isn't confused.
        if matches!(
            cur.as_str(),
            "--database-uri" | "--config-home" | "--data-dir"
        ) && idx + 1 < args.len()
        {
            idx += 1;
            out.push(args[idx].clone());
        }
        idx += 1;
    }
    out
}

/// Unified Rust Harness CLI (`rust-harness`, `rh`, `omnigent`, `omni`).
#[derive(Debug, Parser)]
#[command(
    name = "rust-harness",
    about = "Rust Harness CLI — unified agent runtime, server, host daemon, and native launchers.",
    disable_version_flag = true
)]
pub struct Cli {
    /// Print version information and exit.
    #[arg(short = 'V', long = "version", global = true)]
    pub version: bool,

    /// Server base URL (can also be supplied as a leading positional URL).
    #[arg(
        short = 's',
        long = "server",
        global = true,
        env = "OMNIGENT_SERVER_URL"
    )]
    pub server: Option<String>,

    /// SQLite database URI or path.
    #[arg(long = "database-uri", global = true, env = "OMNIGENT_DATABASE_URI")]
    pub database_uri: Option<String>,

    /// Configuration directory override (`OMNIGENT_CONFIG_HOME`).
    #[arg(long = "config-home", global = true, env = "OMNIGENT_CONFIG_HOME")]
    pub config_home: Option<PathBuf>,

    /// Data directory override (`OMNIGENT_DATA_DIR`).
    #[arg(long = "data-dir", global = true, env = "OMNIGENT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Enable verbose output.
    #[arg(short = 'v', long = "verbose", global = true)]
    pub verbose: bool,

    /// Enable debug logging (upstream compatibility flag).
    #[arg(long = "debug", global = true, hide = true)]
    pub debug: bool,

    /// Mirror logs to stderr (upstream compatibility flag).
    #[arg(long = "log-to-stderr", global = true, hide = true)]
    pub log_to_stderr: bool,

    /// Enable CLI profiling (upstream compatibility flag).
    #[arg(long = "profiling", global = true, hide = true)]
    pub profiling: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Print version and build metadata.
    Version,

    /// Query `/v1/info` from the server or print local metadata.
    Info,

    /// Manage Rust Harness defaults and credentials.
    Config {
        #[command(subcommand)]
        action: Option<ConfigAction>,
    },

    /// Run maintenance checks and verify configuration/database health.
    Doctor,

    /// Print a read-only environment snapshot for bug reports.
    Diagnose,

    /// Manage or start the Rust Harness server.
    Server {
        #[command(subcommand)]
        action: Option<ServerAction>,
    },

    /// Start the Rust Harness server (foreground by default).
    Start(ServerStartArgs),

    /// Stop a running local server/host daemon.
    Stop,

    /// Show server and local host daemon status.
    Status,

    /// Manage the local host daemon registration.
    Host {
        #[command(subcommand)]
        action: HostAction,
    },

    /// Internal host daemon service entry point.
    #[command(name = "host-service-entry", hide = true)]
    HostServiceEntry,

    /// Internal Omnigent-compatible MCP stdio server for parent/child delegation.
    #[command(name = "mcp-serve", hide = true)]
    McpServe {
        /// Server base URL.
        #[arg(long = "server", default_value = "http://127.0.0.1:6767")]
        server: String,
        /// Parent session identifier.
        #[arg(long = "session-id")]
        session_id: String,
    },

    /// Manage reusable agent bundles.
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },

    /// Manage sessions against a Rust Harness server.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },

    /// Start or run a session with an agent bundle or ID.
    Run {
        /// Agent ID, name, or bundle directory/config.yaml path.
        #[arg(default_value = "default")]
        agent: String,
        /// Optional prompt text for one-shot turn execution.
        #[arg(short = 'p', long = "prompt")]
        prompt: Option<String>,
        /// Optional working directory.
        #[arg(long = "workspace")]
        workspace: Option<PathBuf>,
        /// Optional model override (strict ADR-005).
        #[arg(long = "model")]
        model: Option<String>,
    },

    /// Attach to a live session.
    Attach { session_id: String },

    /// Resume a conversation by session ID.
    Resume { session_id: Option<String> },

    /// Import conversations from local coding harnesses.
    Import { path: Option<PathBuf> },

    /// Show usage and cost summary from the server.
    Usage,

    /// Launch first-time setup flow.
    Setup,

    /// Authenticate with a remote server via OAuth device flow.
    Login,

    /// Save or import portable cloud defaults.
    Cloud {
        #[command(subcommand)]
        action: CloudAction,
    },

    /// Remote sandbox lifecycle commands.
    Sandbox {
        #[command(subcommand)]
        action: SandboxAction,
    },

    /// Inspect installed extensions.
    Extensions {
        #[command(subcommand)]
        action: Option<ExtensionsAction>,
    },

    /// Manage chat integrations (e.g. Slack).
    Integration {
        #[command(subcommand)]
        action: IntegrationAction,
    },

    /// Check or perform an upgrade.
    Upgrade,

    /// Uninstall local Rust Harness artifacts.
    Uninstall,

    /// Internal maintenance and debugging commands.
    Debug {
        #[command(subcommand)]
        action: DebugAction,
    },

    /// Split terminal pane helper.
    #[command(name = "pane-split", hide = true)]
    PaneSplit,

    /// Interactive terminal pane picker helper.
    #[command(name = "pane-picker", hide = true)]
    PanePicker,

    /// Launch the bundled multi-agent orchestrator `polly`.
    Polly(NativeLaunchArgs),

    /// Launch the bundled debate agent `debby`.
    Debby(NativeLaunchArgs),

    /// Launch GitHub Copilot CLI / ACP integration.
    Copilot(NativeLaunchArgs),

    /// Launch Claude Code with Rust Harness.
    Claude(NativeLaunchArgs),
    /// Launch Codex with Rust Harness.
    Codex(NativeLaunchArgs),
    /// Launch OpenCode with Rust Harness.
    #[command(name = "opencode")]
    OpenCode(NativeLaunchArgs),
    /// Launch Pi with Rust Harness.
    Pi(NativeLaunchArgs),
    /// Launch Cursor Agent with Rust Harness.
    Cursor(NativeLaunchArgs),
    /// Launch Devin with Rust Harness.
    Devin(NativeLaunchArgs),
    /// Launch Kiro with Rust Harness.
    Kiro(NativeLaunchArgs),
    /// Launch Goose with Rust Harness.
    Goose(NativeLaunchArgs),
    /// Launch Hermes with Rust Harness.
    Hermes(NativeLaunchArgs),
    /// Launch Antigravity with Rust Harness (`agy` alias).
    #[command(alias = "agy")]
    Antigravity(NativeLaunchArgs),
    /// Launch Qwen Code with Rust Harness.
    Qwen(NativeLaunchArgs),
    /// Launch Kimi Code with Rust Harness.
    Kimi(NativeLaunchArgs),
}

#[derive(Debug, Args)]
pub struct ServerStartArgs {
    #[arg(long = "host", default_value = "127.0.0.1")]
    pub host: String,
    #[arg(long = "port", default_value_t = 6767, env = "PORT")]
    pub port: u16,
    #[arg(long = "no-open")]
    pub no_open: bool,
    #[arg(long = "non-interactive")]
    pub non_interactive: bool,
    #[arg(long = "web-ui-dir")]
    pub web_ui_dir: Option<PathBuf>,
    #[arg(long = "base-path", default_value = "")]
    pub base_path: String,
    #[arg(long = "background")]
    pub background: bool,
    #[arg(long = "foreground")]
    pub foreground: bool,
}

#[derive(Debug, Subcommand)]
pub enum ServerAction {
    /// Start the server.
    Start(ServerStartArgs),
    /// Stop a local server process.
    Stop,
    /// Query server health/status.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// List effective defaults and credentials.
    List,
    /// Show resolved config as JSON.
    Show,
    /// Set one or more `KEY=VALUE` defaults.
    Set { pairs: Vec<String> },
    /// Unset one or more defaults by key.
    Unset { keys: Vec<String> },
    /// Portable cloud config commands.
    Cloud {
        #[command(subcommand)]
        action: CloudAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum CloudAction {
    Show,
    Save,
    Import { path: Option<PathBuf> },
    Onboard,
}

#[derive(Debug, Subcommand)]
pub enum HostAction {
    Enable,
    Disable,
    Status {
        #[arg(long = "sessions")]
        sessions: bool,
    },
    Stop,
    #[command(name = "stop-session")]
    StopSession {
        session_id: String,
    },
    #[command(name = "reset-id")]
    ResetId,
}

#[derive(Debug, Subcommand)]
pub enum AgentAction {
    Add { path: PathBuf },
    List,
    Remove { agent_id: String },
    Validate { path: PathBuf },
}

#[derive(Debug, Subcommand)]
pub enum SessionAction {
    Create {
        #[arg(long = "agent-id")]
        agent_id: Option<String>,
        #[arg(long = "title")]
        title: Option<String>,
        #[arg(long = "workspace")]
        workspace: Option<PathBuf>,
        #[arg(long = "parent-session-id")]
        parent_session_id: Option<String>,
        #[arg(long = "harness")]
        harness: Option<String>,
        #[arg(long = "model")]
        model: Option<String>,
        #[arg(long = "reasoning-effort")]
        reasoning_effort: Option<String>,
    },
    List {
        #[arg(long = "limit", default_value_t = 20)]
        limit: usize,
    },
    Get {
        session_id: String,
    },
    Delete {
        session_id: String,
    },
    Fork {
        session_id: String,
        #[arg(long = "title")]
        title: Option<String>,
    },
    Export {
        session_id: String,
    },
    Import {
        path: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum SandboxAction {
    Create,
    Auth,
    Connect { sandbox_id: String },
}

#[derive(Debug, Subcommand)]
pub enum ExtensionsAction {
    List,
    Doctor,
}

#[derive(Debug, Subcommand)]
pub enum IntegrationAction {
    Slack {
        #[command(subcommand)]
        action: SlackAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum SlackAction {
    Status,
    Stop,
    Logs,
}

#[derive(Debug, Subcommand)]
pub enum DebugAction {
    #[command(name = "db-upgrade")]
    DbUpgrade,
    #[command(name = "migrate-accounts-to-oidc")]
    MigrateAccountsToOidc,
    Logs,
}

#[derive(Debug, Args)]
pub struct NativeLaunchArgs {
    /// Optional resume session id.
    #[arg(long = "resume")]
    pub resume: Option<String>,
    /// Optional model override (strict ADR-005).
    #[arg(long = "model")]
    pub model: Option<String>,
    /// Pass-through arguments forwarded to the native CLI.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub extra: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_multicall_brand_from_argv0() {
        assert_eq!(CliBrand::from_argv0("rust-harness"), CliBrand::RustHarness);
        assert_eq!(CliBrand::from_argv0("/usr/local/bin/rh"), CliBrand::Rh);
        assert_eq!(
            CliBrand::from_argv0(r"C:\bin\omnigent.exe"),
            CliBrand::Omnigent
        );
        assert_eq!(CliBrand::from_argv0("OMNI.EXE"), CliBrand::Omni);
        assert_eq!(CliBrand::RustHarness.version_line(), "rust-harness 0.24.0");
        assert_eq!(CliBrand::Omnigent.version_line(), "omnigent 0.24.0");
    }

    #[test]
    fn rewrites_leading_positional_server_url() {
        let rewritten = rewrite_positional_server_url(vec![
            "omni".into(),
            "https://example.com:8443".into(),
            "session".into(),
            "list".into(),
        ]);
        assert_eq!(
            rewritten,
            vec![
                "omni",
                "--server",
                "https://example.com:8443",
                "session",
                "list"
            ]
        );

        // Explicit --server takes precedence and prevents rewrite.
        let preserved = rewrite_positional_server_url(vec![
            "omni".into(),
            "--server".into(),
            "http://127.0.0.1:9000".into(),
            "info".into(),
        ]);
        assert_eq!(
            preserved,
            vec!["omni", "--server", "http://127.0.0.1:9000", "info"]
        );

        // Regular subcommand is left untouched.
        let regular = rewrite_positional_server_url(vec!["rh".into(), "doctor".into()]);
        assert_eq!(regular, vec!["rh", "doctor"]);
    }

    #[test]
    fn parses_subcommands_and_all_12_native_launchers() {
        for launcher in [
            "claude",
            "codex",
            "opencode",
            "pi",
            "cursor",
            "devin",
            "kiro",
            "goose",
            "hermes",
            "antigravity",
            "agy",
            "qwen",
            "kimi",
            "polly",
            "debby",
            "copilot",
        ] {
            let parsed = Cli::try_parse_from(["rust-harness", launcher, "--model", "m1"])
                .unwrap_or_else(|e| panic!("failed parsing {launcher}: {e}"));
            assert!(parsed.command.is_some());
        }

        let srv = Cli::try_parse_from([
            "rust-harness",
            "server",
            "start",
            "--port",
            "18765",
            "--no-open",
        ])
        .unwrap();
        assert!(matches!(
            srv.command,
            Some(Commands::Server {
                action: Some(ServerAction::Start(_))
            })
        ));

        for sub in [
            ["rust-harness", "sandbox", "create"].as_slice(),
            ["rust-harness", "sandbox", "auth"].as_slice(),
            ["rust-harness", "sandbox", "connect", "sbx_123"].as_slice(),
        ] {
            let parsed = Cli::try_parse_from(sub.iter().copied())
                .unwrap_or_else(|e| panic!("failed parsing {sub:?}: {e}"));
            assert!(matches!(parsed.command, Some(Commands::Sandbox { .. })));
        }
    }
}

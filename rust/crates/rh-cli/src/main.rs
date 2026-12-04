//! Unified CLI entry point (`rust-harness`, `rh`, `omnigent`, `omni`).

pub mod cli;
pub mod commands;
pub mod mcp_serve;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, CliBrand, rewrite_positional_server_url};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();
    let argv0 = raw_args
        .first()
        .map(String::as_str)
        .unwrap_or("rust-harness");
    let brand = CliBrand::from_argv0(argv0);

    let rewritten = rewrite_positional_server_url(raw_args);
    let parsed = Cli::parse_from(rewritten);

    if parsed.verbose || parsed.debug {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .try_init();
    }

    commands::execute(parsed, brand).await
}

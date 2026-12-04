# Rust Harness

Rust Harness is an independent Rust implementation of the [Omnigent](https://github.com/omnigent-ai/omnigent) agent orchestration backend. It runs local coding agents behind a shared web interface for chat history, workspaces, and parent–child delegation.

**Preview.** The single-user workflow has been exercised on Windows through WSL2, and the Rust workspace has also been built and tested on native Windows. Full compatibility with the Omnigent v0.24.0 baseline is still in progress. See the [preview release](https://github.com/shadmanrahman1/rust-harness/releases/tag/v0.24.0-preview.1), [verification report](rust/V1_REPORT.md), and [compatibility matrix](rust/MAP.md).

## What you can try

- Run a local Rust server with the inherited web UI, SQLite session storage, and streamed agent responses.
- Use your existing vendor CLI sign-ins. Codex delegated work to Antigravity and OpenCode in an isolated verification run. Each integration uses the account and model available through its own CLI.
- Open existing sessions on an isolated copy before migrating. The [migration guide](MIGRATION.md) describes backup, rehearsal, cutover, and rollback.

## Build and run from source

The preview is distributed as source. Use Linux or WSL2 with a current stable Rust toolchain, C build tools, Node.js, and the pnpm version pinned in [`package.json`](package.json). Install and sign in to the vendor CLIs you intend to use.

From the repository root, build the frontend and Rust CLI.

```bash
pnpm install --frozen-lockfile --filter web
pnpm --filter web run build
cargo build --locked --manifest-path rust/Cargo.toml --release -p rh-cli
```

With Cargo’s default target directory, this starts a local instance with fresh configuration and data, separate from any existing installation.

```bash
scratch=$(mktemp -d)
./rust/target/release/rust-harness \
  --config-home "$scratch/config" \
  --data-dir "$scratch/data" \
  --database-uri "sqlite:///$scratch/chat.db" \
  server start --foreground --host 127.0.0.1 --port 6768 \
  --no-open --non-interactive --web-ui-dir omnigent/server/static/web-ui
```

On the same machine, open `http://127.0.0.1:6768/`. Stop the foreground server with `Ctrl+C`.

## Development and verification

```bash
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo test --locked --manifest-path rust/Cargo.toml --workspace
```

- [Build plan](PLAN.md) and [acceptance criteria](ACCEPTANCE.md)
- [Architecture decisions](rust/DECISIONS.md) and [verification scripts](rust/scripts/)
- [Contributing guidelines](CONTRIBUTING.md) and [security policy](SECURITY.md)

## Upstream attribution and license

Rust Harness is based on [Omnigent v0.24.0](https://github.com/omnigent-ai/omnigent/tree/v0.24.0), originally developed by Databricks. The project retains the upstream React frontend, Git history, and applicable notices. Rust Harness is an independent project.

Licensed under Apache 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

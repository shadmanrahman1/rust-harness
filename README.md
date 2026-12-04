<p align="center">
  <img src="docs/images/rust-harness-hero.jpg" alt="Copper routing hub connected to three worker terminals" width="840">
</p>

<h1 align="center">Rust Harness</h1>

<p align="center"><strong>A local command center for coding agents, built in Rust.</strong></p>

<p align="center">
  <a href="https://github.com/shadmanrahman1/rust-harness/releases/tag/v0.24.0-preview.1"><img src="https://img.shields.io/badge/release-v0.24.0--preview.1-C76B32" alt="Release v0.24.0-preview.1"></a>
  <img src="https://img.shields.io/badge/build-from%20source-38404A" alt="Build from source">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-38404A" alt="Apache 2.0 license"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="rust/MAP.md">Compatibility</a> ·
  <a href="rust/V1_REPORT.md">Benchmarks</a> ·
  <a href="MIGRATION.md">Migration</a>
</p>

Rust Harness is an independent Rust implementation of the [Omnigent](https://github.com/omnigent-ai/omnigent) orchestration backend. Use one web interface to run coding agents, organize workspaces, and keep session history.

## What you can try

| Workflow | What Rust Harness does |
| --- | --- |
| **Run agents locally** | Serves the web UI, streams agent responses, and stores sessions in SQLite. Vendor CLIs keep their existing sign-ins. |
| **Delegate work** | A Codex supervisor delegated real changes to Antigravity and OpenCode in an isolated verification run. |
| **Resume existing work** | Open and continue sessions on an isolated copy before switching an installation. See the [migration guide](MIGRATION.md). |

**Preview scope.** The single-user workflow has been exercised on Windows through WSL2. The Rust workspace also builds and has been tested on native Windows. The [compatibility matrix](rust/MAP.md) tracks the remaining upstream feature gaps.

## Quickstart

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

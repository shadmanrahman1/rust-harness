<h1 align="center">Rust Harness</h1>

<p align="center"><strong>Run, delegate to, and review coding agents from one local workspace.</strong></p>

<p align="center">
  <a href="https://github.com/shadmanrahman1/rust-harness/releases/tag/v0.24.0-preview.1"><img src="https://img.shields.io/badge/source%20preview-v0.24.0--preview.1-C76B32" alt="Source preview v0.24.0-preview.1"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-38404A" alt="Apache 2.0 license"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="https://shadmanrahman1.github.io/rust-harness/">Interactive benchmarks</a> ·
  <a href="rust/MAP.md">Compatibility</a> ·
  <a href="MIGRATION.md">Migration</a>
</p>

<p align="center">
  <a href="docs/rust-harness/workspace.png"><img src="docs/rust-harness/workspace.png" alt="Rust Harness workspace with a session sidebar, a new-task composer, and Antigravity selected" width="960"></a>
</p>

Rust Harness is an independent Rust implementation of the [Omnigent](https://github.com/omnigent-ai/omnigent) orchestration backend. It serves the upstream web UI, runs coding agents through their existing CLIs, and keeps session history in local SQLite.

## Rust vs. Python in the WSL2 benchmark

| Cold start to health | Peak process RSS | P95 API latency | API throughput |
| :---: | :---: | :---: | :---: |
| **130.44× speedup** | **92.1% lower** | **4.24× speedup** | **5.08× higher** |
| 10,190.95 → 78.13 ms | 202.19 → 15.96 MB | 8.880 → 2.096 ms | 213.44 → 1,083.21 req/s |

Measured on the same WSL2 machine with a seeded database and the same loopback API workload. Compared pinned Python Omnigent v0.24.0 with a Rust preview candidate. The results describe local server startup, memory, and HTTP handling. Agent response speed depends on the selected CLI and model.

**[Open the interactive benchmark explorer ↗](https://shadmanrahman1.github.io/rust-harness/)** · [Methodology and samples](docs/rust-harness/MEASUREMENTS.md)

## Explore the workspace

<details open>
<summary><strong>One parent session, several coding agents</strong></summary>

Keep tasks and child sessions together. In an isolated live check, Codex delegated implementation to Antigravity and fixtures to OpenCode, reviewed their combined patch, and passed an independent **5/5** acceptance suite.

</details>

<details>
<summary><strong>Open a child without losing the parent</strong></summary>

Use the Agents panel to see child status and results. The Workspace panel preference lets you open a child's chat alongside the parent. Files and terminal views stay accessible from the same workspace.

</details>

<details>
<summary><strong>Carry forward existing sessions</strong></summary>

The [migration guide](MIGRATION.md) covers making a private backup, rehearsing a restore, and checking existing sessions before cutover. Vendor CLIs manage their own authentication.

</details>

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

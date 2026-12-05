# Rust Harness: developer & agent handoff

Current status: **`v0.24.0` source preview with verified WSL2 and native Windows workspace tests**. The child navigation update is verified on WSL2. Read [AGENTS.md](AGENTS.md), [PLAN.md](PLAN.md), [ACCEPTANCE.md](ACCEPTANCE.md), [MIGRATION.md](MIGRATION.md), [rust/DECISIONS.md](rust/DECISIONS.md), [rust/MAP.md](rust/MAP.md), and [rust/V1_REPORT.md](rust/V1_REPORT.md).

## Current State

- **Baseline:** Upstream Omnigent `v0.24.0` (`0814a5599d516862ab6e1bfd5e5c09a31f76c559`) preserved in full history on `upstream`.
- **Workspace Crates (`rust/`):** All 9 crates (`rh-wire`, `rh-core`, `rh-db`, `rh-policy`, `rh-pty`, `rh-harnesses`, `rh-runner`, `rh-server`, `rh-cli`) build cleanly with zero `clippy` warnings (`-D warnings`) and pass `cargo fmt --all -- --check` on both WSL2 Linux and native Windows.
- **Verified Suites (Current Candidate Revision):**
  - WSL2 Linux (`x86_64-unknown-linux-gnu`, `rustc 1.100.1`): **`162/162` workspace Rust tests passed** (`rh-cli` 8, `rh-core` 29, `rh-db` 14, `rh-harnesses` 25, `rh-policy` 14, `rh-pty` 27, `rh-runner` 25, `rh-server` 15, `rh-wire` 5), plus `v04_e2e_verify.py`, `v06_upgrade_verify.py`, `v1_clean_demo.py`, Playwright owner suite (`0` product console/HTTP errors), live Codex/Antigravity/OpenCode + Polly/Debby workflows, Rust Anything `v5.1.1` differential checks (`14/14` Reference self-replay, `0` header/CORS diffs), and `dev/lint/lint_reference_policy.py` (`exit 0`).
  - Native Windows (`x86_64-pc-windows-gnu`, `rustc 1.97.0` via MSYS2 MinGW64): **`152/152` workspace Rust tests passed** (`0` warnings; `10` `#[cfg(unix)]` tests excluded on Windows) + fresh-prefix 4-alias install, paths with spaces, ConPTY create/cancel Job-Object teardown, restart persistence, and `rust/scripts/bench_windows.ps1` passed.
  - The exact WSL2 release artifact `b31a432b…` passed three fresh live runs. The Codex supervisor and the Codex-based local Polly and Debby profiles each launched two real workers through Omnigent MCP and obtained both replies from the inbox. The supervisor's patch passed frozen acceptance **5/5**. See the [release report](rust/V1_REPORT.md#final-wsl2-live-journeys).
  - The live WSL2 child navigation update `56a79ad7…` passed 162 workspace tests and a Chromium click/reload regression check. Child pages retain their parent in the left sidebar and the Agents tree retains its children.
  - GitHub Copilot CLI authentication through the documented GitHub CLI fallback passed on WSL2. A real ACP child completed and its reply arrived in the parent's Omnigent MCP inbox. The live picker advertises the local `GitHub Copilot CLI (ACP)` profile.
- **Live Capabilities Wired & Verified:**
  - `rh-server/src/live_runner.rs`: live NDJSON streaming, `AcpAdapter`, and in-process `SdkAdapter` (`claude-sdk`, `codex`, `pi`, `openai-agents`, `antigravity`, `cursor`, `goose`, `qwen`, `kimi`, `hermes`, `copilot`, `open-responses`) turn execution with strict ADR-005 model/effort enforcement, terminal stream-completion drain (`turn_finished`), `PWD=cwd` propagation, `external_session_id` / legacy bridge continuation, `pending_inputs` serial queue drain, `ProcessTreeGuard` tree teardown on `interrupt`, startup `running` -> `idle` recovery, and sub-agent bundle loading (`GET /v1/sessions/{id}/agent`).
  - `rh-server` API & Browser Parity: `x-request-id` and `Origin`-aware CORS middleware, idempotent 15 built-in agent seeding, `/v1/sessions/{id}/resources/environments/{env}/changes`, `/v1/sessions/{id}/resources/github`, `/v1/sharing` upstream default alignment, and `?base=host` 404/403 containment semantics.
  - `rh-cli`: Omnigent-compatible `mcp-serve` stdio server (`sys_session_*`, `sys_agent_list`, `sys_read_inbox`, `sys_list_models`), default `:6767` daemon `start`/`stop`/`server stop`, `host status --sessions`, Unix interactive native execution (`Stdio::inherit()`), and real handlers for `setup`, `login`, `extensions`, `integration slack`, `sandbox`, `cloud`, `upgrade`, `uninstall`, `pane-split`, `pane-picker`, `polly`, `debby`, and `debug logs`.
- **Parity (`rust/MAP.md`):** **`99` passed, `9` pending** (uninstalled optional vendor CLIs), **`1` externally blocked** (`UI-03` macOS floating quick-launch panel) across **109** recounted contracts.

## Environment Commands

Use isolated temp directories for `OMNIGENT_CONFIG_HOME`, `OMNIGENT_DATA_DIR`, and SQLite databases — never run development servers against live user data under `~/.omnigent/chat.db`.

- **Linux / WSL build & test (use a fast local `CARGO_TARGET_DIR` if editing on a slow mounted drive):**
  ```bash
  CARGO_TARGET_DIR=/tmp/rh-cargo-target cargo test --manifest-path rust/Cargo.toml --workspace
  CARGO_TARGET_DIR=/tmp/rh-cargo-target cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
  cargo fmt --manifest-path rust/Cargo.toml --all -- --check
  ```
- **Native Windows (`x86_64-pc-windows-gnu` or MSVC) build & test:**
  ```powershell
  cargo test --manifest-path rust\Cargo.toml --workspace
  cargo build --manifest-path rust\Cargo.toml --release -p rh-cli
  ```
- **Reproducible verification scripts:**
  ```bash
  python3 rust/scripts/v04_e2e_verify.py
  python3 rust/scripts/v06_upgrade_verify.py
  python3 rust/scripts/v1_clean_demo.py
  python3 rust/scripts/bench_wsl.py
  ```
- **Reference policy check (must exit 0 before every commit):**
  ```bash
  .venv/bin/python dev/lint/lint_reference_policy.py
  ```

## Remaining Scope (External Accounts & Platforms)

1. Qualify optional uninstalled native vendor CLIs (`claude`, `pi`, `cursor`, `devin`, `kiro`, `goose`, `hermes`, `qwen`, `kimi`) in an environment with those CLIs and credentials installed.
2. Verify `UI-03` floating quick-launch panel on macOS hardware.

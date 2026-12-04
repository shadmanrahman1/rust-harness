# Rust Harness: developer & agent handoff

Current status: **`v0.24.0` Live Release (Single-User Windows/WSL Cutover Verified)**. Read [AGENTS.md](AGENTS.md), [PLAN.md](PLAN.md), [ACCEPTANCE.md](ACCEPTANCE.md), [MIGRATION.md](MIGRATION.md), [rust/DECISIONS.md](rust/DECISIONS.md), [rust/MAP.md](rust/MAP.md), and [rust/V1_REPORT.md](rust/V1_REPORT.md).

## Current State

- **Baseline:** Upstream Omnigent `v0.24.0` (`0814a5599d516862ab6e1bfd5e5c09a31f76c559`) preserved in full history on `upstream`.
- **Workspace Crates (`rust/`):** All 9 crates (`rh-wire`, `rh-core`, `rh-db`, `rh-policy`, `rh-pty`, `rh-harnesses`, `rh-runner`, `rh-server`, `rh-cli`) build cleanly with zero `clippy` warnings (`-D warnings`) and pass `cargo fmt --all -- --check`.
- **Verified Suites:**
  - WSL Linux (`x86_64`): `152/152` workspace Rust tests passed (`v04_e2e_verify.py`, `v06_upgrade_verify.py`, `v1_clean_demo.py`, `bench_wsl.py`, and `dev/lint/lint_reference_policy.py` all passed).
  - Native Windows (`x86_64-pc-windows-gnu`): `144/144` workspace Rust tests passed (`0` warnings; `8` `#[cfg(unix)]` tests excluded on Windows) + `rust/scripts/bench_windows.ps1` passed.
- **Live Capabilities Wired & Verified:**
  - `rh-server/src/live_runner.rs`: live NDJSON streaming & `AcpAdapter` turn execution, `external_session_id` / legacy bridge continuation, `pending_inputs` serial queue drain, `ProcessTreeGuard` tree teardown on `interrupt`, startup `running` -> `idle` recovery, and extensionless archive / sub-agent bundle loading (`GET /v1/sessions/{id}/agent`).
  - `rh-cli`: Omnigent-compatible `mcp-serve` stdio server (`sys_session_*`, `sys_agent_list`, `sys_read_inbox`, `sys_list_models`), default `:6767` daemon `start`/`stop`/`server stop`, `host status --sessions`, Unix interactive native execution (`Stdio::inherit()`), and `setup`/`login`/`extensions`/`debug logs`.
- **Parity (`rust/MAP.md`):** `87` passed, `21` pending (`HARN-13`..`HARN-17` in-process SDK bridges, external CLIs absent on build host, unauthenticated Copilot CLI ACP live turn, `CLI-05`..`CLI-08` secondary helpers, `PROF-02`), `1` externally blocked (`UI-03` macOS floating quick-launch panel).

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

## Remaining Scope (Post-Cutover Optional Items)

1. Wire `LiveRunnerManager` to in-process `SdkBridgeAdapter` executors (`claude-sdk`, `codex`, `pi`, `openai-agents`) for API-key/SDK-only deployments (`HARN-13`..`HARN-17`).
2. Complete remaining non-core CLI subcommands (`integration slack`, `sandbox`, `upgrade`/`uninstall`) and qualify uninstalled optional native CLIs (`claude`, `pi`, `cursor`, `devin`, `kiro`, `goose`, `hermes`, `qwen`, `kimi`) and Copilot CLI (`ACP-02`, `PROF-06`) in an environment with active vendor credentials.
3. Verify `UI-03` floating quick-launch panel on macOS hardware.

# Rust Harness: developer & agent handoff

Current status: **`v0.24.0-preview.1`** (open-source preview release). Read [AGENTS.md](AGENTS.md), [PLAN.md](PLAN.md), [ACCEPTANCE.md](ACCEPTANCE.md), [MIGRATION.md](MIGRATION.md), [rust/DECISIONS.md](rust/DECISIONS.md), [rust/MAP.md](rust/MAP.md), and [rust/V1_REPORT.md](rust/V1_REPORT.md).

## Current State

- **Baseline:** Upstream Omnigent `v0.24.0` (`0814a5599d516862ab6e1bfd5e5c09a31f76c559`) preserved in full history on `upstream`.
- **Workspace Crates (`rust/`):** All 9 crates (`rh-wire`, `rh-core`, `rh-db`, `rh-policy`, `rh-pty`, `rh-harnesses`, `rh-runner`, `rh-server`, `rh-cli`) build cleanly with zero `clippy` warnings (`-D warnings`) and pass `cargo fmt --all -- --check`.
- **Verified Suites:**
  - WSL Linux (`x86_64`): `145/145` workspace Rust tests passed.
  - Native Windows (`x86_64-pc-windows-gnu`): `138/138` workspace Rust tests passed (`0` warnings; `7` `#[cfg(unix)]` tests excluded on Windows).
  - Reproducible end-to-end & benchmark scripts live in `rust/scripts/` (`v04_e2e_verify.py`, `v06_upgrade_verify.py`, `v1_clean_demo.py`, `bench_wsl.py`, `bench_windows.ps1`).
- **Parity (`rust/MAP.md`):** `77` passed, `31` pending, `1` externally blocked (`UI-03` macOS floating quick-launch panel).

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

## Next Engineering Priorities (Preview -> Stable V1.0)

1. **Live server-to-runner execution loop:** Wire `rh-server/src/routes_sessions.rs` event ingestion (`POST /v1/sessions/{id}/events`) and live SSE streams to `RunnerSupervisor` and `rh-harnesses` (`NativeCliAdapter`, `SdkBridge`, `AcpAdapter`) so sessions execute real turns and resume existing external session IDs.
2. **Omnigent MCP delegation tools:** Expose live `sys_session_*` and `sys_agent_*` tools to supervised worker sessions and validate parent-child delegation with a real repository patch.
3. **Daemonized CLI lifecycle & interactive subcommands:** Implement background server/host lifecycle (`start`, `stop`, `server stop`), interactive PTY execution in `handle_native_launch`, and complete the remaining CLI handlers (`setup`, `login`, `cloud`, `sandbox`, `extensions`, `upgrade`, `uninstall`).
4. **Re-run full `ACCEPTANCE.md` gates** and close the remaining `31` `pending` rows in `rust/MAP.md` before tagging Stable V1.0.

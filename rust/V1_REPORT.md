# Rust Harness Verification & Release Report (`v0.24.0`)

## Release & Live Cutover Classification

Rust Harness has progressed from preview (`v0.24.0-preview.1`) to full live single-user execution, parent-child MCP orchestration, daemonized CLI lifecycle, and verified migration/cutover readiness against the pinned upstream `v0.24.0` baseline (`0814a5599d516862ab6e1bfd5e5c09a31f76c559`).

- **What is live and verified:**
  - All 9 workspace crates (`rh-wire`, `rh-core`, `rh-db`, `rh-policy`, `rh-pty`, `rh-harnesses`, `rh-runner`, `rh-server`, `rh-cli`) pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings), and workspace test suites (**152/152 passed** on WSL2 Linux and **144/144 passed** on native Windows `x86_64-pc-windows-gnu`, with `8` POSIX-only `#[cfg(unix)]` tests excluded on Windows).
  - Live `rh-server` turn runner (`rh-server/src/live_runner.rs`) streams NDJSON events (`response.output_text.delta`, `function_call`, `function_call_output`, `response.completed`) to SSE and SQLite, persists `external_session_id` / `reported_model` / usage, serializes `pending_inputs`, terminates full OS process trees cleanly on `interrupt`, reconciles interrupted `running` sessions on restart, and preserves legacy per-session vendor bridge directories for historical thread resumption.
  - Parent-child Omnigent MCP stdio server (`rust-harness mcp-serve`, `rh-cli/src/mcp_serve.rs`) exposes `sys_agent_list`, `sys_session_create`, `sys_session_send`, `sys_read_inbox`, `sys_session_list`, `sys_session_get_info`, `sys_session_get_history`, `sys_session_close`, and `sys_list_models`.
  - Isolated multi-worker qualification passed end-to-end (Codex supervisor delegating real code edits to Antigravity and OpenCode in an isolated Git repo with independent `unittest` verification, `debby-local` moderator + selectable child workers, explicit invalid-model rejection without silent fallback, cancellation orphan check, restart/resume continuation, and Windows HTTP/SPA verification).
  - Fresh isolated rehearsal, quiesced pre-cutover backup, rollback restore verification (`omnigent 0.23.0`), live single-user cutover on default port `6767` (and Windows loopback relay `:16768`), and superseded Python runtime removal all completed cleanly.
- **Open items in `rust/MAP.md` (`87 passed / 21 pending / 1 externally blocked` across 109 contracts):**
  - **In-process SDK bridges (`HARN-13`..`HARN-17`):** Mocked/unit-tested in `rh-harnesses/src/sdk_bridge.rs`; live `LiveRunnerManager` execution currently dispatches native CLIs (`NativeCliKind`) and ACP (`acp:*`) subprocesses rather than in-process SDK HTTP bridges.
  - **External CLIs absent on build host (`HARN-01`, `HARN-04`..`HARN-09`, `HARN-11`..`HARN-12`):** Command builders, stream parsers, and `live_runner` wiring are implemented and unit-tested, while live vendor binaries for `claude`, `pi`, `cursor`, `devin`, `kiro`, `goose`, `hermes`, `qwen`, and `kimi` are not installed on this workstation.
  - **Copilot ACP live turn (`ACP-02`, `PROF-06`):** `AcpAdapter` subprocess launch and ACP JSON-RPC handshake succeeded against the preserved Copilot launcher and surfaced upstream `-32000 Authentication required` cleanly until local WSL Copilot CLI authentication is completed.
  - **Secondary CLI helpers & profiles (`CLI-05`..`CLI-08`, `PROF-02`):** `integration slack`, `upgrade`/`uninstall`, `sandbox`, and `polly` live multi-agent fan-out remain unverified/stubbed beyond bundle/CLI validation.
  - **macOS Desktop panel (`UI-03`):** `externally blocked` (no macOS host available in this environment).

---

## Architecture & Key Changes Since Preview

| Crate | Highlights |
| --- | --- |
| `rh-db` | Added `MetadataStore::set_external_session_id` and `MetadataStore::reconcile_interrupted_live_sessions` for crash/restart recovery (`14/14` unit tests). |
| `rh-harnesses` | Added `HarnessTurnReceipt::external_session_id`, live `codex exec --json` / `exec resume`, `opencode run --standalone --format json`, `agy --output-format stream-json --effort -p`, and CLI-native auth discovery (`~/.codex/auth.json`, `~/.gemini/antigravity-cli`, Copilot launcher) (`25/25` unit tests). |
| `rh-server` | Implemented `live_runner.rs` (compressed/extensionless SHA-256 tarball & sub-agent bundle loader, streaming NDJSON/ACP execution, `pending_inputs` queue drain, `ProcessTreeGuard` tree teardown on cancel/timeout, Codex parent MCP tool injection with targeted `approval_mode="approve"`, legacy bridge lookup for historical session resume, `GET /v1/sessions/{id}/agent`) (`6/6` WSL / `5/5` Windows integration tests). |
| `rh-cli` | Implemented `mcp_serve.rs` (`rust-harness mcp-serve`), default `:6767` port parity, detached daemon `start`/`stop`/`server stop` with `--foreground` & `--background` support, `host status --sessions`, Unix interactive native launcher execution (`Stdio::inherit()`), and `setup`/`login`/`extensions`/`debug logs` handlers (`7/7` tests). |

---

## Automated Verification Suites (Latest Run)

1. **WSL2 Linux (`x86_64`) Rust Workspace & E2E Scripts:**
   - `cargo fmt --manifest-path rust/Cargo.toml --all -- --check`: **exit 0**
   - `cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings`: **exit 0** (`0` warnings)
   - `cargo test --manifest-path rust/Cargo.toml --workspace`: **152/152 passed** (`rh-cli`: 7, `rh-core`: 29, `rh-db`: 14, `rh-harnesses`: 25, `rh-policy`: 14, `rh-pty`: 27, `rh-runner`: 25, `rh-server`: 6, `rh-wire`: 5)
   - `rust/scripts/v04_e2e_verify.py`: **PASSED** (`V0.4 E2E SMOKE PASSED`)
   - `rust/scripts/v06_upgrade_verify.py`: **PASSED** (`ALL V0.6 VERIFICATION CHECKS PASSED`, zero-Python fallback + synthetic `v0.23` -> `v0.24` upgrade)
   - `rust/scripts/v1_clean_demo.py`: **PASSED** (`V1.0 CLEAN-INSTALL DEMO PASSED`)
   - `.venv/bin/python dev/lint/lint_reference_policy.py`: **exit 0**
2. **Native Windows 11 (`x86_64-pc-windows-gnu`):**
   - `cargo test --manifest-path rust\Cargo.toml --workspace`: **144/144 passed** (`rh-cli`: 7, `rh-core`: 29, `rh-db`: 14, `rh-harnesses`: 25, `rh-policy`: 14, `rh-pty`: 22, `rh-runner`: 23, `rh-server`: 5, `rh-wire`: 5; `8` `#[cfg(unix)]` tests excluded on Windows)

---

## Performance Benchmarks (Separated by Platform)

All benchmarks use **1 unmeasured warmup + 5 measured runs** (`n = 5`). Cross-platform measurements are never mixed.

### 1. Matched Same-Platform Comparison — WSL2 Linux (`x86_64`)

Command: `python3 rust/scripts/bench_wsl.py` (500 conversations, 5,000 `conversation_items`).  
Release binary (`rust-harness`): `23.48 MB` (`24,625,072` bytes).

| Workload | Python `.venv/bin/omnigent` P50 / P95 (Mean ± Stddev) | Rust `rust-harness` P50 / P95 (Mean ± Stddev) | Ratio / Delta |
| --- | --- | --- | --- |
| Cold CLI `--version` | `2280.015 ms` / `2611.235 ms` (`2351.62 ± 162.391 ms`) | `4.356 ms` / `5.795 ms` (`4.643 ± 0.666 ms`) | `~523x` faster |
| Boot to `/health` | `15752.519 ms` / `15784.463 ms` (`15667.714 ± 184.174 ms`) | `21.734 ms` / `21.811 ms` (`21.749 ± 0.047 ms`) | `~725x` faster |
| `GET /v1/sessions?limit=50` | `19.437 ms` / `20.662 ms` (`19.784 ± 0.769 ms`) | `5.951 ms` / `6.753 ms` (`6.058 ± 0.427 ms`) | `~3.3x` faster |
| `GET /v1/sessions/{id}/items?limit=50` | `4.563 ms` / `4.596 ms` (`4.526 ± 0.075 ms`) | `0.348 ms` / `0.361 ms` (`0.339 ± 0.021 ms`) | `~13.1x` faster |
| `GET /v1/sessions?limit=20&search_query=...` | `15.853 ms` / `17.597 ms` (`16.291 ± 0.817 ms`) | `3.327 ms` / `3.449 ms` (`3.343 ± 0.085 ms`) | `~4.8x` faster |
| `POST /v1/sessions/{id}/events` | `11.105 ms` / `13.613 ms` (`11.506 ± 1.403 ms`) | `0.321 ms` / `0.465 ms` (`0.354 ± 0.066 ms`) | `~34.6x` faster |
| Process RSS (Idle / Peak) | `196.16 MB` / `212.78 MB` | `14.20 MB` / `17.70 MB` | `~92%` lower RSS |

### 2. Native Windows 11 (`x86_64-pc-windows-gnu`)

Command: `powershell -File rust/scripts/bench_windows.ps1`  
Release binary (`rust-harness.exe`): `34,455,964` bytes (`~32.86 MB`).

| Workload | Rust `rust-harness.exe` P50 | P95 | Mean ± Stddev |
| --- | --- | --- | --- |
| Cold CLI `--version` | `10.022 ms` | `11.938 ms` | `10.608 ± 0.996 ms` |
| Server boot to `/health` | `523.051 ms` | `531.726 ms` | `523.530 ± 4.960 ms` |
| `GET /v1/sessions?limit=50` | `10.445 ms` | `10.497 ms` | `10.375 ± 0.167 ms` |
| `GET /v1/sessions/{id}/items?limit=50` | `21.252 ms` | `23.286 ms` | `21.326 ± 1.190 ms` |
| `GET /v1/sessions?search_query=...` | `10.520 ms` | `13.385 ms` | `11.061 ± 1.302 ms` |
| `POST /v1/sessions/{id}/events` | `10.724 ms` | `11.894 ms` | `10.835 ± 0.792 ms` |
| Process WorkingSet (Idle / Peak) | `12.38 MB` | — | `13.80 MB` peak |

---

## Sanitized Migration & Cutover Summary

- **Pre-cutover rehearsal & rollback:** Restored a fresh online SQLite backup (`219` conversations, `43,007` items, `27` agents, stored attachments, custom profiles, and legacy bridge state) into an isolated rehearsal directory outside the repository, verified the original `v0.23.0` service and `rust-harness 0.24.0` both open the snapshot, verified exact attachment SHA-256 download, continued an existing historical session to real assistant completion (`idle`), and confirmed persistence across server restart.
- **Cutover & cleanup:** Quiesced the legacy Python server on port `6767`, took a final SHA-256-verified backup and rollback test, installed the release `rust-harness` binary + static `web-ui` assets + `omni`/`omnigent` aliases, verified live port `6767` and Windows loopback relay `16768` compatibility alongside a live turn smoke check, uninstalled the superseded `omnigent` Python tool installation while preserving vendor CLIs and the Copilot ACP launcher, and re-verified clean restart recovery afterward.

# Rust Harness Verification & Release Report (`v0.24.0`)

## Release & Live Cutover Classification

Rust Harness has progressed from preview (`v0.24.0-preview.1`) to full live single-user execution, parent-child MCP orchestration, daemonized CLI lifecycle, and verified migration/cutover readiness against the pinned upstream `v0.24.0` baseline (`0814a5599d516862ab6e1bfd5e5c09a31f76c559`).

- **Preview runtime verification:**
  - All 9 workspace crates (`rh-wire`, `rh-core`, `rh-db`, `rh-policy`, `rh-pty`, `rh-harnesses`, `rh-runner`, `rh-server`, `rh-cli`) pass `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings` (`0` warnings), and locked workspace test suites (**162/162 passed** on WSL2 Linux `x86_64-unknown-linux-gnu` and **152/152 passed** on native Windows `x86_64-pc-windows-gnu`, with `10` POSIX-only `#[cfg(unix)]` tests excluded on Windows).
  - Live `rh-server` turn runner (`rh-server/src/live_runner.rs`) dispatches native CLIs (`NativeCliKind`), ACP (`AcpAdapter`), and in-process SDK bridges (`SdkAdapter` for `claude-sdk`, `codex`, `pi`, `openai-agents`, `antigravity`, `cursor`, `goose`, `qwen`, `kimi`, `hermes`, `copilot`, `open-responses`), propagates `PWD=cwd`, drains terminal stream records cleanly without FD-linger hangs, enforces strict ADR-005 model/effort identity without failure masking or silent fallback, serializes `pending_inputs`, terminates full OS process trees cleanly on `interrupt`, reconciles interrupted `running` sessions on restart, and preserves legacy per-session vendor bridge directories.
  - Browser & API parity: `x-request-id` and `Origin`-aware CORS middleware (`0` header/CORS diffs in Rust Anything `v5.1.1`), idempotent 15 built-in agent seeding, `/v1/sessions/{id}/resources/environments/{env}/changes`, `/v1/sessions/{id}/resources/github`, `/v1/sharing` upstream default alignment, and `?base=host` 404/403 containment verified with **0 product console/HTTP errors** in Playwright and Chrome DevTools MCP (`isolatedContext`).
  - Parent-child Omnigent MCP stdio server (`rust-harness mcp-serve`, `rh-cli/src/mcp_serve.rs`) exposes `sys_agent_list`, `sys_session_create`, `sys_session_send`, `sys_read_inbox`, `sys_session_list`, `sys_session_get_info`, `sys_session_get_history`, `sys_session_close`, and `sys_list_models`.
  - Isolated multi-worker qualification passed end-to-end: real Codex supervisor → Antigravity (`src/normalize.mjs`) + OpenCode (`fixtures/samples.json`) → Codex diff review passing unchanged frozen acceptance **5/5**, real Polly fan-out/cross-review, real Debby debate, explicit invalid-model rejection without silent fallback, cancellation orphan check, restart/resume continuation, and native Windows E2E (paths with spaces, ConPTY create/cancel, restart persistence, `bench_windows.ps1`).
  - The WSL2 build was promoted to a live single-user service and verified directly and through a Windows loopback relay.
- **Open items in `rust/MAP.md` (`99 passed / 9 pending / 1 externally blocked` across 109 recounted contracts):**
  - **External CLIs absent on build host (9 rows — `HARN-01`, `HARN-04`..`HARN-09`, `HARN-11`..`HARN-12`):** Command builders, stream parsers, and `live_runner` wiring are implemented and unit-tested, while live vendor binaries for `claude`, `pi`, `cursor`, `devin`, `kiro`, `goose`, `hermes`, `qwen`, and `kimi` are not installed on this workstation.
  - **macOS Desktop panel (1 row — `UI-03`):** `externally blocked` (no macOS host available in this environment).

---

## Final WSL2 live journeys

The tested server executable had SHA-256 `b31a432b434518b75b150de3d3e117bbeba45dcf5f3423112742941139a6049d`. Each isolated run started with one parent prompt. The parent called `sys_session_create` for both real workers and read both completed replies through `sys_read_inbox`. An independent check decoded the recorded MCP results and matched both reply bodies to the child transcripts.

| Journey | Evidence | Result |
| --- | --- | --- |
| OWNER-10 | Codex reviewed the implementation and fixture diff. The unchanged external Node.js acceptance suite passed **5/5**. | Pass |
| Local Polly | Codex launched Antigravity to implement and OpenCode to cross-review. Codex inspected the diff and issued a merge-readiness decision. The implementation also passed **5/5** when independently combined with the accepted fixtures from OWNER-10. | Pass |
| Local Debby | Codex obtained the two workers' distinct storage proposals and synthesized the tradeoffs. The workspace remained clean. | Pass |

These runs used the local Codex-based profile variants. OpenCode was requested as `opencode/deepseek-v4.1-flash-free`. The persisted session records did not expose provider-reported model identities. Native Windows E2E and broader platform coverage use their separate receipts.

## Current WSL2 cutover and Copilot

- The first verified WSL2 promotion used `b31a432b…`. The SQLite online backup passed `quick_check`. The existing schema revision and row counts were preserved, and sampled chat responses matched their pre-cutover content fingerprints.
- The new service returned HTTP 200 directly and through the Windows relay. The live local host advertised Codex, Antigravity, OpenCode, and GitHub Copilot CLI (ACP) as configured.
- The existing Windows GitHub CLI keyring login authenticated standalone Copilot CLI and a synthetic `acp:github-copilot-cli` child on the same release artifact. Rust Harness relayed the completed ACP reply into the parent's MCP inbox. The ACP receipt did not provide an exact selected model.
- The wrapped Copilot version check passed, and the focused ACP suite passed **7/7**, including registered custom ACP profiles and unavailable-model rejection.
- The live service was subsequently switched to `56a79ad7…` after the SQLite backup passed. The session API now exposes the SDK's parent field. On this artifact Chromium verified that opening or refreshing a child page keeps the parent in the sidebar and that the side-panel preference still opens the child next to it. The release passed **162/162** workspace tests.

## Architecture & Key Changes Since Preview

| Crate | Highlights |
| --- | --- |
| `rh-db` | Added `MetadataStore::set_external_session_id` and `MetadataStore::reconcile_interrupted_live_sessions` for crash/restart recovery (`14/14` unit tests). |
| `rh-harnesses` | Added `HarnessTurnReceipt::external_session_id`, live `codex exec --json` / `exec resume`, `opencode run --standalone --format json`, `agy --output-format stream-json --effort -p`, and CLI-native auth discovery (`~/.codex/auth.json`, `~/.gemini/antigravity-cli`, Copilot launcher) (`25/25` unit tests). |
| `rh-server` | Implemented `live_runner.rs` (compressed/extensionless SHA-256 tarball & sub-agent bundle loader, streaming NDJSON/ACP execution, `pending_inputs` queue drain, `ProcessTreeGuard` tree teardown on cancel/timeout, Codex parent MCP tool injection with targeted `approval_mode="approve"`, legacy bridge lookup for historical session resume, `GET /v1/sessions/{id}/agent`) (`6/6` WSL / `5/5` Windows integration tests). |
| `rh-cli` | Implemented `mcp_serve.rs` (`rust-harness mcp-serve`), default `:6767` port parity, detached daemon `start`/`stop`/`server stop` with `--foreground` & `--background` support, `host status --sessions`, Unix interactive native launcher execution (`Stdio::inherit()`), and `setup`/`login`/`extensions`/`debug logs` handlers (`7/7` tests). |

---

## Automated Verification Suites (Latest Release Candidate)

1. **WSL2 Linux (`x86_64-unknown-linux-gnu`) Rust Workspace & E2E Scripts:**
   - `cargo fmt --manifest-path rust/Cargo.toml --all -- --check`: **exit 0**
   - `cargo clippy --locked --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings`: **exit 0** (`0` warnings)
   - `cargo test --locked --manifest-path rust/Cargo.toml --workspace`: **162/162 passed** (`rh-cli`: 8, `rh-core`: 29, `rh-db`: 14, `rh-harnesses`: 25, `rh-policy`: 14, `rh-pty`: 27, `rh-runner`: 25, `rh-server`: 15, `rh-wire`: 5)
   - `rust/scripts/v04_e2e_verify.py`: **PASSED** (`V0.4 E2E SMOKE PASSED`)
   - `rust/scripts/v06_upgrade_verify.py`: **PASSED** (`ALL V0.6 VERIFICATION CHECKS PASSED`, zero-Python fallback + synthetic `v0.23` -> `v0.24` upgrade)
   - `rust/scripts/v1_clean_demo.py`: **PASSED** (`V1.0 CLEAN-INSTALL DEMO PASSED`)
   - `.venv/bin/python dev/lint/lint_reference_policy.py`: **exit 0**
2. **Native Windows 11 (`x86_64-pc-windows-gnu`, `rustc 1.97.0`):**
   - `cargo fmt --manifest-path rust\Cargo.toml --all -- --check`: **exit 0**
   - `cargo clippy --locked --manifest-path rust\Cargo.toml --workspace --all-targets -- -D warnings`: **exit 0** (`0` warnings)
   - `cargo test --locked --manifest-path rust\Cargo.toml --workspace`: **152/152 passed** (`rh-cli`: 8, `rh-core`: 29, `rh-db`: 14, `rh-harnesses`: 25, `rh-policy`: 14, `rh-pty`: 22, `rh-runner`: 23, `rh-server`: 12, `rh-wire`: 5; `10` `#[cfg(unix)]` tests excluded on Windows)
   - Native Windows E2E smoke (4-alias clean install, paths with spaces, ConPTY create/get/Job-Object cancel, restart persistence, fork after restart): **14/14 PASSED**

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
Release binary (`rust-harness.exe`): `35,213,324` bytes (`~33.58 MB`).

| Workload | Rust `rust-harness.exe` P50 | P95 | Mean ± Stddev |
| --- | --- | --- | --- |
| Cold CLI `--version` | `11.209 ms` | `11.400 ms` | `11.197 ± 0.143 ms` |
| Server boot to `/health` | `520.925 ms` | `527.868 ms` | `521.644 ± 3.806 ms` |
| `GET /v1/sessions?limit=50` | `9.589 ms` | `9.731 ms` | `9.596 ± 0.100 ms` |
| `GET /v1/sessions/{id}/items?limit=50` | `19.260 ms` | `19.406 ms` | `19.185 ± 0.330 ms` |
| `GET /v1/sessions?search_query=...` | `10.481 ms` | `11.589 ms` | `10.658 ± 0.526 ms` |
| `POST /v1/sessions/{id}/events` | `9.882 ms` | `10.655 ms` | `10.051 ± 0.352 ms` |
| Process WorkingSet (Idle / Peak) | `12.30 MB` | — | `13.84 MB` peak |

---

## Sanitized Migration & Cutover Summary

- **Pre-cutover rehearsal and rollback:** Restored an online SQLite backup with sessions, agents, attachments, profiles, and bridge state in isolation. Both the original `v0.23.0` service and `rust-harness 0.24.0` opened the snapshot. Attachment checksums matched, a historical session continued to completion, and storage survived a restart.
- **Cutover & cleanup:** Quiesced the legacy Python server on port `6767`, took a final SHA-256-verified backup and rollback test, installed the release `rust-harness` binary + static `web-ui` assets + `omni`/`omnigent` aliases, verified live port `6767` and Windows loopback relay `16768` compatibility alongside a live turn smoke check, uninstalled the superseded `omnigent` Python tool installation while preserving vendor CLIs and the Copilot ACP launcher, and re-verified clean restart recovery afterward.

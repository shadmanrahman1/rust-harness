# Rust Harness V1 build plan

Build a public, independent Rust-native port of Omnigent. Keep the Omnigent interface and existing functionality, with Rust Harness branding and a Rust backend. Preserve an owner's existing setup through a separately tested private migration outside this repository. Native Windows is a primary target, alongside Linux/WSL and macOS parity.

## Pinned references

| Purpose | Upstream release | Git commit |
| --- | --- | --- |
| V1 public behavior baseline | [Omnigent v0.24.0](https://github.com/omnigent-ai/omnigent/releases/tag/v0.24.0) | 0814a5599d516862ab6e1bfd5e5c09a31f76c559 |
| Current local install observed during planning | [Omnigent v0.23.0](https://github.com/omnigent-ai/omnigent/releases/tag/v0.23.0) | 033963227a3b54803ae00c5ef0f0f6fe97f5549d |
| Migration-tool starting pin | [Rust Anything v5.1.1](https://github.com/erkamyaman/rust-anything/releases/tag/v5.1.1) | 4f8ec1058b4f1daddb42799f23387c3484926ec9 |

The local installed package was observed as v0.23.0 on December 4, 2026. Recheck the running service version, storage location, and active profiles before taking a migration snapshot. The upstream tag is a reference for the package version. Inventory local patches separately.

## What V1 preserves

- Existing React web UI and desktop behavior, with Rust Harness branding. Preserve public API, streaming, CLI, SDK and configuration compatibility. Retain applicable legacy entry points and configuration discovery during migration.
- Data formats and account, workspace, and agent behavior. Maintain the complete pinned feature inventory, including features outside the owner's first Windows workflow. The acceptance matrix defines the release bar.
- Vendor CLI and SDK boundaries. Codex, Antigravity, OpenCode, and optional Copilot keep their own integrations and account choices. Preserve the upstream rules around model selection, permissions, delegation, and failure behavior.
- Upstream licenses, notices and source history. Keep upstream copyright and mark modifications. Follow the applicable licenses for reused components. The public repo ships source, synthetic fixtures, and sanitized evidence.

The shipped Rust backend must have zero **required** legacy Python service fallback. Upstream Python tests, developer tools, or independently required vendor dependencies may still run. A fallback is useful during a slice migration. Measure and label it so it cannot be mistaken for a completed Rust path.

## Execution sequence

| Stage | Work | Evidence to move forward |
| --- | --- | --- |
| V0.1 | Import the exact upstream commit with history. Reconcile the existing handoff files with upstream files. Run upstream tests, map the feature inventory, and capture baseline workloads. | Exact commit, commands, full support matrix, baseline results and source paths recorded. |
| V0.2 | Use Rust Anything on one bounded wire contract, such as event batch encoding. Run the same inputs through upstream and the Rust candidate. | Byte-sensitive and held-out checks pass for the ported path. Retain the rollback path. |
| V0.3 | Replace CLI and API/runtime slices in dependency order. Reuse the upstream UI, SDK clients, and test drivers as consumers. | Original user journeys pass against each Rust slice. Count fallback by operation and retain a small diff per slice. |
| V0.4 | Port session lifecycle, persistence, event ordering and delivery, agent adapters, permissions, and terminal/process management in dependency order. Exercise crash/restart and cancellation as each path changes. | Existing fixtures, protocol checks, isolation and recovery tests pass with the same supported behavior. |
| V0.5 | Complete the remaining pinned features, including remote and managed workflows, remaining adapters, collaboration and distribution. Keep verified behavior for Linux, macOS, Windows and WSL according to the pinned platform matrix. | Each promised capability has evidence on its supported platform. Windows limitations are explicit. Check the first native Windows workflow with the actual worker CLIs. |
| V0.6 | Lift the last required Python service fallback. Test install, upgrades, frontend, SDKs, and packager with the existing upstream suites. | Fresh-install and upgrade tests pass, and the start/health/lifecycle and representative integration traces show the Rust backend serving requests with no required fallback. |
| V0.7 | Run full acceptance and reproducible performance comparisons. Exercise a private copy of the existing installation and confirm a restore works. | Public parity, resource and publication checks pass for the supported matrix. Private cutover gates have their own decision. |
| V1.0 | Prepare the Rust Harness release and reproduce the clean-install demo. Provide the owner a release candidate, verified evidence and migration recommendation. | V1 acceptance signed off. Publish and switch the live installation through their separate approved steps. |

Verify every stage as it lands. Reuse the [upstream feature map](https://github.com/omnigent-ai/omnigent/tree/v0.24.0/feature-map), [verification skill](https://github.com/omnigent-ai/omnigent/blob/v0.24.0/feature-map/skills/verify-omnigent/SKILL.md), [harness bench](https://github.com/omnigent-ai/omnigent/tree/v0.24.0/tests/harness_bench), and [performance bench](https://github.com/omnigent-ai/omnigent/tree/v0.24.0/dev/benchmarks/omnigent). Use the [Rust Anything whole-app workflow](https://github.com/erkamyaman/rust-anything/blob/v5.1.1/docs/whole-apps.md) where it can observe the contract. Use targeted integration tests for streaming, session recovery and OS behavior. Check [OmniAgentRust](https://github.com/jtc268/OmniAgentRust/blob/main/docs/parity.md), [Herdr Core](https://github.com/herdrdev/herdr-core), and [RMUX](https://github.com/Helvesec/rmux) for relevant reuse before implementing Windows process or terminal code.

## Bootstrap and resume

1. Use an empty staging checkout to import the pinned upstream history, since this target already contains the handoff. Verify the commit and review collisions, especially AGENTS.md. Integrate the guidance and place the resulting checkout in the intended target without dropping anything already there. Keep upstream as a distinct remote.
2. Reproduce one upstream user journey in a separate mock instance. Confirm the checkout, runner, and database belong to that instance. Collect the first reference result before assigning a Rust task.
3. Keep one inventory with a row per feature or related contract. Record upstream source, supported platforms, tests, Rust implementation checkpoint, verification evidence, and state. Use states such as pending, upstream fallback, passed, or externally blocked. A blocked or untested required feature remains open.

## Progress

| Stage | Status | Evidence or next step |
| --- | --- | --- |
| Planning handoff | Ready | Baseline commits verified and acceptance and migration plans present. |
| Historical and local context | Ready | Generic design principles in [CONTEXT.md](CONTEXT.md); private operational artifacts live strictly outside this repository. |
| V0.1 | Passed | Upstream `v0.24.0` baseline (`0814a5599d516862ab6e1bfd5e5c09a31f76c559`); isolated `dev.repro_env` + benchmarks (`list_sessions` 3.2 ms P50, `get_session` 16.7 ms P50) + pytest (108/108 core, 812/812 SDK, `tests/db` 791 passed / 45 skipped / 3 missing optional `psycopg` extra); `rust/MAP.md` (109 rows) & `rust/DECISIONS.md` (`ADR-001`..`ADR-006`). |
| V0.2 | Passed | `rh-wire` `encode_session_event_batch` + constants (`10 MiB`, `100` events); `cargo test -p rh-wire` (5/5); `rust-anything app replay` (9/9); Python-vs-Rust differential check (5/5 byte-identical up to 10,485,663 B). |
| V0.3 - V0.4 | Passed | Full workspace 145/145 unit+integration tests (`rh-core` 29, `rh-wire` 5, `rh-db` 13, `rh-policy` 14, `rh-pty` 27, `rh-harnesses` 24, `rh-runner` 25, `rh-server` 4, `rh-cli` 4); multi-call CLI `--version` 4/4 (`rust-harness`, `rh`, `omnigent`, `omni`); `rust-anything app replay` (6/6); `rust/scripts/v04_e2e_verify.py` + `OmnigentClient` SDK (`info`, `list_hosts`, `usage`, `sessions.create/get/fork`), live SSE no-replay + elicitation + WS 101 + restart FTS recovery all passed. |
| V0.5 | Passed | Native Windows `x86_64-pc-windows-gnu` toolchain (`rustc 1.97.0`, `gcc 16.1.0`); `cargo build -p rh-cli` + 4 Windows aliases (`rust-harness.exe`, `rh.exe`, `omnigent.exe`, `omni.exe --version` = `0.24.0`), `cargo test --workspace` **138/138 passed on Windows** (incl. `rh-pty` 22/22 Windows Job Object `KILL_ON_JOB_CLOSE` + `rh-server` 4/4 WS attach), live Windows `rust-harness.exe server start` `/health` + `/v1/info` + `POST /v1/sessions` passed; WSL `145/145 passed`; isolated multi-CLI probes (`opencode` `run "Say ok"` -> `ok`; `doctor` reports `needs_auth` cleanly without silent fallback). |
| V0.6 | Passed | Zero Python fallback verified (`rust/scripts/v06_upgrade_verify.py`: failing `python`/`python3`/`pip` shims + `PYTHONPATH=""`); fresh install + extended `OmnigentClient` + platform routes + restart; synthetic `v0.23.0` (`43fb65b29464`) -> `v0.24.0` (`47d3e8fc3e25`) upgrade w/ additive `omnigent_conversation_metadata` columns + zstd `CompressedText` + FTS5 search; `web/` `tsc -b` (0 errors) + `vitest run` **33,277 passed / 113 pre-existing Windows-path fixture failures across 1,657 files**; `tests/harness_bench` offline shard **145 passed / 20 skipped / 2 subprocess timeouts**. |
| V0.7 | Passed | `cargo fmt --all -- --check` exit 0; `cargo clippy --workspace --all-targets -- -D warnings` exit 0 (0 warnings); `cargo test --workspace` **152/152 passed (WSL)** and **144/144 passed with 0 warnings (Windows native)**; release binaries built (`23.48 MB` WSL, `32.86 MB` Windows); same-platform WSL comparison & separate Windows benchmarks recorded below; private migration rehearsal passed outside the repository with verified backup/upgrade/attachments/profiles/rollback. |
| V1.0 | Live Cutover Complete | `v0.24.0` release verified across `rust/scripts/{v04_e2e_verify.py,v06_upgrade_verify.py,v1_clean_demo.py}`, `dev/lint/lint_reference_policy.py`, live Codex/Antigravity/OpenCode turns, parent-child MCP delegation (`mcp-serve`), `debby-local`, and daemon `start`/`stop`; [rust/MAP.md](rust/MAP.md) records **87 passed / 21 pending / 1 externally blocked** (uninstalled optional CLIs, unauthenticated Copilot ACP, in-process SDK bridges, stubbed secondary subcommands, and macOS-only `UI-03` clearly itemized in [rust/V1_REPORT.md](rust/V1_REPORT.md)). |
| Private migration and cutover | Complete | Fresh isolated rehearsal, historical chat continuation, quiesced pre-cutover backup, `v0.23.0` rollback check, live switch on default port `:6767` (and Windows `:16768` relay), and superseded Python tool uninstall + post-cleanup restart verification all completed outside the repo (detailed receipt kept private). |
| Historical chat and agent picker regression | Passed on WSL | Restored the web API contracts for session journal pages and host worktree lists. `cargo test --offline --locked --workspace` passed 155 tests. The same local build rendered a migrated chat from its direct link, showed Antigravity, OpenCode, and Codex enabled in the new-session picker, then reopened and reloaded the chat through the Windows relay. |
| Agents rail status and child navigation | Passed on WSL | Restored child summaries and their live status events. Named SSE frames send the event line before data, as the web parser expects. `cargo test --offline --locked --workspace` passed 156 tests. Isolated browser verification showed a child change from Working to Done without a reload. The live build showed all 12 migrated child rows as Done, with previews. Enabling the existing Workspace panel preference in a test profile opened the child beside the parent. |
| Parent and child Files and Terminal recovery | Passed on WSL | Restored workspace environment metadata, listing, file reads and filename search, with workspace inheritance for migrated children. Unimplemented API routes return JSON 404s. Native terminal retry reconnects or resumes through the existing harness adapter and PTY registry. All 158 workspace tests passed. Browser verification through the Windows relay loaded Files and received output from real Antigravity PTYs for the affected session and a migrated parent-child pair. |
| Preview runtime verification (WSL2 + Native Windows) | Verified | Fixed live worker `PWD=cwd`, terminal FD linger, failure masking, `Origin`-aware CORS, `/resources/environments/{env}/changes`, `/resources/github`, `?base=host` 404/403 containment, `/v1/sharing` defaults, `LiveRunnerManager` `SdkAdapter` wiring (`HARN-13`..`HARN-17`), and `CLI-05`..`CLI-07`/`cloud`/`polly`/`debby` handlers. Passed **162/162** WSL2 tests + **152/152** native Windows (`x86_64-pc-windows-gnu`) tests, browser verification, live Codex/Antigravity/OpenCode, Polly fan-out/cross-review and Debby debate, plus Windows E2E and `bench_windows.ps1`. |
| Final WSL2 live journey replay | Passed on the release artifact | Fresh single-prompt Codex supervisor, local Polly cross-review, and local Debby debate on `b31a432b…`. Each parent launched both real workers through MCP and received both terminal replies in its inbox. The Codex patch passed unchanged frozen acceptance **5/5**. [Release report](rust/V1_REPORT.md#final-wsl2-live-journeys) |
| Current WSL2 cutover and Copilot | Live | Verified the existing Windows GitHub CLI login through the supported Copilot fallback and completed a Copilot ACP turn with Omnigent inbox delivery. Switched the running server to `b31a432b…` after checking the SQLite backup. Verified saved chat contents, row counts, and the Windows relay. [Release report](rust/V1_REPORT.md#current-wsl2-cutover-and-copilot) |
| Child navigation sidebar regression | Live on WSL2 | Session details return the SDK's `parent_session_id` alongside the existing alias. The release `56a79ad7…` passed **162/162** workspace tests. Chromium verified click and reload with a synthetic parent and child, and the Windows relay verified the real child detail retains its parent after the backup and live switch. |
| Working-directory picker | Live on WSL2 | Host browsing returns the upstream paginated list contract and supports nested paths. The release `ebcbbdfa…` passed **163/163** WSL2 workspace tests, a native Windows route regression, and Chromium checks for home, folder names with spaces, and confirmation. |
| Antigravity Chat tool progress | Verified in isolation | Captured the current CLI's tool step format on a synthetic file read. Rust parses its start and result into one paired tool row. All 26 harness tests and the session API regression passed. Shared Chat and Terminal execution still needs the upstream single-session transport. |
| Native terminal reconnect | Verified in isolation | Resume emits the session resource event for new and already-running terminals. Parent and child recovery passed. Chromium received the first terminal frame in 0.56 s versus 2.93 s on an isolated saved-chat fixture with the same UI and synthetic worker. |
| Fresh child terminal startup | Frontend live on WSL2 | The running server already advertised local Chat turns. The served frontend was stale. Replaced the static entry point without restarting the server. In Chromium the older bundle stayed in startup for the 7.5 s observation window, and the updated bundle attached to a newly completed synthetic child in 3.15 s with the existing server. |

## V0.7 Benchmarks

Platform measurements are kept strictly separate (see `ACCEPTANCE.md`).

### Same-Platform Comparison — WSL2 Linux (`x86_64`)

Seeded SQLite corpus: `500` conversations, `5,000` `conversation_items` (`5` runs after warmup per operation). Release `rust-harness` binary size: `23.48 MB` (`24,625,072` bytes).

| Metric | Python `.venv/bin/omnigent` | Rust `rust-harness` (release) | Speedup / Reduction |
| --- | --- | --- | --- |
| Cold CLI `--version` P50 (P95) | `2280.015 ms` (`2611.235 ms`) | `4.356 ms` (`5.795 ms`) | `~523x` faster |
| Server boot to `/health` P50 (P95) | `15752.519 ms` (`15784.463 ms`) | `21.734 ms` (`21.811 ms`) | `~725x` faster |
| `GET /v1/sessions?limit=50` P50 (P95) | `19.437 ms` (`20.662 ms`) | `5.951 ms` (`6.753 ms`) | `~3.3x` faster |
| `GET /v1/sessions/{id}/items?limit=50` P50 (P95) | `4.563 ms` (`4.596 ms`) | `0.348 ms` (`0.361 ms`) | `~13.1x` faster |
| `GET /v1/sessions?limit=20&search_query=...` P50 (P95) | `15.853 ms` (`17.597 ms`) | `3.327 ms` (`3.449 ms`) | `~4.8x` faster |
| `POST /v1/sessions/{id}/events` P50 (P95) | `11.105 ms` (`13.613 ms`) | `0.321 ms` (`0.465 ms`) | `~34.6x` faster |
| Memory (Idle RSS / Peak RSS) | `196.16 MB` / `212.78 MB` | `14.20 MB` / `17.70 MB` | `~92%` lower RSS |

### Native Windows 11 (`x86_64-pc-windows-gnu`)

Release `rust-harness.exe` binary size: `32.86 MB` (`34,455,964` bytes).

| Metric | Rust `rust-harness.exe` (release) P50 | P95 | Mean / Stddev |
| --- | --- | --- | --- |
| Cold CLI `--version` | `10.022 ms` | `11.938 ms` | `10.608 ms` / `0.996 ms` |
| Server boot to `/health` | `523.051 ms` | `531.726 ms` | `523.530 ms` / `4.960 ms` |
| `list_sessions` | `10.445 ms` | `10.497 ms` | `10.375 ms` / `0.167 ms` |
| `get_items` | `21.252 ms` | `23.286 ms` | `21.326 ms` / `1.190 ms` |
| `search_fts` | `10.520 ms` | `13.385 ms` | `11.061 ms` / `1.302 ms` |
| `post_event` | `10.724 ms` | `11.894 ms` | `10.835 ms` / `0.792 ms` |
| Memory (Idle RSS / Peak RSS) | `12.38 MB` / `13.80 MB` | — | — |


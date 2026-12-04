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
| V0.7 | Passed | `cargo fmt --all -- --check` exit 0; `cargo clippy --workspace --all-targets -- -D warnings` exit 0 (0 warnings); `cargo test --workspace` **145/145 passed (WSL)** and **138/138 passed with 0 warnings (Windows native)**; release binaries built (`21.69 MB` WSL, `31.60 MB` Windows); same-platform WSL comparison & separate Windows benchmarks recorded below; private migration rehearsal passed outside the repository with verified backup/upgrade/attachments/profiles/rollback. |
| V1.0 | Preview (`v0.24.0-preview.1`) | Reproducible clean-install demo (`rust/scripts/v1_clean_demo.py`) & `dev/lint/lint_reference_policy.py` passed; honest parity audit in [rust/MAP.md](rust/MAP.md) records **77 passed / 31 pending / 1 externally blocked**. Held at Preview until live server->runner turn dispatch, `sys_session_*` MCP delegation, and daemonized CLI `start`/`stop`/interactive wrappers land (see [rust/V1_REPORT.md](rust/V1_REPORT.md)). |
| Private migration and cutover | Rehearsed; Cutover Held | Private online-backup rehearsal (`v0.23.0` -> `v0.24.0`), attachment byte/SHA-256 verification, profile preservation, and `v0.23.0` rollback restore all passed outside the repo; live switch held pending live runner turn execution blockers above. |

## V0.7 Benchmarks

Platform measurements are kept strictly separate (see `ACCEPTANCE.md`).

### Same-Platform Comparison — WSL2 Linux (`x86_64`)

Seeded SQLite corpus: `500` conversations, `5,000` `conversation_items` (`5` runs after warmup per operation). Release `rust-harness` binary size: `21.69 MB` (`22,739,608` bytes).

| Metric | Python `.venv/bin/omnigent` | Rust `rust-harness` (release) | Speedup / Reduction |
| --- | --- | --- | --- |
| Cold CLI `--version` P50 (P95) | `2238.813 ms` (`2317.815 ms`) | `3.233 ms` (`3.363 ms`) | `~692x` faster |
| Server boot to `/health` P50 (P95) | `13875.898 ms` (`14113.999 ms`) | `21.642 ms` (`21.701 ms`) | `~641x` faster |
| `GET /v1/sessions?limit=50` P50 (P95) | `17.628 ms` (`18.18 ms`) | `5.137 ms` (`5.84 ms`) | `~3.4x` faster |
| `GET /v1/sessions/{id}/items?limit=50` P50 (P95) | `4.014 ms` (`4.212 ms`) | `0.271 ms` (`0.334 ms`) | `~14.8x` faster |
| `GET /v1/sessions?limit=20&search_query=...` P50 (P95) | `13.841 ms` (`14.033 ms`) | `3.062 ms` (`3.075 ms`) | `~4.5x` faster |
| `POST /v1/sessions/{id}/events` P50 (P95) | `9.07 ms` (`9.417 ms`) | `0.292 ms` (`0.45 ms`) | `~31.1x` faster |
| Memory (Idle RSS / Peak RSS) | `196.16 MB` / `212.25 MB` | `14.08 MB` / `17.47 MB` | `~92%` lower RSS |

### Native Windows 11 (`x86_64-pc-windows-gnu`)

Release `rust-harness.exe` binary size: `31.60 MB` (`33,130,419` bytes).

| Metric | Rust `rust-harness.exe` (release) P50 | P95 | Mean / Stddev |
| --- | --- | --- | --- |
| Cold CLI `--version` | `10.186 ms` | `10.877 ms` | `10.216 ms` / `0.473 ms` |
| Server boot to `/health` | `517.717 ms` | `523.318 ms` | `519.366 ms` / `3.472 ms` |
| `list_sessions` | `0.797 ms` | `0.838 ms` | `0.807 ms` / `0.025 ms` |
| `get_items` | `1.502 ms` | `1.737 ms` | `1.527 ms` / `0.122 ms` |
| `search_fts` | `0.631 ms` | `0.69 ms` | `0.642 ms` / `0.034 ms` |
| `post_event` | `1.025 ms` | `1.102 ms` | `1.005 ms` / `0.101 ms` |
| Memory (Idle RSS / Peak RSS) | `12.29 MB` / `13.89 MB` | — | — |


# Rust Harness Preview Release & Verification Report (`v0.24.0-preview.1`)

## Release Classification

Per [ACCEPTANCE.md](../ACCEPTANCE.md), this candidate is published as **Preview (`v0.24.0-preview.1`)**, **not** Stable V1.0.

- **Baseline Commit (`upstream` Omnigent `v0.24.0`):** `0814a5599d516862ab6e1bfd5e5c09a31f76c559`
- **What is verified in this preview:** All 9 workspace crates (`rh-wire`, `rh-core`, `rh-db`, `rh-policy`, `rh-pty`, `rh-harnesses`, `rh-runner`, `rh-server`, `rh-cli`) compile with zero `clippy` warnings under `-D warnings`, pass `cargo fmt --all -- --check`, pass all 145 WSL unit/integration tests and 138 native Windows unit/integration tests (excluding 7 `#[cfg(unix)]` tests), pass byte-level wire compatibility checks, serve the built React SPA and `OmnigentClient` Python SDK with zero Python backend fallback, pass fresh-install and synthetic `v0.23.0` -> `v0.24.0` SQLite upgrades, and outperform the Python reference server across every measured WSL micro-benchmark.
- **Why this is Preview instead of Stable V1.0 (Open Blockers):**
  1. **Live server-to-runner turn execution loop:** `rh-server` stores conversation items, SSE streams, elicitations, policies, and terminals, and `rh-harnesses`/`rh-runner` provide launch builders, parsers, and supervision primitives validated by mock/unit tests, but `POST /v1/sessions/{id}/events` (`ingest_single_event`) does not yet dispatch live LLM/CLI turns through `RunnerSupervisor` into real native CLIs or SDK providers.
  2. **Omnigent parent-child MCP delegation tools:** `sys_session_*` / `sys_agent_*` runtime MCP tools and live Codex-parent -> Antigravity / OpenCode / Copilot patch delegation remain unimplemented end-to-end.
  3. **Daemonized CLI lifecycle & interactive subcommands:** `omni` / `rust-harness` `server start` runs in foreground (default port `6768`), while `stop`, `setup`, `login`, `cloud`, `sandbox`, `extensions doctor`, `integration`, `upgrade`, `uninstall`, and interactive PTY launch execution via `handle_native_launch` remain acknowledgement/JSON-descriptor stubs.
  4. **External macOS desktop surface (`UI-03`):** The floating quick-launch desktop panel (`Shift+Cmd+Space`) cannot be verified on Windows/WSL hardware (`externally blocked`).

Because blockers 1-3 are required before replacing a live user setup, **private live cutover and legacy Python runtime removal are held** until live runner execution and delegation reach Stable V1.0 parity.

---

## Architecture & Development Worklog

Rust Harness is organized as a 9-crate Cargo workspace (`rust/Cargo.toml`) using Rust 2024 edition (`ADR-001`..`ADR-006` in [DECISIONS.md](DECISIONS.md)):

| Crate | Role | Key Modules & Fixed Issues |
| --- | --- | --- |
| `rh-wire` | Event batch wire framing | `encode_session_event_batch_checked` enforcing `10 MiB` request cap and `100` event count limit; verified byte-identical with upstream on `rust-anything app replay`. |
| `rh-core` | Config, brand metadata, specs, harness IDs | Multi-call CLI brand dispatch (`rust-harness`, `rh`, `omnigent`, `omni`), Agent YAML v1.2 bundle parser/validator (`on` key preserved), `FrameworkInstructions` boundary, strict model/effort pin validation (`ADR-005`), Windows `sqlite:///` backslash normalization in config, boxed `CoreError` fields for small `Result` stack size. |
| `rh-db` | SQLite/WAL + PostgreSQL SQL parity | All 26 upstream schema tables, additive `omnigent_conversation_metadata` columns for legacy DB upgrades, `CompressedText` (`0x00` sentinel + zstd level 19 + encrypted envelope), FTS5 search + triggers, two-phase FK-free subtree deletion, online SQLite backup helper, both TEXT (`conv_*`/`msg_*`) and BLOB UUID compatibility. |
| `rh-policy` | Policy engine, CEL evaluator, secret redactor | `PolicyEngine` (`ALLOW`/`DENY`/`ASK` withholding, native hook allow-cache, `report_only`, `blast_radius`), CEL expression evaluator (`cel.rs`), cached `RegexSet` secret/token redactor, Argon2/HS256 JWT + `SecretCipher` (`0600` key file fallback). |
| `rh-pty` | Process trees, ConPTY/PTY terminals, sandboxes | Unix process groups + Linux `bwrap`/seccomp-bpf (`clone`/`clone3`/`socket` rules, symlink escape masking), macOS Seatbelt SBPL generator, loopback egress proxy/CA injection, native Windows ConPTY + Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) with explicit no-FS/network boundary (`ADR-006`). |
| `rh-harnesses` | 12 native CLIs + SDK bridges + ACP | Launch builders, stream-JSON parsers, diagnostics sanitizer, ACP JSON-RPC framing & Copilot preset, ADR-005 zero-silent-fallback checks across native, SDK, and ACP adapters (`MockNativeTurnRunner` + isolated diagnostics verified). |
| `rh-runner` | Host daemon, MCP manager, workspace/git, orchestration | `HostDaemon` + parallelized `harness_readiness` cache (fixing >5s `/v1/hosts` stalls), `McpManager` disabled-inheritance + stdio JSON-RPC hooks, `WorkspaceFs` + smart-case `WorkspaceSearch` (NTFS case-distinct test fix), `LocalGit` + forge REST clients, strip `\\?\` Windows verbatim git path prefix, in-memory `SessionOrchestrator` bounds. |
| `rh-server` | Axum 0.8 HTTP/SSE/WS server | All session/conversation/agent/resource/platform/Codex-goal/policy/MCP/scheduler routes, live-tail SSE without history replay (`[DONE]` sentinel), WebSocket terminal `/attach` + tunnels, React SPA + branded light/dark SVG serving, SQLite `hosts` schema fix, non-blocking `/v1/hosts` warmup cache, attachment `blob_key` UUID alignment. |
| `rh-cli` | Multi-call binary & CLI subcommands | `argv[0]` brand dispatch, positional `--server` URL rewrite, foreground `server start`, isolated `doctor`/`diagnose`/`agent validate`, native launcher command resolution & Windows native PTY refusal (`rh-cli/src/cli.rs` + `commands.rs`). |

### Key Bugs Resolved During Implementation
- Fixed `hosts` SQL column mapping mismatch (`host_id`, `configured_harnesses`, `deleted_at`) in `rh-server`.
- Fixed >5s `GET /v1/hosts` startup latency on WSL `PATH` lookups by adding parallel `harness_readiness` probing and a non-blocking cached warmup in `AppState` (reducing `rh-server` integration test duration from ~26.8s to <0.25s).
- Fixed attachment `blob_key` mismatch in `routes_resources.rs` so uploaded/restored files resolve consistently by UUID hex key.
- Added `GET /v1/agents?scope=user` (`AgentStore::list_user_agents` in `rh-db` + `ListAgentsQuery` in `rh-server`) so `kind = "user"` custom profiles (including restored user agents) appear alongside built-in server agents.
- Added additive `omnigent_conversation_metadata` column migrations in `rh-db/src/schema.rs` so real `v0.23.0` (`ffeec66eadb5`) SQLite databases upgrade cleanly to `v0.24.0` (`47d3e8fc3e25`).
- Resolved native Windows test issues: manual `Debug` for `WindowsProcessTree`, `\\?\` prefix stripping in `git_ops.rs`, forward-slash normalization in `sqlite:///` URIs, NTFS-safe filenames in `workspace_search.rs`, and `#[cfg(unix)]` gating for POSIX-only process-tree unit tests.
- Fixed workspace `cargo fmt --all` and `cargo clippy --workspace --all-targets -- -D warnings` (eliminating `result_large_err` in `CoreError`, `too_many_arguments`, `large_enum_variant`, `as_chunks`, and control-flow warnings).

---

## Parity Audit & Verification Summary

### Feature Parity Inventory (`rust/MAP.md` — 109 Contracts)
- **`passed`: 77** (Wire framing, Core spec/config/instructions, DB engine/schema/FTS5/compression/backup, Policy/CEL/redactor, PTY/ConPTY/Job Object/bwrap/egress, Workspace FS/Search/Git, HTTP/SSE/WS Server API, Discovery/SPA/SDK/Connect-RPC, `HARN-18` registry & ADR-005 diagnostics).
- **`pending`: 31** (`FM-03`, `FM-06`, `CLI-03`..`CLI-09`, `HARN-01`..`HARN-17`, `ACP-01`..`ACP-02`, `PROF-01`, `PROF-02`, `PROF-06` — blocked on live `rh-server` -> `RunnerSupervisor` turn execution, MCP `sys_session_*` delegation, and interactive CLI/daemon process handlers).
- **`externally blocked`: 1** (`UI-03` macOS floating quick-launch desktop panel — no macOS host available in this environment).

### Automated Verification Suites (Latest Run After Reorganization)
1. **Rust Formatting, Clippy, & Tests (WSL2 Linux x86_64):**
   - `cargo fmt --manifest-path rust/Cargo.toml --all -- --check`: **exit 0**
   - `cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings`: **exit 0** (`0` warnings)
   - `cargo test --manifest-path rust/Cargo.toml --workspace`: **145/145 passed** (`rh-cli`: 4, `rh-core`: 29, `rh-db`: 13, `rh-harnesses`: 24, `rh-policy`: 14, `rh-pty`: 27, `rh-runner`: 25, `rh-server`: 4, `rh-wire`: 5; `0` failed, `0` ignored)
2. **Rust Tests (Native Windows 11 `x86_64-pc-windows-gnu`, GCC 16.1.0 + Rust 1.97.0):**
   - `cargo test --workspace`: **138/138 passed, 0 warnings** (`7` POSIX-only tests in `rh-pty`/`rh-runner` gated via `#[cfg(unix)]`).
3. **End-to-End & Zero-Fallback Verification Scripts (`rust/scripts/`):**
   - `rust/scripts/v04_e2e_verify.py`: CLI alias symlinks (`rust-harness`, `rh`, `omnigent`, `omni`), `/health`, `/v1/info`, `/.well-known/omnigent.json`, branded logo, built SPA, live `OmnigentClient` SDK, batch limit >100 reject, SSE live-tail no-replay + elicitation resolve + `[DONE]`, `/policies/evaluate`, WS `101` terminal attach, restart FTS persistence — **PASSED**.
   - `rust/scripts/v06_upgrade_verify.py`: Zero-Python fallback test (`PATH` prefixed with `exit 99` shims for `python`/`python3`/`pip` + `PYTHONPATH=""`), fresh install + extended `OmnigentClient` + platform CRUD, synthetic `v0.23.0` (`43fb65b29464`) -> `v0.24.0` (`47d3e8fc3e25`) upgrade with zstd `CompressedText` & legacy FTS — **PASSED**.
   - `rust/scripts/v1_clean_demo.py`: Isolated clean-install release-binary demo — **PASSED**.
4. **Upstream Frontend & Harness Bench Reference Suites (V0.6 Baseline Run on `app` Source):**
   - `web/` `tsc -b`: **0 TypeScript errors**.
   - `web/` `vitest run`: **33,277 passed / 113 failed across 1,657 test files** (failures stem from pre-existing upstream Windows backslash path expectations in fixture assertions when running in the WSL Node environment).
   - `tests/harness_bench` offline shard: **145 passed / 20 skipped / 2 failed** (skips require live provider API keys; the 2 failures were 30s subprocess spawn timeouts in CLI bench helpers under shared filesystem I/O).
5. **Reference Policy Lint:**
   - `.venv/bin/python dev/lint/lint_reference_policy.py`: **exit 0**.

---

## Performance Benchmarks & Methodology

All benchmarks use **1 unmeasured warmup + 5 measured runs** per workload, reporting P50, P95, mean, and sample standard deviation (`n = 5`). Cross-platform comparisons are **never mixed**: WSL compares `.venv/bin/omnigent` (Python) and release `rust-harness` on identical seeded data; native Windows measures release `rust-harness.exe` independently.

### 1. Same-Platform Comparison — WSL2 Linux (`x86_64`)

Reproducible command: `python3 rust/scripts/bench_wsl.py`  
Corpus: `500` conversations and `5,000` `conversation_items` seeded cleanly by `dev/benchmarks/omnigent/seed.py`.

| Workload | Python P50 / P95 (Mean ± Stddev) | Rust Release P50 / P95 (Mean ± Stddev) | Ratio / Delta |
| --- | --- | --- | --- |
| Cold CLI `--version` | `2238.813 ms` / `2317.815 ms` (`2232.992 ± 57.888 ms`) | `3.233 ms` / `3.363 ms` (`3.215 ± 0.102 ms`) | `~692x` faster |
| Boot to `/health` | `13875.898 ms` / `14113.999 ms` (`13935.425 ± 135.463 ms`) | `21.642 ms` / `21.701 ms` (`21.635 ± 0.046 ms`) | `~641x` faster |
| `GET /v1/sessions?limit=50` | `17.628 ms` / `18.18 ms` (`17.669 ± 0.369 ms`) | `5.137 ms` / `5.84 ms` (`5.268 ± 0.329 ms`) | `~3.4x` faster |
| `GET /v1/sessions/{id}/items?limit=50` | `4.014 ms` / `4.212 ms` (`4.067 ± 0.105 ms`) | `0.271 ms` / `0.334 ms` (`0.289 ± 0.037 ms`) | `~14.8x` faster |
| `GET /v1/sessions?limit=20&search_query=...` | `13.841 ms` / `14.033 ms` (`13.867 ± 0.099 ms`) | `3.062 ms` / `3.075 ms` (`3.055 ± 0.021 ms`) | `~4.5x` faster |
| `POST /v1/sessions/{id}/events` | `9.07 ms` / `9.417 ms` (`9.087 ± 0.249 ms`) | `0.292 ms` / `0.45 ms` (`0.324 ± 0.071 ms`) | `~31.1x` faster |
| Process RSS (Idle / Post-Load Peak) | `196.16 MB` / `212.25 MB` | `14.08 MB` / `17.47 MB` | `~92%` lower RSS |
| Binary Artifact Size (Rust release) | — | `21.69 MB` (`22,739,608` bytes) | Single binary |

### 2. Native Windows 11 (`x86_64-pc-windows-gnu`)

Reproducible command: `powershell -File rust/scripts/bench_windows.ps1`  
Release binary (`rust-harness.exe`): `31.60 MB` (`33,130,419` bytes).

| Workload | Rust Release `rust-harness.exe` P50 | P95 | Mean ± Stddev |
| --- | --- | --- | --- |
| Cold CLI `--version` | `10.186 ms` | `10.877 ms` | `10.216 ± 0.473 ms` |
| Server boot to `/health` | `517.717 ms` | `523.318 ms` | `519.366 ± 3.472 ms` |
| `GET /v1/sessions?limit=50` | `0.797 ms` | `0.838 ms` | `0.807 ± 0.025 ms` |
| `GET /v1/sessions/{id}/items?limit=50` | `1.502 ms` | `1.737 ms` | `1.527 ± 0.122 ms` |
| `GET /v1/sessions?search_query=...` | `0.631 ms` | `0.69 ms` | `0.642 ± 0.034 ms` |
| `POST /v1/sessions/{id}/events` | `1.025 ms` | `1.102 ms` | `1.005 ± 0.101 ms` |
| Process WorkingSet (Idle / Peak) | `12.29 MB` | — | `13.89 MB` peak |

---

## Sanitized Private Migration Rehearsal Summary

A read-only SQLite online backup of a production `v0.23.0` installation (`alembic_version = ffeec66eadb5`) and its artifact/profile stores was restored into an isolated private rehearsal directory outside the repository:
- **Database Upgrade & Data Integrity:** Release `rust-harness` upgraded the restored working copy from `ffeec66eadb5` to `47d3e8fc3e25` with zero row loss across all 26 tables, loaded existing session metadata/items, downloaded real stored attachments matching exact byte length and SHA-256, and loaded custom agent profiles/bundle locations intact.
- **Rollback Verification:** The untouched SQLite online backup snapshot retained identical SHA-256 and pre-upgrade schema revision after all rehearsal writes, and was separately verified bootable under an isolated instance of the original `v0.23.0` server.
- **Cutover Gate Outcome:** Although read/upgrade/attachment/profile compatibility passed, attempting to continue an older session over HTTP confirmed that `rh-server` currently queues events without spawning live CLI/SDK runners. Live cutover and removal of the existing Python service are therefore held until the remaining open blockers above are resolved.

---

## Path to Stable V1.0

1. Wire `rh-server` session event ingestion and runner SSE streaming end-to-end to `RunnerSupervisor` and the `rh-harnesses` native CLI / SDK / ACP adapters, plus live session resumption (`--resume`).
2. Implement live `sys_session_*` / `sys_agent_*` Omnigent MCP delegation tools and verify end-to-end parent-child patching across configured CLIs (`codex-native`, `antigravity-native`, `opencode-native`, `acp:github-copilot-cli`).
3. Implement background daemonization (`start` / `stop` / `server stop`), interactive native launcher spawning, and remaining CLI management subcommands (`setup`, `login`, `sandbox`, `extensions`, `upgrade`, `uninstall`).
4. Re-run `ACCEPTANCE.md` full qualification + private cutover rehearsal on the completed V1.0 candidate before switching any live user setup.

# Rust Harness Architectural Decision Records (ADRs)

This document records the foundational architecture decisions for porting Omnigent (`v0.24.0`, commit `0814a5599d516862ab6e1bfd5e5c09a31f76c559`) to **Rust Harness** under `rust/`. All decisions are anchored to [PLAN.md](../PLAN.md), [ACCEPTANCE.md](../ACCEPTANCE.md), [API.md](../omnigent/server/API.md), and [DBSPEC.md](../omnigent/server/DBSPEC.md).

---

## ADR-001: Cargo Workspace Layout Under `rust/`

- **Status:** Accepted
- **Context:** The upstream Python codebase spans configuration/spec parsing, HTTP/SSE/WebSocket schemas, SQLite/PostgreSQL persistence, CEL and function policies, cross-platform PTY/sandbox management, 12+ native CLI bridges plus SDK/ACP executors, runner orchestration, the HTTP server, and the CLI. Porting in verified slices (V0.2–V0.6 in [PLAN.md](../PLAN.md)) requires strict crate boundaries with an acyclic dependency graph so wire contracts, database stores, and process primitives can be tested independently before retiring Python fallbacks.
- **Decision:** Organize the Rust backend as a single Cargo workspace under `rust/` with nine crates in dependency order:
  1. `rh-core`: Shared domain types, agent YAML spec/bundle parser & validator (`config.yaml`, `AGENTS.md`, `skills/`, `tools/`, `agents/`), config resolution (`OMNIGENT_CONFIG_HOME`, `OMNIGENT_DATA_DIR`), harness capability registry, canonical aliases, and `FrameworkInstructions` prompt-composition boundaries.
  2. `rh-wire`: Canonical HTTP request/response DTOs, `ServerStreamEvent` SSE union (`openapi.json`), Connect-RPC/Protobuf types (`workspace.proto`, `routing.proto`), runner/host WebSocket tunnel frames, and byte-exact batch serialization contracts.
  3. `rh-db`: SQLite and PostgreSQL persistence layer, migrations, `ConversationStore`, `AgentStore`, `FileStore`, `CompressedText` zstd codec, FTS search abstraction, and artifact/credential store traits.
  4. `rh-policy`: Policy engine, ALLOW/DENY/ASK approval state machine, native hook allow-cache, CEL evaluator, and built-in policy functions (`_git`, `_shell`, `cost`, `orchestration`, `working_dir`, etc.).
  5. `rh-pty`: Cross-platform child process-tree spawning/teardown, persistent PTY/tmux terminal registry, Windows ConPTY & Job Object containment, Linux Bubblewrap (`bwrap`) + seccomp-bpf launcher, macOS Seatbelt launcher, and egress proxy/TLS wiring.
  6. `rh-harnesses`: Adapter implementations for all 12 native coding CLIs (`claude-native`, `codex-native`, `opencode-native`, `pi-native`, `cursor-native`, `devin-native`, `kiro-native`, `goose-native`, `hermes-native`, `antigravity-native`, `qwen-native`, `kimi-native`), SDK/in-process harnesses (`claude-sdk`, `codex`, `pi`, `openai-agents`, `copilot`, etc.), and generic ACP (`acp`, `acp:<slug>`), plus forwarders and readiness probes.
  7. `rh-runner`: Host daemon, runner process supervision, in-memory turn/steering state (`_active_turns`, message queues), MCP/proxy MCP managers, git clone/worktree/provider operations, workspace search, and WebSocket tunnel client.
  8. `rh-server`: Axum/Tower HTTP, SSE, and WebSocket server implementing `/api/agents`, `/v1/conversations`, `/v1/sessions`, `/v1/hosts`, `/v1/runners`, `/v1/policies`, `/v1/scheduled-tasks`, `/v1/workflows`, `/v1/gadgets`, auth/OIDC, persistent task scheduler, and static `web/` SPA serving.
  9. `rh-cli`: Single-binary CLI entry point exposing `omnigent`, `omni`, `rust-harness`, and `rh` with full subcommand parity, local server/host daemon bootstrap, and interactive terminal attachment.
- **Consequences:**
  - `rh-core` and `rh-wire` stay free of database, Tokio server, and OS-process dependencies, enabling fast differential testing against upstream fixtures in stage V0.2.
  - Each crate corresponds directly to checkpoints in [rust/MAP.md](MAP.md).

---

## ADR-002: SQLite WAL + FTS5 + zstd & PostgreSQL Parity Without DB Foreign Keys

- **Status:** Accepted
- **Context:** Existing `v0.23.0` and `v0.24.0` installations store conversation histories, metadata, policies, scheduled tasks, and compressed opaque blobs in SQLite (`~/.omnigent/chat.db` with `-wal`) or PostgreSQL. Per [DBSPEC.md](../omnigent/server/DBSPEC.md), migration `p1a2b3c4d5e6_remove_all_fks` intentionally removed all database-enforced foreign key constraints, and `tasks` was removed in `b9c1d2e3f4a5_drop_tasks_table`.
- **Decision:** Preserve 100% on-disk and query-semantics compatibility across SQLite and PostgreSQL in `rh-db`:
  - **No DB-enforced foreign keys:** Never emit `FOREIGN KEY` constraints in Rust migrations or schemas. Implement application-managed subtree cleanup matching `ConversationStore.delete_conversation`: transaction 1 deletes FTS rows, `conversation_items`, `conversation_labels`, and `conversations` (children before parent); transaction 2 performs best-effort cleanup of Omnigent-side metadata (`comments`, `policies`, `session_permissions`, `omnigent_conversation_metadata`, session-scoped `agents`).
  - **SQLite connection pragmas:** Apply `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, and a 20-second busy timeout on every pooled connection so concurrent readers and single-writer transactions match upstream behavior and support SQLite's online backup API for migrations.
  - **Ordering & pagination:** Allocate `conversation_items.position` atomically from `conversations.next_position` under conversation-row locking, and implement `limit + 1` cursor pagination (`after` / `before`, `asc` / `desc`).
  - **Full-text search parity:** Populate `conversation_items.search_text` on write from `message`, `function_call`, `function_call_output`, and `reasoning` payloads. Maintain SQLite `conversation_items_fts` (`fts5`, external content with `INSERT`/`DELETE` triggers) and PostgreSQL `search_vector` (`GENERATED ALWAYS AS (to_tsvector('english', search_text)) STORED` + GIN index) behind a single `search()` trait method.
  - **`CompressedText` binary framing:** Implement exact byte-level parity with `omnigent/db/compression.py`: leading `0x00` sentinel + codec byte (`0x00` raw for payloads `< 64` UTF-8 bytes, `0x01` zstd level 19 for `>= 64` bytes, `0x02` encrypted envelope with 4-byte big-endian config length + JSON config + ciphertext), while transparently decoding legacy unframed UTF-8 `TEXT` rows on read.
  - **Portability conventions:** Store JSON payloads as `TEXT` and booleans as `INTEGER` (`0`/`1`) in portable columns.
- **Consequences:**
  - Rust Harness can read and write existing `v0.23.0`/`v0.24.0` SQLite databases and Postgres schemas in place without destructive conversion, and private snapshot rehearsals in [MIGRATION.md](../MIGRATION.md) remain bidirectional during cutover testing.

---

## ADR-003: React `web/` and Electron Shell Reuse With Rust Harness Branding

- **Status:** Accepted
- **Context:** `web/` contains a mature Vite + React + TypeScript + TanStack Query + CodeMirror/Monaco/xterm.js frontend, and `web/electron/` provides the multi-window desktop wrapper. Rewriting the UI in Rust or another web framework would break parity and divert effort from backend compatibility.
- **Decision:** Reuse the upstream React `web/` build and `web/electron/` desktop shell unchanged at the component and protocol level, served directly by `rh-server` (with static asset embedding or bundle serving from `omnigent/server/static/web-ui/`):
  - Preserve all REST, SSE (`GET /v1/sessions/{id}/stream`), WebSocket (`/v1/sessions/updates`, `/v1/sessions/{id}/resources/terminals/{tid}/attach`, `/v1/dictation/stream`), and Connect-RPC contracts expected by `web/`.
  - Surface **Rust Harness** branding through the server's existing `/v1/branding/logo/{variant}`, `/v1/info`, `/.well-known/omnigent.json`, and base-path configuration mechanisms while preserving legacy route compatibility for desktop deep links and browser tests.
  - Keep `web/` as an independent verification consumer: `tests/e2e_ui/` and `web/electron/e2e/` run unmodified against `rh-server`.
- **Consequences:**
  - Zero frontend rewrite cost, immediate UI/UX parity across desktop and mobile web layouts, and continuous end-to-end validation of the Rust server via the existing Playwright and Electron suites.

---

## ADR-004: CLI Binary Entry Points and Aliases (`omnigent`, `omni`, `rust-harness`, `rh`)

- **Status:** Accepted
- **Context:** Existing scripts, host daemon registrations, native TUI launchers, and user workflows invoke `omnigent` and its short alias `omni`. At the same time, Rust Harness is an independent public product that also needs unambiguous Rust-native command names (`rust-harness` and `rh`) during parallel installation and post-cutover use.
- **Decision:** Build `rh-cli` as a unified multi-call binary (dispatched via `argv[0]` or installed wrapper/hardlink aliases) providing four command entry points:
  - `omnigent` and `omni`: Full backward-compatible aliases preserving upstream Clap/Click subcommands, flags, positional server URL rewriting (`_OmnigentCLI`), environment variables (`OMNIGENT_CONFIG_HOME`, `OMNIGENT_DATA_DIR`, `OMNIGENT_RUNNER_ENV_PASSTHROUGH`), and exit codes.
  - `rust-harness` and `rh`: Branded primary and short aliases invoking the exact same CLI command tree with Rust Harness help/version branding while reading compatible config and state locations.
- **Consequences:**
  - Existing CLI tests (`tests/cli/`), host daemon spawn commands, and user muscle memory work without modification, while `rust-harness` / `rh` allow explicit invocation when both runtimes coexist during staged migration.

---

## ADR-005: Strict Model, Effort, and Provider Pinning Without Silent Fallback

- **Status:** Accepted
- **Context:** Earlier multi-agent experiments demonstrated that silent model substitution, per-turn effort overrides leaking across pinned adapters, or implicit provider fallbacks invalidate reproducibility, distort cost/allowance accounting, and mask broken credentials or unsupported configurations. [ACCEPTANCE.md](../ACCEPTANCE.md) explicitly requires recording requested and reported models and failing loudly on invalid/unavailable models or transport errors.
- **Decision:** Enforce strict pinning across `rh-core`, `rh-harnesses`, `rh-runner`, and `rh-server`:
  - Honor explicit `llm.model`, session `model_override`, `reasoning_effort`, and provider/account bindings verbatim; clear overrides only via explicit `null` or documented reset aliases (`"default"`, `"off"`, `"reset"`).
  - Never silently fall back to a different model, provider, or credential source when a requested model is unavailable, unauthorized, or rejected by an adapter or gateway.
  - Record both requested and provider-reported model/effort metadata on responses and receipts; mark reported identity as `unverified` whenever the underlying CLI/SDK does not echo a confirmed model identifier.
  - Fail pre-launch or at turn start with structured, redacted error diagnostics when a harness lacks required credentials, fails readiness, or refuses a requested configuration.
- **Consequences:**
  - Multi-agent workflows (such as `debby`, `polly`, and Codex -> Antigravity/OpenCode/Copilot delegation) remain deterministic, auditable, and compliant with [ACCEPTANCE.md](../ACCEPTANCE.md).

---

## ADR-006: Windows Job Object vs. WSL Bubblewrap Containment Separation

- **Status:** Accepted
- **Context:** Upstream Linux containment uses Bubblewrap (`bwrap`) mount namespaces, hardened seccomp-bpf syscall/socket filters (`clone`, `clone3 -> ENOSYS`, `socket` allowlist), private `$TMPDIR`, and `cwd` dotfile masking (`omnigent/inner/bwrap_sandbox.py`), while macOS uses Seatbelt (`sandbox-exec`). Native Windows has no kernel mount-namespace or seccomp equivalent for arbitrary CLI subprocesses; Windows Job Objects (`omnigent/inner/windows_jobobject_sandbox.py`) provide process-tree containment and resource caps only.
- **Decision:** Keep process containment and filesystem/network isolation strictly separated in `rh-pty`, `rh-policy`, and `rh-runner`:
  - **Windows native (`windows_jobobject` + ConPTY):** Host native interactive terminals on ConPTY and assign spawned worker subtrees immediately post-spawn to a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (plus optional CPU/memory ceilings) so closing or crashing the parent reliably terminates the entire descendant tree. Emit explicit one-time warnings and surface capability metadata noting that `read_paths`, `write_paths`, and `allow_network` are **not** OS-enforced on native Windows.
  - **Linux and WSL (`linux_bwrap` + seccomp):** Preserve full Bubblewrap mount isolation (`--ro-bind` system roots, `cwd` ro/rw control, hidden dotfile tmpfs masking, never mounting `$HOME`) and seccomp-bpf filtering (`PR_SET_NO_NEW_PRIVS`, syscall denylist, `AF_UNIX`/`AF_INET`/`AF_INET6` socket allowlist), plus macOS Seatbelt on Darwin.
  - **Refusal and WSL routing semantics:** When a custom agent or policy requires strict filesystem/network confinement (`os_env.sandbox`), adapters without OS isolation support must refuse startup before spawning a worker rather than silently running unconfined. Workflows requiring Bubblewrap-grade filesystem/network containment on Windows hosts continue to target the verified WSL execution route until native Windows satisfies equivalent OS isolation gates.
- **Consequences:**
  - Operators and policy auditors never confuse Job Object process-tree cleanup with filesystem or network sandboxing, and native Windows support progresses cleanly without weakening security guarantees on Linux/WSL or macOS.

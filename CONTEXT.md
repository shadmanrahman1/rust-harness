# Rust Harness context for new agents

This is the architecture and continuity context for the independent **Rust Harness** project. [AGENTS.md](AGENTS.md) is the entry point; [PLAN.md](PLAN.md), [MIGRATION.md](MIGRATION.md), [ACCEPTANCE.md](ACCEPTANCE.md), [rust/MAP.md](rust/MAP.md), and [rust/V1_REPORT.md](rust/V1_REPORT.md) define the requirements and current verification state.

## Current decision

Build a public Rust-native port of the pinned Omnigent release (`v0.24.0`, commit `0814a5599d516862ab6e1bfd5e5c09a31f76c559`), with the existing user-facing experience and the Rust Harness name. Preserve documented upstream behavior, API/configuration/SDK compatibility, and security. Reuse upstream tests, verification skills, benchmark drivers, MCP infrastructure, and the React Web UI frontend. Keep post-V1 ideas in [FUTURE_ROADMAP.md](FUTURE_ROADMAP.md).

Operational continuity for an owner's existing local setup (prior sessions, attachments, custom agent profiles, workspace paths, and installed CLI credentials) must be qualified and rehearsed strictly outside this public repository in private storage per [MIGRATION.md](MIGRATION.md), and only switched over once all required V1 runtime paths pass.

## Design principles carried forward

| Area | Requirement carried forward |
| --- | --- |
| Strict model & effort pinning (`ADR-005`) | Record requested and reported model identity separately; refuse unsupported pins or unavailable providers explicitly with zero silent fallback. |
| Platform containment separation (`ADR-006`) | Keep Unix Bubblewrap/seccomp, macOS Seatbelt, and native Windows Job Objects explicit; do not claim filesystem/network confinement from Windows Job Objects alone. |
| Multi-CLI orchestration | Preserve parent/child session hierarchy, permission profiles (`default` vs opt-in full access), debate/fan-out bundles, and explicit cancellation/process-tree teardown. |
| Zero Python runtime dependency | The shipped Rust binary (`rust-harness` / `rh` / `omnigent` / `omni`) must run without any required fallback to the Python Omnigent service. |
| Repository hygiene | Keep commits, tests, scripts, and documentation free of personal paths, machine-specific user data, credentials, and private migration snapshots. |

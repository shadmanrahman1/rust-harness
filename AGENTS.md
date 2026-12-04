# Rust Harness agent handoff and repository guidance

This directory is the home of **Rust Harness**, an independent Rust-native port of Omnigent. If you are taking over mid-build, read [HANDOFF.md](HANDOFF.md) first (current state, next steps, environment commands). Then read [CONTEXT.md](CONTEXT.md), then read [PLAN.md](PLAN.md), [MIGRATION.md](MIGRATION.md), and [ACCEPTANCE.md](ACCEPTANCE.md). [FUTURE_ROADMAP.md](FUTURE_ROADMAP.md) holds post-V1 ideas.

## Rust Harness working rules (take precedence over upstream defaults)

- Build against the exact Omnigent V1 baseline in [PLAN.md](PLAN.md) (`v0.24.0`, commit `0814a5599d516862ab6e1bfd5e5c09a31f76c559`). Preserve source history, the interface, documented functionality, compatibility, and applicable licenses and notices.
- Reuse upstream code, fixtures, models, verification tools, and frontend where appropriate. Adopt Rust libraries when they satisfy an existing contract. Extend tests only where there is a gap. Keep the upstream behavior as the reference.
- **Strict environment and data isolation (overrides upstream `~/.omnigent/chat.db` guidance):** Work in a separate checkout and synthetic environment (`scripts/verify-env`, `python -m dev.repro_env`, or explicit temp directories). The live Omnigent installation, `~/.omnigent/chat.db`, credentials, and the user's workspaces are strictly outside routine development writes. Never run routine dev servers against `~/.omnigent/chat.db`. Keep any private migration snapshot and rehearsal strictly outside this source tree.
- The lead agent owns the plan, acceptance criteria, and final review. Delegate separable implementation to Antigravity (using Hydrogen High when explicitly directed for child workers) where it fits. Use an available user-approved OpenCode model for bounded fixtures or tests if useful. Keep actual worker patches and compact receipts. Review the diff and run acceptance independently. Never substitute a model silently. Use available credentials through each CLI's normal authentication.
- Reuse authorized local resources and existing entitlements. Treat production cutover, removal of the old runtime, and publication as distinct owner decisions. Keep paid services and unrelated work outside this plan.
- Record each finished slice and its commands, results, and remaining gaps in the progress table in [PLAN.md](PLAN.md) and the feature inventory in `rust/MAP.md`. A real blocker should name the failed step and the smallest action needed. Continue independent in-scope work.

## Upstream repository guidance (integrated from Omnigent v0.24.0)

### Reuse and design

- Search for and reuse existing helpers before adding code. Refactor an existing implementation if that avoids duplication.
- Use descriptive names; avoid unexplained abbreviations and single-letter names.
- Keep comments short and focused on the code, not on change history or ticket/PR IDs. Explain *what* the code handles or *why* it exists.

### Test changes & proportional verification

- Before adding test setup, inspect [the test guide](tests/README.md), [primitive catalog](tests/_helpers/README.md), and the nearest scenario. Keep input matrices at the lowest reliable layer; retain E2E for distinct process or transport boundaries.
- Add unit tests for non-trivial functions, methods, and exported APIs.
- Keep verification proportional: use the smallest directly relevant non-browser check for local behavior validation; do not run proactive browser UI sessions unless a browser test is explicitly required by the task.

### Reference policy & committing

- New text and filenames must follow `dev/lint/lint_reference_policy.py` (use generic names and reserved example domains; no deployment-specific identifiers).
- Never bypass required hooks (`--no-verify`) or add suppressions to silence policy checks.
- Keep commits clean, excluding local caches, build artifacts, and any private context or migration snapshots.

### Database query names & architecture boundaries

- Preserve semantic operation naming across database store methods (matching upstream `make_named_managed_session_maker` intent) and DBSPEC rules (application-managed subtree deletion, `next_position` counter, `search_text` extraction).
- Keep runtime lifecycle and metadata instructions separate from portable agent instructions (`FrameworkInstructions` at the prompt-composition boundary, matching `omnigent/runtime/prompt.py`), without duplicating lifecycle policy across harness adapters.
- Follow [web/electron/AGENTS.md](web/electron/AGENTS.md) for cross-version Electron shell/web compatibility, and scoped `AGENTS.md` files under `tests/` and `omnigent/onboarding/agent/` when touching those areas.

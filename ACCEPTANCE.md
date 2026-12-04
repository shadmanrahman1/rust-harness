# V1 acceptance and performance

Use upstream as the reference and record evidence against the pinned release. Run checks throughout migration and repeat them for the release candidate. Test fixtures for public automation are synthetic. Keep real account and session evidence private.

## Compatibility gates

| Surface | Required proof |
| --- | --- |
| Install, launch, CLI, config, UI and SDK | Fresh install and supported v0.23.0 to V1 upgrade. Existing commands, settings discovery, API response and error semantics, streaming, desktop and web workflows, SDK routes and Rust Harness branding with legacy compatibility where needed. |
| Sessions, database and state | Reopen, search, continue, restart, fork or export where supported, agent hierarchy and project links, permissions, attachments and artifact links, failure recovery and original supported database backends/schema behavior. Include v0.23.0 and v0.24.0 fixtures. |
| Agent and model behavior | Real Codex parent delegates to Antigravity and OpenCode and gets a patch. Test Copilot and custom profiles used locally. Record requested and reported model, effort, and account readiness. Mark identity unverified when the provider gives no evidence. Cover invalid/unavailable models and transport failures without silent fallback. Cover additional upstream adapters for the public release. |
| Permissions and security | Preserve upstream auth, isolation, permissions, policy decisions and scope enforcement. Test denials, configured approvals, redaction, unauthorized access, and audit events. Verify filesystem and network controls independently from process cleanup. Keep platform support explicit. |
| Terminal, events, and cancellation | Preserve terminal input and output, reconnect, event order and IDs, restart recovery, timeout, cancellation and process-tree cleanup. Cover Windows path/quoting and git worktree behavior where supported. |
| Collaboration, remote execution and automation | Trace the pinned capabilities and supported platform/provider coverage from the upstream feature map. Verify for each claimed feature with offline tests or an authorized live run as its contract requires. |
| Runtime and packaging | Zero required legacy Python service fallback for the public Rust backend. Confirm clean startup and platform packaging. Use the upstream frontend and SDK clients to verify observable behavior. |
| User data migration | Pass the private rehearsal and restore in MIGRATION.md. The personal cutover decision also requires the user's custom profiles, edits and data to work on the target host. |

On native Windows, process containment and filesystem/network isolation are separate requirements. A Windows Job Object alone is process containment. Keep the equivalent verified WSL route for workflows requiring controls available there until native Windows passes the relevant gate. [Omnigent sandbox documentation](https://omnigent.ai/docs/reference/configuration/os-sandbox)

## Measure same or better performance

1. Run upstream and Rust on the **same platform** with the same seeded data, paths, browser, worker count, settings and workload to measure the port. Compare WSL and Windows separately to quantify host differences. Verify first which workflows are supported on both.
2. Reuse the upstream benchmark suite. Measure cold start, warm reopen and large history, request and event latency under representative workloads, representative agent turnaround and cancellation, CPU, idle and peak memory, and install size. Record retained histories/caches and VM footprint separately. Measure total Windows memory and process or VM breakdown without double-counting guest allocations.
3. Use mock models for repeatable runtime results and real, approved agents for behavior checks. Freeze repetitions, key metrics and tolerated measurement uncertainty before timing the Rust candidate. Run repeated reference runs to characterize noise. Report measurements and uncertainty. A regression outside the agreed tolerance blocks release of the affected workflow until fixed and retested. Claim improvements only for measured workloads.
4. Report requested and reported models, attempts, statuses, actual patch and independent test results for delegated checks. Report token data only where observable. Subscription usage savings require separate account-level evidence.

Each proof records baseline and candidate commits, platform, command or test ID, configuration and workload identity, output or receipt location, and result. Keep the V1 ledger complete and make the clean-install demo replayable. Before public release inspect tracked content and history for private data, publishable notices, and reproducible commands. Keep the owner migration artifacts in private storage.

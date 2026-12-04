# Preserve the live Omnigent setup

This is a private operational migration. The public Rust Harness repository uses synthetic fixtures. Keep the running setup available while the port is under development.

## Inventory what must survive

| Area | Preserve and verify |
| --- | --- |
| Sessions | IDs, titles, message history, attachments, tool activity and artifacts, session state and archives, pins and project links, parent/child relationships, and saved sessions' ability to continue where upstream supports it. |
| Workspaces | Windows and WSL working directories, path mappings, Git history and worktrees, tracked edits, untracked work, and any files outside Git that a continued session uses. |
| Settings | User and project configuration, host profiles, agents including Debby and local definitions where present, explicit model/effort selections, MCP/ACP, permissions, workflows, automations and saved preferences that exist. |
| Local modifications | Local app patches, startup scripts, custom connectors, integrations and external files referenced by configuration. Classify each as copy, merge, port, or verified obsolete. |
| Authentication | The owner's existing accounts and the way each CLI or OS stores its authentication. Verify each account through the supported sign-in or readiness path. Use interactive reauthentication if the vendor or a move across OS boundaries requires it. |

Initial observation during planning was a running v0.23.0 WSL setup with an open local SQLite database at ~/.omnigent/chat.db and a WAL file. The personal source state must be identified at migration time. Confirm paths and versions without displaying secrets. Check whether OMNIGENT_CONFIG_HOME, OMNIGENT_DATABASE_URI, an alternate host, or a non-SQLite store changes the effective locations. Locate linked artifacts and external profiles before declaring the inventory complete. [Omnigent database documentation](https://omnigent.ai/docs/deploy/database) · [Configuration source](https://github.com/omnigent-ai/omnigent/blob/v0.24.0/omnigent/config.py)

## Rehearse a private migration

1. Record the source version, schema revision, effective database and data paths, session and attachment counts, and any local extensions. Record workspace Git status and tracked/untracked content protected by the snapshot. Save operational instructions and upstream package versions needed for rollback.
2. Take a consistent database snapshot using SQLite's online backup API for live SQLite, or the corresponding consistent backup mechanism for the configured database. Capture attachments, profiles, and workspace files separately. Where consistency across files matters, coordinate a quiesced snapshot at cutover. Keep backup and restore copies outside the public checkout with local access control. Test the backup by restoring to a separate location. [SQLite online backup](https://www.sqlite.org/backup.html) · [SQLite WAL semantics](https://www.sqlite.org/wal.html)
3. Run the restored copy under separate paths, ports and an isolated config. Keep copied automations and remote side effects off during rehearsal. Prove the original version can read the restore. Establish the supported upgrade path from the actual schema, then test Rust Harness against a fresh restore of the same snapshot. Use a verified upstream upgrade on that copy if needed.
4. Reconcile counts and key relationships, and verify representative complete histories, saved drafts where supported, attachments, agent settings, model picks, project paths, and local customizations. Compare message and attachment hashes where appropriate. Preserve IDs and references. Check search and load old sessions, then continue a representative saved session and review the results. Validate auth/model selection independently of account data migration.
5. Test opening saved history, continuing a saved conversation, and recovering an interrupted process as separate behaviors. A live process is bound to its runtime/host. Plan the actual switch after workers finish or stop through normal controls, then resume supported sessions.

## Cutover, rollback and cleanup

- Prepare a written old/new path and version map and a successful backup restore receipt. Get the owner's cutover approval. Drain workers, pause automation as needed, take the final consistent snapshot, and run the rehearsal again on the final data. Promote exactly one writer. Recheck real worker launches, paths, prior sessions and attachments before resuming automations.
- Keep the old runtime and pre-cutover state recoverable. Agree a rollback point and a verification window before the switch. If post-cutover sessions or edits were written, preserve them before restoring the old service and reconcile them through a supported format. Keep version/schema compatibility explicit. Record what the rehearsal proved and any data that requires reconciliation.
- After the owner accepts the verified result, review an exact cleanup inventory of superseded runtime components. Treat vendor runtimes, WSL, project files, and profiles as separately owned dependencies. Remove confirmed obsolete components only after cleanup approval. Keep a verified backup with the chosen retention period.

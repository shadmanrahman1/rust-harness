//! Host daemon, runner supervision, MCP management, session orchestration,
//! workspace search/filesystem, and git operations for Rust Harness.

pub mod git_ops;
pub mod host_daemon;
pub mod mcp_manager;
pub mod orchestration;
pub mod runner_supervisor;
pub mod workspace_fs;
pub mod workspace_search;

pub use git_ops::{
    CreatePullRequestInput, ForgeRepoTarget, GitBranchInfo, GitForgeClient, GitForgeKind,
    GitOpsError, GitStatusEntry, GitStatusReport, PullRequestInfo, WorktreeEntry,
    canonical_git_path, git_branches, git_clone, git_diff, git_status, git_worktree_add,
    git_worktree_list, git_worktree_remove, suggest_branches, validate_branch_name,
};
pub use host_daemon::{
    AgentBundleSummary, HostCapabilities, HostDaemon, HostDaemonError, HostIdentity,
    HostLockRecord, HostStatus, HostTokenMetadata, RUNNER_TUNNEL_MAX_MESSAGE_BYTES,
    RUNNER_TUNNEL_PROTOCOL_VERSION, RunnerTunnelFrame, SandboxProfileDescriptor, SkillSummary,
};
pub use mcp_manager::{
    DisabledServerKey, McpCallResult, McpError, McpFilterConfig, McpInheritancePolicy, McpManager,
    McpServerConfig, McpToolInfo, RESERVED_RELAY_SERVER_NAME,
};
pub use orchestration::{
    ChildSessionRecord, ChildSessionStatus, OrchestrationDecision, OrchestrationError,
    OrchestrationLimits, SessionOrchestrator, SubagentMessage, SubagentMessageKind,
    SubagentSpawnSpec, WakeupNotification,
};
pub use runner_supervisor::{
    RecoveryAdmissionResult, RunnerEvent, RunnerHandle, RunnerSessionConfig, RunnerState,
    RunnerSupervisor, RunnerSupervisorError, RunnerTurnRequest, admit_recovery,
    frame_event_batches,
};
pub use workspace_fs::{
    CreateDirectoryResult, DEFAULT_MAX_READ_BYTES, DeleteResult, DirectoryListing, EditFileOptions,
    EditFileResult, EntryType, FileEncoding, FileReadResult, FsEntry, ListDirectoryOptions,
    ReadFileOptions, SortOrder, TextReplacement, WorkspaceFs, WorkspaceFsError, WriteFileResult,
};
pub use workspace_search::{
    ContentMatch, ContentSearchOptions, ContentSearchResult, FuzzyFileMatch, FuzzySearchOptions,
    FuzzySearchResult, WorkspaceSearchError, content_search, content_search_with_options,
    fuzzy_file_search, fuzzy_file_search_with_options,
};

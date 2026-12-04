//! Local git operations (status, diff, branches, clone, worktrees) and
//! GitHub / GitLab / Azure DevOps pull request REST clients.
//!
//! Mirrors `omnigent/host/git_clone.py`, `omnigent/host/git_worktree.py`,
//! `omnigent/runner/git_providers/local_git.py`, `github.py`, `gitlab.py`,
//! and `azure_devops.py`.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use rh_core::resolve_repo_symlink;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use thiserror::Error;
use tokio::process::Command;
use tokio::time::timeout;

/// Default timeout for metadata and local git commands.
pub const DEFAULT_GIT_TIMEOUT: Duration = Duration::from_secs(60);

/// Default timeout for `git clone`.
pub const DEFAULT_CLONE_TIMEOUT: Duration = Duration::from_secs(360);

/// Errors returned by local git commands and forge REST clients.
#[derive(Debug, Error)]
pub enum GitOpsError {
    #[error("invalid git argument: {0}")]
    InvalidInput(String),

    #[error("not a git repository: {0}")]
    NotARepository(String),

    #[error("git command failed ({command}, exit={exit_code:?}): {stderr}")]
    GitCommandFailed {
        command: String,
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("git command timed out after {timeout_s}s: {command}")]
    Timeout { command: String, timeout_s: u64 },

    #[error("clone destination already exists: {0}")]
    DestinationExists(PathBuf),

    #[error("forge API error ({status}) from {endpoint}: {body}")]
    ForgeHttpError {
        status: u16,
        endpoint: String,
        body: String,
    },

    #[error("unexpected forge response from {endpoint}: {message}")]
    ForgeResponseInvalid { endpoint: String, message: String },

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Canonicalize a repository path, resolving Windows no-symlink Git stubs via
/// [`rh_core::resolve_repo_symlink`].
pub fn canonical_git_path(path: impl AsRef<Path>) -> PathBuf {
    let resolved = resolve_repo_symlink(path.as_ref());
    let canon = fs::canonicalize(&resolved).unwrap_or(resolved);
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    canon
}

/// Validate a git branch name against `git check-ref-format` rules.
pub fn validate_branch_name(name: &str) -> Result<(), GitOpsError> {
    if name.is_empty() {
        return Err(GitOpsError::InvalidInput(
            "branch name must not be empty".to_string(),
        ));
    }
    if name.starts_with('-') {
        return Err(GitOpsError::InvalidInput(format!(
            "branch name must not start with '-': {name:?}"
        )));
    }
    if name.starts_with('/') || name.ends_with('/') {
        return Err(GitOpsError::InvalidInput(format!(
            "branch name must not start or end with '/': {name:?}"
        )));
    }
    if name.ends_with('.') {
        return Err(GitOpsError::InvalidInput(format!(
            "branch name must not end with '.': {name:?}"
        )));
    }
    if name.contains("..") || name.contains("//") || name.contains("@{") || name == "@" {
        return Err(GitOpsError::InvalidInput(format!(
            "branch name contains invalid ref sequence: {name:?}"
        )));
    }
    for part in name.split('/') {
        if part.starts_with('.') || part.ends_with(".lock") {
            return Err(GitOpsError::InvalidInput(format!(
                "invalid branch name segment {part:?} in {name:?}"
            )));
        }
    }
    if name.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
    }) {
        return Err(GitOpsError::InvalidInput(format!(
            "branch name {name:?} contains disallowed control or glob characters"
        )));
    }
    Ok(())
}

/// Single modified/untracked entry reported by [`git_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitStatusEntry {
    pub path: String,
    pub index_status: char,
    pub worktree_status: char,
    pub orig_path: Option<String>,
}

/// Parsed working-tree status returned by [`git_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitStatusReport {
    pub branch: Option<String>,
    pub upstream: Option<String>,
    pub ahead: u32,
    pub behind: u32,
    pub is_clean: bool,
    pub entries: Vec<GitStatusEntry>,
}

/// Branch entry returned by [`git_branches`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitBranchInfo {
    pub name: String,
    pub ref_name: String,
    pub is_current: bool,
    pub is_remote: bool,
    pub upstream: Option<String>,
    pub commit_oid: String,
}

/// Worktree entry returned by [`git_worktree_list`] and [`git_worktree_add`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeEntry {
    pub path: PathBuf,
    pub branch: Option<String>,
    pub head_oid: Option<String>,
    pub is_main: bool,
    pub detached: bool,
}

struct GitOutput {
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

async fn run_git_raw(
    cwd: Option<&Path>,
    args: &[&str],
    timeout_dur: Duration,
) -> Result<GitOutput, GitOpsError> {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .env("GCM_INTERACTIVE", "never");

    let canonical_cwd = cwd.map(canonical_git_path);
    if let Some(ref dir) = canonical_cwd {
        cmd.current_dir(dir);
    }

    let label = format!("git {}", args.join(" "));
    let child_fut = cmd.output();
    let output = timeout(timeout_dur, child_fut)
        .await
        .map_err(|_| GitOpsError::Timeout {
            command: label.clone(),
            timeout_s: timeout_dur.as_secs().max(1),
        })??;

    Ok(GitOutput {
        exit_code: output.status.code(),
        stdout: output.stdout,
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

async fn run_git_checked(
    cwd: Option<&Path>,
    args: &[&str],
    timeout_dur: Duration,
) -> Result<Vec<u8>, GitOpsError> {
    let out = run_git_raw(cwd, args, timeout_dur).await?;
    if out.exit_code == Some(0) {
        return Ok(out.stdout);
    }
    if out.stderr.contains("not a git repository") {
        let target = cwd
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| ".".to_string());
        return Err(GitOpsError::NotARepository(target));
    }
    Err(GitOpsError::GitCommandFailed {
        command: format!("git {}", args.join(" ")),
        exit_code: out.exit_code,
        stderr: out.stderr,
    })
}

/// Inspect repository status via `git status --porcelain=v1 -b -z`.
pub async fn git_status(repo_path: impl AsRef<Path>) -> Result<GitStatusReport, GitOpsError> {
    let raw = run_git_checked(
        Some(repo_path.as_ref()),
        &["status", "--porcelain=v1", "-b", "-z"],
        DEFAULT_GIT_TIMEOUT,
    )
    .await?;

    let mut tokens = raw.split(|&b| b == 0).filter(|s| !s.is_empty());
    let mut branch = None;
    let mut upstream = None;
    let mut ahead = 0u32;
    let mut behind = 0u32;
    let mut entries = Vec::new();

    if let Some(first) = tokens.next() {
        let first_str = String::from_utf8_lossy(first);
        if let Some(header) = first_str.strip_prefix("## ") {
            parse_branch_header(header, &mut branch, &mut upstream, &mut ahead, &mut behind);
        } else if let Some(entry) = parse_porcelain_entry(&first_str, &mut tokens) {
            entries.push(entry);
        }
    }

    while let Some(tok) = tokens.next() {
        let line = String::from_utf8_lossy(tok);
        if let Some(entry) = parse_porcelain_entry(&line, &mut tokens) {
            entries.push(entry);
        }
    }

    let is_clean = entries.is_empty();
    Ok(GitStatusReport {
        branch,
        upstream,
        ahead,
        behind,
        is_clean,
        entries,
    })
}

fn parse_branch_header(
    header: &str,
    branch: &mut Option<String>,
    upstream: &mut Option<String>,
    ahead: &mut u32,
    behind: &mut u32,
) {
    let trimmed = header.trim();
    if let Some(rest) = trimmed.strip_prefix("No commits yet on ") {
        *branch = Some(rest.trim().to_string());
        return;
    }
    if trimmed.starts_with("HEAD (no branch)") {
        *branch = None;
        return;
    }
    let (branches_part, bracket_part) = match trimmed.rsplit_once(" [") {
        Some((b, br)) if br.ends_with(']') => (b, Some(&br[..br.len() - 1])),
        _ => (trimmed, None),
    };
    if let Some((local, up)) = branches_part.split_once("...") {
        *branch = Some(local.trim().to_string());
        *upstream = Some(up.trim().to_string());
    } else {
        *branch = Some(branches_part.trim().to_string());
    }
    if let Some(counts) = bracket_part {
        for part in counts.split(',') {
            let p = part.trim();
            if let Some(n) = p.strip_prefix("ahead ") {
                *ahead = n.trim().parse().unwrap_or(0);
            } else if let Some(n) = p.strip_prefix("behind ") {
                *behind = n.trim().parse().unwrap_or(0);
            }
        }
    }
}

fn parse_porcelain_entry<'a, I>(line: &str, tokens: &mut I) -> Option<GitStatusEntry>
where
    I: Iterator<Item = &'a [u8]>,
{
    let mut chars = line.chars();
    let index_status = chars.next()?;
    let worktree_status = chars.next()?;
    let sep = chars.next()?;
    if sep != ' ' {
        return None;
    }
    let path = chars.as_str().to_string();
    let orig_path = if matches!(index_status, 'R' | 'C') || matches!(worktree_status, 'R' | 'C') {
        tokens
            .next()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    } else {
        None
    };
    Some(GitStatusEntry {
        path,
        index_status,
        worktree_status,
        orig_path,
    })
}

/// Compute a unified diff for a repository (working tree, staged index, or against `base`).
pub async fn git_diff(
    repo_path: impl AsRef<Path>,
    base: Option<&str>,
    staged: bool,
    paths: &[&str],
) -> Result<String, GitOpsError> {
    let mut args: Vec<&str> = vec!["diff", "--no-ext-diff"];
    if staged {
        args.push("--cached");
    }
    if let Some(rev) = base.map(str::trim).filter(|s| !s.is_empty()) {
        if rev.starts_with('-') {
            return Err(GitOpsError::InvalidInput(format!(
                "invalid diff revision {rev:?}"
            )));
        }
        args.push(rev);
    }
    if !paths.is_empty() {
        args.push("--");
        args.extend(paths);
    }
    let stdout = run_git_checked(Some(repo_path.as_ref()), &args, DEFAULT_GIT_TIMEOUT).await?;
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

/// List local and remote branches in `repo_path`.
pub async fn git_branches(repo_path: impl AsRef<Path>) -> Result<Vec<GitBranchInfo>, GitOpsError> {
    let stdout = run_git_checked(
        Some(repo_path.as_ref()),
        &[
            "for-each-ref",
            "--format=%(HEAD)\t%(refname:short)\t%(refname)\t%(upstream:short)\t%(objectname)",
            "refs/heads",
            "refs/remotes",
        ],
        DEFAULT_GIT_TIMEOUT,
    )
    .await?;

    let text = String::from_utf8_lossy(&stdout);
    let mut branches = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        let is_current = cols[0].trim() == "*";
        let name = cols[1].to_string();
        let ref_name = cols[2].to_string();
        let is_remote = ref_name.starts_with("refs/remotes/");
        let upstream = (!cols[3].is_empty()).then(|| cols[3].to_string());
        let commit_oid = cols[4].to_string();
        branches.push(GitBranchInfo {
            name,
            ref_name,
            is_current,
            is_remote,
            upstream,
            commit_oid,
        });
    }
    Ok(branches)
}

/// Suggest branch names matching `query`, ranking exact/prefix/current local branches first.
pub async fn suggest_branches(
    repo_path: impl AsRef<Path>,
    query: &str,
    limit: usize,
) -> Result<Vec<String>, GitOpsError> {
    let all = git_branches(repo_path).await?;
    let q = query.trim().to_ascii_lowercase();
    let mut scored: Vec<(u8, bool, String)> = all
        .into_iter()
        .filter(|b| !b.is_remote && !b.name.ends_with("/HEAD"))
        .filter_map(|b| {
            let lower = b.name.to_ascii_lowercase();
            let tier = if q.is_empty() {
                2
            } else if lower == q {
                0
            } else if lower.starts_with(&q) {
                1
            } else if lower.contains(&q) {
                2
            } else {
                return None;
            };
            Some((tier, !b.is_current, b.name))
        })
        .collect();

    scored.sort();
    scored.truncate(limit);
    Ok(scored.into_iter().map(|(_, _, name)| name).collect())
}

/// Clone `url` into `destination`, which must not already exist.
///
/// Reserves `destination` exclusively with `create_dir` and removes an empty
/// reserved directory if `git clone` fails.
pub async fn git_clone(
    url: &str,
    destination: impl AsRef<Path>,
    branch: Option<&str>,
    depth: Option<u32>,
    clone_timeout: Option<Duration>,
) -> Result<PathBuf, GitOpsError> {
    let dest = destination.as_ref();
    if let Some(b) = branch {
        validate_branch_name(b)?;
    }
    if dest.exists() {
        return Err(GitOpsError::DestinationExists(dest.to_path_buf()));
    }
    fs::create_dir(dest)?;

    let depth_str = depth.map(|d| d.to_string());
    let mut args: Vec<&str> = vec!["clone", "--no-single-branch"];
    if let Some(b) = branch {
        args.push("--branch");
        args.push(b);
    }
    if let Some(ref d) = depth_str {
        args.push("--depth");
        args.push(d);
    }
    args.push("--");
    args.push(url);
    let dest_str = dest.to_string_lossy().into_owned();
    args.push(&dest_str);

    let res = run_git_raw(None, &args, clone_timeout.unwrap_or(DEFAULT_CLONE_TIMEOUT)).await;

    match res {
        Ok(out) if out.exit_code == Some(0) => Ok(canonical_git_path(dest)),
        Ok(out) => {
            // Only removes if still empty.
            let _ = fs::remove_dir(dest);
            Err(GitOpsError::GitCommandFailed {
                command: "git clone".to_string(),
                exit_code: out.exit_code,
                stderr: out.stderr,
            })
        }
        Err(err) => {
            let _ = fs::remove_dir(dest);
            Err(err)
        }
    }
}

/// List all worktrees of the repository containing `repo_path`.
pub async fn git_worktree_list(
    repo_path: impl AsRef<Path>,
) -> Result<Vec<WorktreeEntry>, GitOpsError> {
    let stdout = run_git_checked(
        Some(repo_path.as_ref()),
        &["worktree", "list", "--porcelain"],
        DEFAULT_GIT_TIMEOUT,
    )
    .await?;

    let text = String::from_utf8_lossy(&stdout);
    let mut records = Vec::new();
    let mut current_path: Option<PathBuf> = None;
    let mut current_head: Option<String> = None;
    let mut current_branch: Option<String> = None;
    let mut current_detached = false;

    for line in text.lines() {
        if let Some(wt) = line.strip_prefix("worktree ") {
            if let Some(path) = current_path.take() {
                records.push(WorktreeEntry {
                    path,
                    branch: current_branch.take(),
                    head_oid: current_head.take(),
                    is_main: records.is_empty(),
                    detached: current_detached,
                });
            }
            current_path = Some(PathBuf::from(wt.trim()));
            current_head = None;
            current_branch = None;
            current_detached = false;
        } else if let Some(head) = line.strip_prefix("HEAD ") {
            current_head = Some(head.trim().to_string());
        } else if let Some(branch_ref) = line.strip_prefix("branch ") {
            let trimmed = branch_ref.trim();
            current_branch = Some(
                trimmed
                    .strip_prefix("refs/heads/")
                    .unwrap_or(trimmed)
                    .to_string(),
            );
        } else if line == "detached" {
            current_detached = true;
        } else if line.is_empty()
            && let Some(path) = current_path.take()
        {
            records.push(WorktreeEntry {
                path,
                branch: current_branch.take(),
                head_oid: current_head.take(),
                is_main: records.is_empty(),
                detached: current_detached,
            });
        }
    }
    if let Some(path) = current_path.take() {
        records.push(WorktreeEntry {
            path,
            branch: current_branch.take(),
            head_oid: current_head.take(),
            is_main: records.is_empty(),
            detached: current_detached,
        });
    }

    Ok(records)
}

/// Create a linked git worktree for `branch_name`, deriving a sibling directory under
/// `<repo>-worktrees/<sanitized-branch>` when `worktree_path` is `None`.
pub async fn git_worktree_add(
    repo_path: impl AsRef<Path>,
    branch_name: &str,
    worktree_path: Option<&Path>,
    base_branch: Option<&str>,
    existing_branch: bool,
) -> Result<WorktreeEntry, GitOpsError> {
    validate_branch_name(branch_name)?;
    if existing_branch && base_branch.is_some() {
        return Err(GitOpsError::InvalidInput(
            "base_branch cannot be set when checking out an existing branch".to_string(),
        ));
    }

    let worktrees = git_worktree_list(repo_path.as_ref()).await?;
    let main_root = worktrees
        .first()
        .map(|w| w.path.clone())
        .ok_or_else(|| GitOpsError::NotARepository(repo_path.as_ref().display().to_string()))?;

    let target_path = match worktree_path {
        Some(p) => p.to_path_buf(),
        None => resolve_default_worktree_path(&main_root, branch_name)?,
    };
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let target_str = target_path.to_string_lossy().into_owned();
    let mut args: Vec<&str> = vec!["worktree", "add"];
    if existing_branch {
        args.push(&target_str);
        args.push("--end-of-options");
        args.push(branch_name);
    } else {
        args.push("-b");
        args.push(branch_name);
        args.push(&target_str);
        if let Some(base) = base_branch {
            args.push("--end-of-options");
            args.push(base);
        }
    }

    run_git_checked(Some(&main_root), &args, DEFAULT_GIT_TIMEOUT).await?;
    let canonical_target = canonical_git_path(&target_path);
    let updated = git_worktree_list(&main_root).await?;
    Ok(updated
        .into_iter()
        .find(|w| canonical_git_path(&w.path) == canonical_target)
        .unwrap_or(WorktreeEntry {
            path: canonical_target,
            branch: Some(branch_name.to_string()),
            head_oid: None,
            is_main: false,
            detached: false,
        }))
}

/// Remove a linked git worktree and optionally force-delete its local branch.
pub async fn git_worktree_remove(
    worktree_path: impl AsRef<Path>,
    branch: Option<&str>,
    delete_branch: bool,
) -> Result<(), GitOpsError> {
    if delete_branch && let Some(b) = branch {
        validate_branch_name(b)?;
    }
    let wt_canonical = canonical_git_path(worktree_path.as_ref());
    if !wt_canonical.is_dir() {
        return Err(GitOpsError::InvalidInput(format!(
            "worktree path is not a directory: {}",
            wt_canonical.display()
        )));
    }

    let common_raw = run_git_checked(
        Some(&wt_canonical),
        &["rev-parse", "--git-common-dir"],
        DEFAULT_GIT_TIMEOUT,
    )
    .await?;
    let common_str = String::from_utf8_lossy(&common_raw).trim().to_string();
    let common_path = {
        let p = PathBuf::from(&common_str);
        if p.is_absolute() {
            p
        } else {
            canonical_git_path(wt_canonical.join(p))
        }
    };
    let main_repo = common_path
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| GitOpsError::NotARepository(wt_canonical.display().to_string()))?;

    let wt_str = wt_canonical.to_string_lossy().into_owned();
    run_git_checked(
        Some(&main_repo),
        &["worktree", "remove", "--force", "--", &wt_str],
        DEFAULT_GIT_TIMEOUT,
    )
    .await?;

    if delete_branch && let Some(b) = branch {
        run_git_checked(
            Some(&main_repo),
            &["branch", "-D", "--end-of-options", b],
            DEFAULT_GIT_TIMEOUT,
        )
        .await?;
    }

    Ok(())
}

fn resolve_default_worktree_path(
    main_root: &Path,
    branch_name: &str,
) -> Result<PathBuf, GitOpsError> {
    let repo_name = main_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("repo");
    let parent = main_root
        .parent()
        .ok_or_else(|| GitOpsError::InvalidInput("repository root has no parent".to_string()))?;
    let base_dir = parent.join(format!("{repo_name}-worktrees"));
    let sanitized = branch_name.trim_matches('/').replace('/', "-");
    let candidate = base_dir.join(&sanitized);
    if !candidate.exists() {
        return Ok(candidate);
    }
    for suffix in 2..=50 {
        let next = base_dir.join(format!("{sanitized}-{suffix}"));
        if !next.exists() {
            return Ok(next);
        }
    }
    Err(GitOpsError::InvalidInput(format!(
        "no free worktree directory under {}",
        base_dir.display()
    )))
}

// ── Forge Provider Abstractions ──

/// Supported Git hosting forge REST dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitForgeKind {
    GitHub,
    GitLab,
    AzureDevOps,
}

/// Repository coordinates on a Git forge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeRepoTarget {
    /// GitHub owner/org, GitLab namespace/group, or Azure DevOps organization.
    pub owner: String,
    /// Repository name (or GitLab project name).
    pub repo: String,
    /// Azure DevOps project name (required for `GitForgeKind::AzureDevOps`).
    #[serde(default)]
    pub project: Option<String>,
}

impl ForgeRepoTarget {
    pub fn new(owner: impl Into<String>, repo: impl Into<String>) -> Self {
        Self {
            owner: owner.into(),
            repo: repo.into(),
            project: None,
        }
    }

    pub fn azure(
        organization: impl Into<String>,
        project: impl Into<String>,
        repo: impl Into<String>,
    ) -> Self {
        Self {
            owner: organization.into(),
            repo: repo.into(),
            project: Some(project.into()),
        }
    }
}

/// Normalized pull/merge request metadata across GitHub, GitLab, and Azure DevOps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestInfo {
    pub number: u64,
    pub title: String,
    pub body: Option<String>,
    pub state: String,
    pub head_branch: String,
    pub base_branch: String,
    pub url: String,
    pub is_draft: bool,
    pub author: Option<String>,
}

/// Input payload for creating a pull/merge request on a Git forge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatePullRequestInput {
    pub title: String,
    pub body: Option<String>,
    pub head_branch: String,
    pub base_branch: String,
    #[serde(default)]
    pub draft: bool,
}

/// Async REST client targeting GitHub, GitLab, or Azure DevOps (works with mock or live URLs).
#[derive(Clone)]
pub struct GitForgeClient {
    kind: GitForgeKind,
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl fmt::Debug for GitForgeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitForgeClient")
            .field("kind", &self.kind)
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl GitForgeClient {
    /// Construct a new forge client pointed at `base_url` with `token`.
    pub fn new(kind: GitForgeKind, base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            kind,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
            http: reqwest::Client::new(),
        }
    }

    pub fn kind(&self) -> GitForgeKind {
        self.kind
    }

    /// List pull/merge requests for `target`.
    pub async fn list_pull_requests(
        &self,
        target: &ForgeRepoTarget,
        state: Option<&str>,
    ) -> Result<Vec<PullRequestInfo>, GitOpsError> {
        let url = match self.kind {
            GitForgeKind::GitHub => {
                let mut u = format!(
                    "{}/repos/{}/{}/pulls",
                    self.base_url, target.owner, target.repo
                );
                if let Some(s) = state {
                    u.push_str(&format!("?state={s}"));
                }
                u
            }
            GitForgeKind::GitLab => {
                let proj = encode_gitlab_project(&target.owner, &target.repo);
                let mut u = format!("{}/api/v4/projects/{proj}/merge_requests", self.base_url);
                if let Some(s) = state {
                    let mapped = match s {
                        "open" => "opened",
                        other => other,
                    };
                    u.push_str(&format!("?state={mapped}"));
                }
                u
            }
            GitForgeKind::AzureDevOps => {
                let project = target.project.as_deref().ok_or_else(|| {
                    GitOpsError::InvalidInput(
                        "AzureDevOps requires ForgeRepoTarget.project".to_string(),
                    )
                })?;
                let mut u = format!(
                    "{}/{}/{}/_apis/git/repositories/{}/pullrequests?api-version=7.1",
                    self.base_url, target.owner, project, target.repo
                );
                if let Some(s) = state {
                    u.push_str(&format!("&searchCriteria.status={s}"));
                }
                u
            }
        };

        let payload = self.send_json(reqwest::Method::GET, &url, None).await?;
        match self.kind {
            GitForgeKind::GitHub => {
                let arr = payload
                    .as_array()
                    .ok_or_else(|| GitOpsError::ForgeResponseInvalid {
                        endpoint: url.clone(),
                        message: "expected JSON array of pull requests".to_string(),
                    })?;
                arr.iter().map(|v| parse_github_pr(v, &url)).collect()
            }
            GitForgeKind::GitLab => {
                let arr = payload
                    .as_array()
                    .ok_or_else(|| GitOpsError::ForgeResponseInvalid {
                        endpoint: url.clone(),
                        message: "expected JSON array of merge requests".to_string(),
                    })?;
                arr.iter().map(|v| parse_gitlab_mr(v, &url)).collect()
            }
            GitForgeKind::AzureDevOps => {
                let arr = payload
                    .get("value")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| GitOpsError::ForgeResponseInvalid {
                        endpoint: url.clone(),
                        message: "expected JSON object with 'value' array".to_string(),
                    })?;
                arr.iter().map(|v| parse_azure_pr(v, &url)).collect()
            }
        }
    }

    /// Fetch a single pull/merge request by number.
    pub async fn get_pull_request(
        &self,
        target: &ForgeRepoTarget,
        number: u64,
    ) -> Result<PullRequestInfo, GitOpsError> {
        let url = match self.kind {
            GitForgeKind::GitHub => format!(
                "{}/repos/{}/{}/pulls/{number}",
                self.base_url, target.owner, target.repo
            ),
            GitForgeKind::GitLab => {
                let proj = encode_gitlab_project(&target.owner, &target.repo);
                format!(
                    "{}/api/v4/projects/{proj}/merge_requests/{number}",
                    self.base_url
                )
            }
            GitForgeKind::AzureDevOps => {
                let project = target.project.as_deref().ok_or_else(|| {
                    GitOpsError::InvalidInput(
                        "AzureDevOps requires ForgeRepoTarget.project".to_string(),
                    )
                })?;
                format!(
                    "{}/{}/{}/_apis/git/repositories/{}/pullrequests/{number}?api-version=7.1",
                    self.base_url, target.owner, project, target.repo
                )
            }
        };

        let payload = self.send_json(reqwest::Method::GET, &url, None).await?;
        match self.kind {
            GitForgeKind::GitHub => parse_github_pr(&payload, &url),
            GitForgeKind::GitLab => parse_gitlab_mr(&payload, &url),
            GitForgeKind::AzureDevOps => parse_azure_pr(&payload, &url),
        }
    }

    /// Create a pull/merge request on the target forge.
    pub async fn create_pull_request(
        &self,
        target: &ForgeRepoTarget,
        input: &CreatePullRequestInput,
    ) -> Result<PullRequestInfo, GitOpsError> {
        let (url, body) = match self.kind {
            GitForgeKind::GitHub => (
                format!(
                    "{}/repos/{}/{}/pulls",
                    self.base_url, target.owner, target.repo
                ),
                json!({
                    "title": input.title,
                    "body": input.body,
                    "head": input.head_branch,
                    "base": input.base_branch,
                    "draft": input.draft,
                }),
            ),
            GitForgeKind::GitLab => {
                let proj = encode_gitlab_project(&target.owner, &target.repo);
                let title = if input.draft && !input.title.starts_with("Draft:") {
                    format!("Draft: {}", input.title)
                } else {
                    input.title.clone()
                };
                (
                    format!("{}/api/v4/projects/{proj}/merge_requests", self.base_url),
                    json!({
                        "title": title,
                        "description": input.body,
                        "source_branch": input.head_branch,
                        "target_branch": input.base_branch,
                    }),
                )
            }
            GitForgeKind::AzureDevOps => {
                let project = target.project.as_deref().ok_or_else(|| {
                    GitOpsError::InvalidInput(
                        "AzureDevOps requires ForgeRepoTarget.project".to_string(),
                    )
                })?;
                (
                    format!(
                        "{}/{}/{}/_apis/git/repositories/{}/pullrequests?api-version=7.1",
                        self.base_url, target.owner, project, target.repo
                    ),
                    json!({
                        "title": input.title,
                        "description": input.body,
                        "sourceRefName": ensure_heads_ref(&input.head_branch),
                        "targetRefName": ensure_heads_ref(&input.base_branch),
                        "isDraft": input.draft,
                    }),
                )
            }
        };

        let payload = self
            .send_json(reqwest::Method::POST, &url, Some(body))
            .await?;
        match self.kind {
            GitForgeKind::GitHub => parse_github_pr(&payload, &url),
            GitForgeKind::GitLab => parse_gitlab_mr(&payload, &url),
            GitForgeKind::AzureDevOps => parse_azure_pr(&payload, &url),
        }
    }

    async fn send_json(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<JsonValue>,
    ) -> Result<JsonValue, GitOpsError> {
        let mut req = self
            .http
            .request(method, url)
            .timeout(Duration::from_secs(15))
            .header("Accept", "application/json")
            .header("User-Agent", "rust-harness/0.24.0");

        req = match self.kind {
            GitForgeKind::GitHub => req
                .header("Authorization", format!("Bearer {}", self.token))
                .header("X-GitHub-Api-Version", "2022-11-28"),
            GitForgeKind::GitLab => req.header("PRIVATE-TOKEN", &self.token),
            GitForgeKind::AzureDevOps => {
                req.header("Authorization", format!("Bearer {}", self.token))
            }
        };

        if let Some(json_body) = body {
            req = req.json(&json_body);
        }

        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(GitOpsError::ForgeHttpError {
                status: status.as_u16(),
                endpoint: url.to_string(),
                body: err_body,
            });
        }
        Ok(resp.json().await?)
    }
}

fn encode_gitlab_project(owner: &str, repo: &str) -> String {
    let raw = format!("{owner}/{repo}");
    let mut out = String::with_capacity(raw.len() + 8);
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn ensure_heads_ref(branch: &str) -> String {
    if branch.starts_with("refs/heads/") {
        branch.to_string()
    } else {
        format!("refs/heads/{branch}")
    }
}

fn strip_heads_ref(raw: &str) -> String {
    raw.strip_prefix("refs/heads/").unwrap_or(raw).to_string()
}

fn parse_github_pr(v: &JsonValue, endpoint: &str) -> Result<PullRequestInfo, GitOpsError> {
    let number = v.get("number").and_then(JsonValue::as_u64).ok_or_else(|| {
        GitOpsError::ForgeResponseInvalid {
            endpoint: endpoint.to_string(),
            message: "missing GitHub PR 'number'".to_string(),
        }
    })?;
    Ok(PullRequestInfo {
        number,
        title: v
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        body: v
            .get("body")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        state: v
            .get("state")
            .and_then(JsonValue::as_str)
            .unwrap_or("open")
            .to_ascii_uppercase(),
        head_branch: v
            .pointer("/head/ref")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        base_branch: v
            .pointer("/base/ref")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        url: v
            .get("html_url")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        is_draft: v.get("draft").and_then(JsonValue::as_bool).unwrap_or(false),
        author: v
            .pointer("/user/login")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
    })
}

fn parse_gitlab_mr(v: &JsonValue, endpoint: &str) -> Result<PullRequestInfo, GitOpsError> {
    let number = v.get("iid").and_then(JsonValue::as_u64).ok_or_else(|| {
        GitOpsError::ForgeResponseInvalid {
            endpoint: endpoint.to_string(),
            message: "missing GitLab MR 'iid'".to_string(),
        }
    })?;
    let state = match v
        .get("state")
        .and_then(JsonValue::as_str)
        .unwrap_or("opened")
    {
        "opened" | "locked" => "OPEN".to_string(),
        "merged" => "MERGED".to_string(),
        "closed" => "CLOSED".to_string(),
        other => other.to_ascii_uppercase(),
    };
    let is_draft = v.get("draft").and_then(JsonValue::as_bool).unwrap_or(false)
        || v.get("work_in_progress")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
    Ok(PullRequestInfo {
        number,
        title: v
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        body: v
            .get("description")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        state,
        head_branch: v
            .get("source_branch")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        base_branch: v
            .get("target_branch")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        url: v
            .get("web_url")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        is_draft,
        author: v
            .pointer("/author/username")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
    })
}

fn parse_azure_pr(v: &JsonValue, endpoint: &str) -> Result<PullRequestInfo, GitOpsError> {
    let number = v
        .get("pullRequestId")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| GitOpsError::ForgeResponseInvalid {
            endpoint: endpoint.to_string(),
            message: "missing Azure DevOps 'pullRequestId'".to_string(),
        })?;
    let state = match v
        .get("status")
        .and_then(JsonValue::as_str)
        .unwrap_or("active")
    {
        "active" => "OPEN".to_string(),
        "completed" => "MERGED".to_string(),
        "abandoned" => "CLOSED".to_string(),
        other => other.to_ascii_uppercase(),
    };
    let url = v
        .pointer("/_links/web/href")
        .and_then(JsonValue::as_str)
        .or_else(|| v.get("url").and_then(JsonValue::as_str))
        .unwrap_or("")
        .to_string();
    Ok(PullRequestInfo {
        number,
        title: v
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        body: v
            .get("description")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        state,
        head_branch: strip_heads_ref(
            v.get("sourceRefName")
                .and_then(JsonValue::as_str)
                .unwrap_or(""),
        ),
        base_branch: strip_heads_ref(
            v.get("targetRefName")
                .and_then(JsonValue::as_str)
                .unwrap_or(""),
        ),
        url,
        is_draft: v
            .get("isDraft")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
        author: v
            .pointer("/createdBy/displayName")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    async fn run_git_sync(dir: &Path, args: &[&str]) {
        let out = run_git_raw(Some(dir), args, DEFAULT_GIT_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(
            out.exit_code,
            Some(0),
            "git {:?} failed: {}",
            args,
            out.stderr
        );
    }

    #[tokio::test]
    async fn local_git_repo_status_diff_branches_clone_and_worktree_lifecycle() {
        let base = std::env::temp_dir().join(format!("rh-git-test-{}", Uuid::new_v4().simple()));
        let repo = base.join("main-repo");
        fs::create_dir_all(&repo).unwrap();

        run_git_sync(&repo, &["init", "-b", "main"]).await;
        run_git_sync(&repo, &["config", "user.email", "dev@example.com"]).await;
        run_git_sync(&repo, &["config", "user.name", "Test Dev"]).await;

        fs::write(repo.join("README.md"), "# Hello\n").unwrap();
        run_git_sync(&repo, &["add", "README.md"]).await;
        run_git_sync(&repo, &["commit", "-m", "initial commit"]).await;

        let clean_status = git_status(&repo).await.unwrap();
        assert!(clean_status.is_clean);
        assert_eq!(clean_status.branch.as_deref(), Some("main"));

        fs::write(repo.join("README.md"), "# Hello\nupdated\n").unwrap();
        fs::write(repo.join("notes.txt"), "untracked\n").unwrap();
        let dirty_status = git_status(&repo).await.unwrap();
        assert!(!dirty_status.is_clean);
        assert_eq!(dirty_status.entries.len(), 2);

        let diff = git_diff(&repo, None, false, &[]).await.unwrap();
        assert!(diff.contains("+updated"));

        run_git_sync(&repo, &["checkout", "--", "README.md"]).await;
        let _ = fs::remove_file(repo.join("notes.txt"));

        // Branches + suggestions
        run_git_sync(&repo, &["branch", "feature/login"]).await;
        run_git_sync(&repo, &["branch", "feature/logout"]).await;
        let branches = git_branches(&repo).await.unwrap();
        assert!(branches.iter().any(|b| b.name == "main" && b.is_current));
        let suggestions = suggest_branches(&repo, "feature/log", 5).await.unwrap();
        assert_eq!(suggestions.len(), 2);

        // Worktree add, list, remove
        let wt = git_worktree_add(&repo, "feature/wt-test", None, Some("main"), false)
            .await
            .unwrap();
        assert!(wt.path.exists());
        assert_eq!(wt.branch.as_deref(), Some("feature/wt-test"));

        let list = git_worktree_list(&repo).await.unwrap();
        assert_eq!(list.len(), 2);

        git_worktree_remove(&wt.path, Some("feature/wt-test"), true)
            .await
            .unwrap();
        assert!(!wt.path.exists());

        // Local clone
        let clone_dest = base.join("cloned-repo");
        let canon_repo = canonical_git_path(&repo)
            .to_string_lossy()
            .replace('\\', "/");
        let url = if canon_repo.starts_with('/') {
            format!("file://{canon_repo}")
        } else {
            format!("file:///{canon_repo}")
        };
        let cloned = git_clone(&url, &clone_dest, Some("main"), None, None)
            .await
            .unwrap();
        assert!(cloned.join("README.md").is_file());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validates_git_branch_names() {
        assert!(validate_branch_name("feature/login-1").is_ok());
        assert!(validate_branch_name("").is_err());
        assert!(validate_branch_name("-bad").is_err());
        assert!(validate_branch_name("a..b").is_err());
        assert!(validate_branch_name("a.lock").is_err());
        assert!(validate_branch_name("has space").is_err());
    }

    async fn spawn_mock_http_server(
        expected_method: &'static str,
        expected_path: &'static str,
        response_json: &'static str,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            assert!(
                first_line.starts_with(&format!("{expected_method} {expected_path}")),
                "unexpected request line: {first_line}"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_json.len(),
                response_json
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn forge_client_supports_github_gitlab_and_azure_devops() {
        // GitHub create PR
        let gh_url = spawn_mock_http_server(
            "POST",
            "/repos/octo/app/pulls",
            r#"{"number":42,"title":"Add feature","body":"Details","state":"open","draft":false,"html_url":"https://github.com/octo/app/pull/42","head":{"ref":"feat"},"base":{"ref":"main"},"user":{"login":"alice"}}"#,
        )
        .await;
        let gh = GitForgeClient::new(GitForgeKind::GitHub, gh_url, "gh_tok");
        let gh_pr = gh
            .create_pull_request(
                &ForgeRepoTarget::new("octo", "app"),
                &CreatePullRequestInput {
                    title: "Add feature".to_string(),
                    body: Some("Details".to_string()),
                    head_branch: "feat".to_string(),
                    base_branch: "main".to_string(),
                    draft: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(gh_pr.number, 42);
        assert_eq!(gh_pr.state, "OPEN");
        assert_eq!(gh_pr.author.as_deref(), Some("alice"));

        // GitLab list MRs
        let gl_url = spawn_mock_http_server(
            "GET",
            "/api/v4/projects/team%2Fapp/merge_requests?state=opened",
            r#"[{"iid":7,"title":"Fix bug","description":"Body","state":"opened","draft":true,"web_url":"https://gitlab.example.com/team/app/-/merge_requests/7","source_branch":"fix","target_branch":"main","author":{"username":"bob"}}]"#,
        )
        .await;
        let gl = GitForgeClient::new(GitForgeKind::GitLab, gl_url, "gl_tok");
        let mrs = gl
            .list_pull_requests(&ForgeRepoTarget::new("team", "app"), Some("open"))
            .await
            .unwrap();
        assert_eq!(mrs.len(), 1);
        assert_eq!(mrs[0].number, 7);
        assert!(mrs[0].is_draft);

        // Azure DevOps get PR
        let ado_url = spawn_mock_http_server(
            "GET",
            "/myorg/myproj/_apis/git/repositories/myrepo/pullrequests/99?api-version=7.1",
            r#"{"pullRequestId":99,"title":"ADO PR","description":"Desc","status":"completed","isDraft":false,"sourceRefName":"refs/heads/feat","targetRefName":"refs/heads/main","createdBy":{"displayName":"Carol"},"_links":{"web":{"href":"https://dev.azure.com/myorg/myproj/_git/myrepo/pullrequest/99"}}}"#,
        )
        .await;
        let ado = GitForgeClient::new(GitForgeKind::AzureDevOps, ado_url, "ado_tok");
        let ado_pr = ado
            .get_pull_request(&ForgeRepoTarget::azure("myorg", "myproj", "myrepo"), 99)
            .await
            .unwrap();
        assert_eq!(ado_pr.number, 99);
        assert_eq!(ado_pr.state, "MERGED");
        assert_eq!(ado_pr.head_branch, "feat");
        assert_eq!(ado_pr.base_branch, "main");
    }
}

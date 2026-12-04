//! Workspace-confined filesystem service for Rust Harness.
//!
//! Enforces strict root containment (rejecting `..`, absolute paths, NUL bytes,
//! and symlink escapes outside the workspace root), supports directory listing
//! with gitignore awareness, line-windowed file reads with binary detection,
//! writes, atomic text edits, directory creation, deletion, and stat.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default maximum bytes read in a single `read_file` call (10 MiB).
pub const DEFAULT_MAX_READ_BYTES: usize = 10 * 1024 * 1024;

/// Number of leading bytes inspected for binary detection.
const BINARY_SNIFF_BYTES: usize = 8192;

/// Errors returned by [`WorkspaceFs`] operations.
#[derive(Debug, Error)]
pub enum WorkspaceFsError {
    #[error("invalid workspace path: {0}")]
    InvalidPath(String),

    #[error("path not found: {0}")]
    NotFound(String),

    #[error("path is not a directory: {0}")]
    NotADirectory(String),

    #[error("path is not a regular file: {0}")]
    NotAFile(String),

    #[error("path already exists: {0}")]
    AlreadyExists(String),

    #[error("directory is not empty: {0}")]
    DirectoryNotEmpty(String),

    #[error("invalid edit: {0}")]
    InvalidEdit(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Discriminator for a filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    File,
    Directory,
    Symlink,
    Other,
}

/// Metadata for a single file, directory, or symlink inside a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsEntry {
    pub id: String,
    pub name: String,
    pub path: String,
    #[serde(rename = "type")]
    pub entry_type: EntryType,
    pub bytes: Option<u64>,
    pub modified_at: Option<i64>,
    pub is_symlink: bool,
}

/// Sort order for directory listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortOrder {
    #[default]
    Asc,
    Desc,
}

/// Options controlling [`WorkspaceFs::list_directory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListDirectoryOptions {
    pub limit: Option<usize>,
    pub after: Option<String>,
    pub order: SortOrder,
    pub include_hidden: bool,
    pub respect_gitignore: bool,
}

impl Default for ListDirectoryOptions {
    fn default() -> Self {
        Self {
            limit: None,
            after: None,
            order: SortOrder::Asc,
            include_hidden: true,
            respect_gitignore: false,
        }
    }
}

/// Paginated directory listing returned by [`WorkspaceFs::list_directory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryListing {
    pub entries: Vec<FsEntry>,
    pub first_id: Option<String>,
    pub last_id: Option<String>,
    pub has_more: bool,
}

/// Options controlling [`WorkspaceFs::read_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReadFileOptions {
    /// 1-based line offset for text files. Defaults to 1.
    pub offset: Option<usize>,
    /// Maximum number of lines to return for text files.
    pub limit: Option<usize>,
    /// Maximum bytes to read from disk. Defaults to [`DEFAULT_MAX_READ_BYTES`].
    pub max_bytes: Option<usize>,
}

/// Encoding used in [`FileReadResult::content`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileEncoding {
    Utf8,
    Base64,
}

/// Result of [`WorkspaceFs::read_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadResult {
    pub path: String,
    pub encoding: FileEncoding,
    pub content: String,
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
    pub bytes: usize,
    pub total_bytes: u64,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
    pub returned_lines: Option<usize>,
    pub total_lines: Option<usize>,
    pub truncated: bool,
    pub is_binary: bool,
}

/// Result of [`WorkspaceFs::write_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFileResult {
    pub path: String,
    pub created: bool,
    pub bytes_written: usize,
    pub entry: FsEntry,
}

/// A single exact text replacement for [`WorkspaceFs::edit_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextReplacement {
    pub old_text: String,
    pub new_text: String,
}

/// Options controlling [`WorkspaceFs::edit_file_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EditFileOptions {
    pub replace_all: bool,
}

/// Result of [`WorkspaceFs::edit_file`] or [`WorkspaceFs::edit_file_batch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditFileResult {
    pub path: String,
    pub replacements: usize,
    pub bytes_before: u64,
    pub bytes_after: usize,
    pub entry: FsEntry,
}

/// Result of [`WorkspaceFs::create_directory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateDirectoryResult {
    pub path: String,
    pub created: bool,
    pub entry: FsEntry,
}

/// Result of [`WorkspaceFs::delete_path`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteResult {
    pub path: String,
    pub deleted: bool,
    #[serde(rename = "type")]
    pub entry_type: EntryType,
    pub bytes_deleted: Option<u64>,
    pub entries_deleted: Option<usize>,
}

/// Workspace-confined filesystem service.
#[derive(Debug, Clone)]
pub struct WorkspaceFs {
    canonical_root: PathBuf,
}

impl WorkspaceFs {
    /// Create a [`WorkspaceFs`] confined to `root`.
    ///
    /// Canonicalizes `root` and verifies that it is an existing directory.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, WorkspaceFsError> {
        let root_ref = root.as_ref();
        let meta = fs::metadata(root_ref).map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => {
                WorkspaceFsError::NotFound(root_ref.display().to_string())
            }
            _ => WorkspaceFsError::Io(err),
        })?;
        if !meta.is_dir() {
            return Err(WorkspaceFsError::NotADirectory(
                root_ref.display().to_string(),
            ));
        }
        let canonical_root = fs::canonicalize(root_ref)?;
        Ok(Self { canonical_root })
    }

    /// Return the canonicalized workspace root path.
    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    /// Normalize and validate a workspace-relative path without touching the disk.
    ///
    /// Rejects NUL bytes, absolute paths, Windows drive/UNC prefixes, and any `..`
    /// traversal segments. Empty string and `"."` normalize to `""`.
    pub fn validate_relative_path(raw: &str) -> Result<String, WorkspaceFsError> {
        if raw.contains('\0') {
            return Err(WorkspaceFsError::InvalidPath(
                "path contains NUL bytes".to_string(),
            ));
        }
        if raw.starts_with('/') || raw.starts_with('\\') {
            return Err(WorkspaceFsError::InvalidPath(
                "absolute paths are not allowed".to_string(),
            ));
        }
        // Reject Windows drive-letter prefixes (e.g. "C:foo" or "C:/foo") on all platforms.
        let bytes = raw.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(WorkspaceFsError::InvalidPath(
                "absolute or drive-qualified paths are not allowed".to_string(),
            ));
        }

        let normalized_input = raw.replace('\\', "/");
        let mut parts: Vec<&str> = Vec::new();
        for segment in normalized_input.split('/') {
            if segment.is_empty() || segment == "." {
                continue;
            }
            if segment == ".." {
                return Err(WorkspaceFsError::InvalidPath(
                    "path traversal ('..') is not allowed".to_string(),
                ));
            }
            parts.push(segment);
        }

        // Cross-check with std::path::Path in case of platform-specific prefix components.
        let joined = parts.join("/");
        for comp in Path::new(&joined).components() {
            match comp {
                Component::Normal(_) | Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(WorkspaceFsError::InvalidPath(format!(
                        "path {raw:?} is not a valid relative path"
                    )));
                }
            }
        }

        Ok(joined)
    }

    /// Resolve an existing path and guarantee its canonical target stays inside `root`.
    pub fn resolve_existing(&self, raw: &str) -> Result<(String, PathBuf), WorkspaceFsError> {
        let rel = Self::validate_relative_path(raw)?;
        if rel.is_empty() {
            return Ok((rel, self.canonical_root.clone()));
        }
        let candidate = self.join_validated(&rel);
        let canonical = fs::canonicalize(&candidate).map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => WorkspaceFsError::NotFound(rel.clone()),
            _ => WorkspaceFsError::Io(err),
        })?;
        self.ensure_contained(&canonical, raw)?;
        Ok((rel, canonical))
    }

    /// Resolve a target path that may not exist yet, verifying every existing
    /// ancestor and symlink stays inside `root` (and rejecting dangling symlinks).
    fn resolve_for_create(&self, raw: &str) -> Result<(String, PathBuf), WorkspaceFsError> {
        let rel = Self::validate_relative_path(raw)?;
        if rel.is_empty() {
            return Err(WorkspaceFsError::InvalidPath(
                "cannot perform file or directory creation on workspace root".to_string(),
            ));
        }

        let mut current = self.canonical_root.clone();
        let segments: Vec<&str> = rel.split('/').collect();
        let mut hit_missing = false;

        for (idx, seg) in segments.iter().enumerate() {
            current.push(seg);
            if hit_missing {
                continue;
            }
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        match fs::canonicalize(&current) {
                            Ok(resolved) => {
                                self.ensure_contained(&resolved, raw)?;
                                current = resolved;
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                return Err(WorkspaceFsError::InvalidPath(format!(
                                    "path {raw:?} traverses a broken symlink"
                                )));
                            }
                            Err(err) => return Err(WorkspaceFsError::Io(err)),
                        }
                    } else {
                        let resolved = fs::canonicalize(&current)?;
                        self.ensure_contained(&resolved, raw)?;
                    }
                    let is_last = idx + 1 == segments.len();
                    if !is_last && !current.is_dir() {
                        return Err(WorkspaceFsError::NotADirectory(segments[..=idx].join("/")));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    hit_missing = true;
                }
                Err(err) => return Err(WorkspaceFsError::Io(err)),
            }
        }

        Ok((rel, current))
    }

    /// Validate that `raw`'s parent directory exists and stays inside `root`,
    /// returning `(rel, leaf_path)` without following a symlink at the leaf.
    fn resolve_parent_for_leaf(&self, raw: &str) -> Result<(String, PathBuf), WorkspaceFsError> {
        let rel = Self::validate_relative_path(raw)?;
        if rel.is_empty() {
            return Ok((String::new(), self.canonical_root.clone()));
        }
        let (parent_rel, leaf_name) = match rel.rsplit_once('/') {
            Some((p, l)) => (p, l),
            None => ("", rel.as_str()),
        };
        let (_, canonical_parent) = self.resolve_existing(parent_rel)?;
        if !canonical_parent.is_dir() {
            return Err(WorkspaceFsError::NotADirectory(parent_rel.to_string()));
        }
        Ok((rel.clone(), canonical_parent.join(leaf_name)))
    }

    fn join_validated(&self, rel: &str) -> PathBuf {
        let mut path = self.canonical_root.clone();
        if !rel.is_empty() {
            for seg in rel.split('/') {
                path.push(seg);
            }
        }
        path
    }

    fn ensure_contained(&self, canonical: &Path, raw: &str) -> Result<(), WorkspaceFsError> {
        if !canonical.starts_with(&self.canonical_root) {
            return Err(WorkspaceFsError::InvalidPath(format!(
                "path {raw:?} escapes the workspace root"
            )));
        }
        Ok(())
    }

    /// Build a gitignore matcher covering `.git/info/exclude` and all `.gitignore`
    /// files along the ancestor chain from workspace root down to `dir`.
    fn build_gitignore_for_dir(&self, dir: &Path) -> Result<Gitignore, WorkspaceFsError> {
        let mut builder = GitignoreBuilder::new(&self.canonical_root);
        let git_exclude = self
            .canonical_root
            .join(".git")
            .join("info")
            .join("exclude");
        if git_exclude.is_file() {
            let _ = builder.add(&git_exclude);
        }

        let mut dirs = vec![self.canonical_root.clone()];
        if let Ok(rel) = dir.strip_prefix(&self.canonical_root) {
            let mut acc = self.canonical_root.clone();
            for comp in rel.components() {
                if let Component::Normal(seg) = comp {
                    acc.push(seg);
                    dirs.push(acc.clone());
                }
            }
        }
        for d in dirs {
            let gi = d.join(".gitignore");
            if gi.is_file() {
                let _ = builder.add(&gi);
            }
        }
        builder
            .build()
            .map_err(|err| WorkspaceFsError::InvalidArgument(err.to_string()))
    }

    /// Check whether `relative_path` is ignored by `.gitignore` rules or is inside `.git`.
    pub fn is_ignored(&self, relative_path: &str) -> Result<bool, WorkspaceFsError> {
        let rel = Self::validate_relative_path(relative_path)?;
        if rel.is_empty() {
            return Ok(false);
        }
        if rel == ".git" || rel.starts_with(".git/") {
            return Ok(true);
        }
        let parent_rel = rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        let (_, canonical_parent) = self.resolve_existing(parent_rel)?;
        let leaf_name = rel.rsplit_once('/').map(|(_, l)| l).unwrap_or(rel.as_str());
        let leaf = canonical_parent.join(leaf_name);
        let is_dir = fs::metadata(&leaf).map(|m| m.is_dir()).unwrap_or(false);
        let gi = self.build_gitignore_for_dir(&canonical_parent)?;
        Ok(gi.matched_path_or_any_parents(&leaf, is_dir).is_ignore())
    }

    /// List entries in a directory inside the workspace.
    pub fn list_directory(
        &self,
        path: &str,
        options: ListDirectoryOptions,
    ) -> Result<DirectoryListing, WorkspaceFsError> {
        let (rel, resolved) = self.resolve_existing(path)?;
        if !resolved.is_dir() {
            return Err(WorkspaceFsError::NotADirectory(rel));
        }

        let gi = if options.respect_gitignore {
            Some(self.build_gitignore_for_dir(&resolved)?)
        } else {
            None
        };

        let mut items: Vec<FsEntry> = Vec::new();
        for entry_res in fs::read_dir(&resolved)? {
            let dir_entry = match entry_res {
                Ok(e) => e,
                Err(_) => continue,
            };
            let name = match dir_entry.file_name().into_string() {
                Ok(n) => n,
                Err(_) => continue,
            };
            if !options.include_hidden && name.starts_with('.') {
                continue;
            }
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let child_path = dir_entry.path();
            if let Some(ref matcher) = gi {
                if name == ".git" {
                    continue;
                }
                let is_dir = fs::metadata(&child_path)
                    .map(|m| m.is_dir())
                    .unwrap_or(false);
                if matcher
                    .matched_path_or_any_parents(&child_path, is_dir)
                    .is_ignore()
                {
                    continue;
                }
            }
            if let Some(fs_entry) = self.describe_entry(&child_path, &name, &child_rel) {
                items.push(fs_entry);
            }
        }

        items.sort_by(|a, b| match options.order {
            SortOrder::Asc => a.id.cmp(&b.id),
            SortOrder::Desc => b.id.cmp(&a.id),
        });

        let start = match options.after.as_deref() {
            Some(cursor) => items
                .iter()
                .position(|entry| match options.order {
                    SortOrder::Asc => entry.id.as_str() > cursor,
                    SortOrder::Desc => entry.id.as_str() < cursor,
                })
                .unwrap_or(items.len()),
            None => 0,
        };

        let remaining = &items[start..];
        let limit = options.limit.unwrap_or(remaining.len());
        let has_more = remaining.len() > limit;
        let page: Vec<FsEntry> = remaining.iter().take(limit).cloned().collect();
        let first_id = page.first().map(|e| e.id.clone());
        let last_id = page.last().map(|e| e.id.clone());

        Ok(DirectoryListing {
            entries: page,
            first_id,
            last_id,
            has_more,
        })
    }

    /// Read a regular file inside the workspace with optional line windowing and
    /// automatic binary detection.
    pub fn read_file(
        &self,
        path: &str,
        options: ReadFileOptions,
    ) -> Result<FileReadResult, WorkspaceFsError> {
        let offset = options.offset.unwrap_or(1);
        if offset == 0 {
            return Err(WorkspaceFsError::InvalidArgument(
                "offset must be >= 1".to_string(),
            ));
        }
        if options.limit == Some(0) {
            return Err(WorkspaceFsError::InvalidArgument(
                "limit must be >= 1".to_string(),
            ));
        }
        let max_bytes = options.max_bytes.unwrap_or(DEFAULT_MAX_READ_BYTES);
        if max_bytes == 0 {
            return Err(WorkspaceFsError::InvalidArgument(
                "max_bytes must be >= 1".to_string(),
            ));
        }

        let (rel, resolved) = self.resolve_existing(path)?;
        if rel.is_empty() {
            return Err(WorkspaceFsError::InvalidPath(
                "cannot read the workspace root as a file".to_string(),
            ));
        }
        let meta = fs::metadata(&resolved)?;
        if meta.is_dir() {
            return Err(WorkspaceFsError::NotAFile(rel));
        }
        if !meta.is_file() {
            return Err(WorkspaceFsError::NotAFile(rel));
        }
        let total_bytes = meta.len();

        let file = File::open(&resolved)?;
        let mut raw = Vec::new();
        file.take((max_bytes + 1) as u64).read_to_end(&mut raw)?;

        let byte_truncated = raw.len() > max_bytes;
        let capped = if byte_truncated {
            &raw[..max_bytes]
        } else {
            &raw[..]
        };

        let sniff_len = capped.len().min(BINARY_SNIFF_BYTES);
        let sniff_is_binary = is_binary_prefix(
            &capped[..sniff_len],
            capped.len() > sniff_len || byte_truncated,
        );

        if !sniff_is_binary && let Some(text) = decode_utf8_capped(capped, byte_truncated) {
            let lines: Vec<&str> = text.split_inclusive('\n').collect();
            let start = offset - 1;
            let returned_slice = if start >= lines.len() {
                &[][..]
            } else {
                let end = match options.limit {
                    Some(lim) => start.saturating_add(lim).min(lines.len()),
                    None => lines.len(),
                };
                &lines[start..end]
            };
            let content: String = returned_slice.concat();
            let returned_lines = returned_slice.len();
            let line_truncated = start.saturating_add(returned_lines) < lines.len();
            let raw_bytes = content.as_bytes().to_vec();
            let bytes = raw_bytes.len();
            let total_lines = if byte_truncated {
                None
            } else {
                Some(lines.len())
            };
            return Ok(FileReadResult {
                path: rel,
                encoding: FileEncoding::Utf8,
                content,
                raw_bytes,
                bytes,
                total_bytes,
                offset: Some(offset),
                limit: options.limit,
                returned_lines: Some(returned_lines),
                total_lines,
                truncated: byte_truncated || line_truncated,
                is_binary: false,
            });
        }

        let raw_bytes = capped.to_vec();
        let bytes = raw_bytes.len();
        let content = encode_base64(&raw_bytes);
        let truncated = (bytes as u64) < total_bytes || byte_truncated;

        Ok(FileReadResult {
            path: rel,
            encoding: FileEncoding::Base64,
            content,
            raw_bytes,
            bytes,
            total_bytes,
            offset: None,
            limit: None,
            returned_lines: None,
            total_lines: None,
            truncated,
            is_binary: true,
        })
    }

    /// Write bytes to a file inside the workspace, creating parent directories if needed.
    pub fn write_file(
        &self,
        path: &str,
        content: &[u8],
    ) -> Result<WriteFileResult, WorkspaceFsError> {
        let (rel, target) = self.resolve_for_create(path)?;
        if let Ok(meta) = fs::symlink_metadata(&target)
            && meta.is_dir()
        {
            return Err(WorkspaceFsError::NotAFile(rel));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let created = !target.exists();
        fs::write(&target, content)?;
        let entry = self
            .describe_entry(&target, leaf_name(&rel), &rel)
            .ok_or_else(|| WorkspaceFsError::NotFound(rel.clone()))?;

        Ok(WriteFileResult {
            path: rel,
            created,
            bytes_written: content.len(),
            entry,
        })
    }

    /// Apply a single exact `old_text` -> `new_text` replacement to a UTF-8 file.
    pub fn edit_file(
        &self,
        path: &str,
        old_text: &str,
        new_text: &str,
    ) -> Result<EditFileResult, WorkspaceFsError> {
        let replacement = TextReplacement {
            old_text: old_text.to_string(),
            new_text: new_text.to_string(),
        };
        self.edit_file_batch(path, &[replacement], EditFileOptions::default())
    }

    /// Apply a sequence of exact text replacements to a UTF-8 file.
    pub fn edit_file_batch(
        &self,
        path: &str,
        edits: &[TextReplacement],
        options: EditFileOptions,
    ) -> Result<EditFileResult, WorkspaceFsError> {
        if edits.is_empty() {
            return Err(WorkspaceFsError::InvalidEdit(
                "at least one edit replacement is required".to_string(),
            ));
        }

        let (rel, resolved) = self.resolve_existing(path)?;
        if rel.is_empty() {
            return Err(WorkspaceFsError::InvalidPath(
                "cannot edit the workspace root".to_string(),
            ));
        }
        let meta = fs::metadata(&resolved)?;
        if !meta.is_file() {
            return Err(WorkspaceFsError::NotAFile(rel));
        }
        let bytes_before = meta.len();

        let raw = fs::read(&resolved)?;
        let mut updated = String::from_utf8(raw).map_err(|_| {
            WorkspaceFsError::InvalidEdit(format!("file {rel:?} is not valid UTF-8 text"))
        })?;

        let mut total_replacements = 0usize;
        for edit in edits {
            if edit.old_text.is_empty() {
                return Err(WorkspaceFsError::InvalidEdit(
                    "old_text must not be empty".to_string(),
                ));
            }
            let count = updated.matches(&edit.old_text).count();
            if count == 0 {
                let preview: String = edit.old_text.chars().take(80).collect();
                return Err(WorkspaceFsError::InvalidEdit(format!(
                    "could not find old_text in {rel:?}: {preview:?}"
                )));
            }
            if count > 1 && !options.replace_all {
                return Err(WorkspaceFsError::InvalidEdit(format!(
                    "old_text matched {count} locations in {rel:?}; provide a more specific edit"
                )));
            }
            if options.replace_all {
                updated = updated.replace(&edit.old_text, &edit.new_text);
                total_replacements += count;
            } else {
                updated = updated.replacen(&edit.old_text, &edit.new_text, 1);
                total_replacements += 1;
            }
        }

        let bytes_after = updated.len();
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&resolved)?
            .write_all_bytes(updated.as_bytes())?;

        let entry = self
            .describe_entry(&resolved, leaf_name(&rel), &rel)
            .ok_or_else(|| WorkspaceFsError::NotFound(rel.clone()))?;

        Ok(EditFileResult {
            path: rel,
            replacements: total_replacements,
            bytes_before,
            bytes_after,
            entry,
        })
    }

    /// Create a directory inside the workspace.
    pub fn create_directory(
        &self,
        path: &str,
        create_parents: bool,
    ) -> Result<CreateDirectoryResult, WorkspaceFsError> {
        let (rel, target) = self.resolve_for_create(path)?;
        let mut created = false;

        match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.is_dir() {
                    // Existing directory: idempotent success.
                } else if meta.file_type().is_symlink() && target.is_dir() {
                    // Contained symlink pointing to a contained directory.
                } else {
                    return Err(WorkspaceFsError::AlreadyExists(rel));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if create_parents {
                    fs::create_dir_all(&target)?;
                } else {
                    fs::create_dir(&target)?;
                }
                created = true;
            }
            Err(err) => return Err(WorkspaceFsError::Io(err)),
        }

        let entry = self
            .describe_entry(&target, leaf_name(&rel), &rel)
            .ok_or_else(|| WorkspaceFsError::NotFound(rel.clone()))?;

        Ok(CreateDirectoryResult {
            path: rel,
            created,
            entry,
        })
    }

    /// Delete a file, symlink (without following it), or directory inside the workspace.
    pub fn delete_path(
        &self,
        path: &str,
        recursive: bool,
    ) -> Result<DeleteResult, WorkspaceFsError> {
        let (rel, leaf_path) = self.resolve_parent_for_leaf(path)?;
        if rel.is_empty() {
            return Err(WorkspaceFsError::InvalidPath(
                "cannot delete the workspace root".to_string(),
            ));
        }

        let meta = fs::symlink_metadata(&leaf_path).map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => WorkspaceFsError::NotFound(rel.clone()),
            _ => WorkspaceFsError::Io(err),
        })?;

        if meta.file_type().is_symlink() {
            fs::remove_file(&leaf_path)?;
            return Ok(DeleteResult {
                path: rel,
                deleted: true,
                entry_type: EntryType::Symlink,
                bytes_deleted: None,
                entries_deleted: Some(1),
            });
        }

        if meta.is_dir() {
            let has_children = fs::read_dir(&leaf_path)?.next().is_some();
            if has_children && !recursive {
                return Err(WorkspaceFsError::DirectoryNotEmpty(rel));
            }
            let entries_deleted = if recursive {
                let count = count_tree_entries(&leaf_path)?;
                fs::remove_dir_all(&leaf_path)?;
                Some(count)
            } else {
                fs::remove_dir(&leaf_path)?;
                Some(1)
            };
            return Ok(DeleteResult {
                path: rel,
                deleted: true,
                entry_type: EntryType::Directory,
                bytes_deleted: None,
                entries_deleted,
            });
        }

        let bytes_deleted = if meta.is_file() {
            Some(meta.len())
        } else {
            None
        };
        let entry_type = if meta.is_file() {
            EntryType::File
        } else {
            EntryType::Other
        };
        fs::remove_file(&leaf_path)?;
        Ok(DeleteResult {
            path: rel,
            deleted: true,
            entry_type,
            bytes_deleted,
            entries_deleted: Some(1),
        })
    }

    /// Stat a path inside the workspace without exposing metadata from targets
    /// outside the workspace root.
    pub fn stat_path(&self, path: &str) -> Result<FsEntry, WorkspaceFsError> {
        let (rel, leaf_path) = self.resolve_parent_for_leaf(path)?;
        if rel.is_empty() {
            let name = self
                .canonical_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(".")
                .to_string();
            let modified_at = fs::metadata(&self.canonical_root)
                .ok()
                .and_then(|m| modified_epoch(&m));
            return Ok(FsEntry {
                id: ".".to_string(),
                name,
                path: String::new(),
                entry_type: EntryType::Directory,
                bytes: None,
                modified_at,
                is_symlink: false,
            });
        }

        self.describe_entry(&leaf_path, leaf_name(&rel), &rel)
            .ok_or(WorkspaceFsError::NotFound(rel))
    }

    fn describe_entry(&self, full_path: &Path, name: &str, rel: &str) -> Option<FsEntry> {
        let link_meta = fs::symlink_metadata(full_path).ok()?;
        let is_symlink = link_meta.file_type().is_symlink();

        if is_symlink {
            if let Ok(resolved) = fs::canonicalize(full_path)
                && resolved.starts_with(&self.canonical_root)
                && let Ok(target_meta) = fs::metadata(&resolved)
            {
                let entry_type = classify_metadata(&target_meta);
                let bytes = if entry_type == EntryType::File {
                    Some(target_meta.len())
                } else {
                    None
                };
                return Some(FsEntry {
                    id: rel.to_string(),
                    name: name.to_string(),
                    path: rel.to_string(),
                    entry_type,
                    bytes,
                    modified_at: modified_epoch(&target_meta),
                    is_symlink: true,
                });
            }
            // Broken or out-of-workspace symlink: report safely without following.
            return Some(FsEntry {
                id: rel.to_string(),
                name: name.to_string(),
                path: rel.to_string(),
                entry_type: EntryType::Symlink,
                bytes: None,
                modified_at: modified_epoch(&link_meta),
                is_symlink: true,
            });
        }

        let entry_type = classify_metadata(&link_meta);
        let bytes = if entry_type == EntryType::File {
            Some(link_meta.len())
        } else {
            None
        };
        Some(FsEntry {
            id: rel.to_string(),
            name: name.to_string(),
            path: rel.to_string(),
            entry_type,
            bytes,
            modified_at: modified_epoch(&link_meta),
            is_symlink: false,
        })
    }
}

trait WriteAllBytes {
    fn write_all_bytes(&mut self, bytes: &[u8]) -> std::io::Result<()>;
}

impl WriteAllBytes for File {
    fn write_all_bytes(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        self.write_all(bytes)?;
        self.flush()
    }
}

fn leaf_name(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(_, l)| l).unwrap_or(rel)
}

fn classify_metadata(meta: &fs::Metadata) -> EntryType {
    if meta.is_dir() {
        EntryType::Directory
    } else if meta.is_file() {
        EntryType::File
    } else if meta.file_type().is_symlink() {
        EntryType::Symlink
    } else {
        EntryType::Other
    }
}

fn modified_epoch(meta: &fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
}

fn count_tree_entries(dir: &Path) -> std::io::Result<usize> {
    let mut count = 1usize;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            count += count_tree_entries(&entry.path())?;
        } else {
            count += 1;
        }
    }
    Ok(count)
}

/// Return whether a leading prefix contains NUL bytes or invalid UTF-8
/// (allowing an incomplete trailing multi-byte codepoint if `more_follows`).
pub(crate) fn is_binary_prefix(prefix: &[u8], more_follows: bool) -> bool {
    if prefix.contains(&0) {
        return true;
    }
    match std::str::from_utf8(prefix) {
        Ok(_) => false,
        Err(err) => !(more_follows && err.error_len().is_none()),
    }
}

fn decode_utf8_capped(capped: &[u8], truncated: bool) -> Option<String> {
    match std::str::from_utf8(capped) {
        Ok(text) => Some(text.to_string()),
        Err(err) => {
            if truncated && err.error_len().is_none() {
                let valid = &capped[..err.valid_up_to()];
                std::str::from_utf8(valid).ok().map(ToString::to_string)
            } else {
                None
            }
        }
    }
}

/// Minimal standard base64 encoder to avoid adding external dependencies.
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) & 0x3f] as char);
        out.push(TABLE[(triple >> 12) & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(triple >> 6) & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[triple & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempWorkspace {
        path: PathBuf,
    }

    impl TempWorkspace {
        fn new(label: &str) -> Self {
            let unique = format!(
                "rh-runner-fs-{label}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn rejects_path_traversal_and_absolute_paths() {
        let ws = TempWorkspace::new("traversal");
        let fs_svc = WorkspaceFs::new(&ws.path).unwrap();

        for bad in [
            "../secret.txt",
            "a/../../secret.txt",
            "sub/../outside",
            "/etc/passwd",
            "\\Windows\\System32",
            "C:\\secret.txt",
            "bad\0path.txt",
        ] {
            let err = fs_svc.resolve_existing(bad).unwrap_err();
            assert!(
                matches!(err, WorkspaceFsError::InvalidPath(_)),
                "expected InvalidPath for {bad:?}, got {err:?}"
            );
            let write_err = fs_svc.write_file(bad, b"data").unwrap_err();
            assert!(
                matches!(write_err, WorkspaceFsError::InvalidPath(_)),
                "expected InvalidPath on write for {bad:?}, got {write_err:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape_outside_root() {
        use std::os::unix::fs::symlink;

        let root_ws = TempWorkspace::new("sym-root");
        let outside_ws = TempWorkspace::new("sym-outside");
        fs::write(outside_ws.path.join("secret.txt"), b"top-secret").unwrap();

        symlink(&outside_ws.path, root_ws.path.join("escape_dir")).unwrap();
        symlink(
            outside_ws.path.join("secret.txt"),
            root_ws.path.join("escape_file"),
        )
        .unwrap();
        symlink(
            outside_ws.path.join("missing.txt"),
            root_ws.path.join("dangling_escape"),
        )
        .unwrap();

        let fs_svc = WorkspaceFs::new(&root_ws.path).unwrap();

        assert!(matches!(
            fs_svc.read_file("escape_file", ReadFileOptions::default()),
            Err(WorkspaceFsError::InvalidPath(_))
        ));
        assert!(matches!(
            fs_svc.read_file("escape_dir/secret.txt", ReadFileOptions::default()),
            Err(WorkspaceFsError::InvalidPath(_))
        ));
        assert!(matches!(
            fs_svc.write_file("escape_dir/new.txt", b"pwn"),
            Err(WorkspaceFsError::InvalidPath(_))
        ));
        assert!(matches!(
            fs_svc.write_file("dangling_escape", b"pwn"),
            Err(WorkspaceFsError::InvalidPath(_))
        ));
        assert!(matches!(
            fs_svc.create_directory("escape_dir/sub", true),
            Err(WorkspaceFsError::InvalidPath(_))
        ));

        // Statting an escaping symlink itself succeeds safely without leaking target size,
        // and deleting the link removes the link without touching the outside target.
        let st = fs_svc.stat_path("escape_file").unwrap();
        assert!(st.is_symlink);
        assert_eq!(st.entry_type, EntryType::Symlink);
        assert_eq!(st.bytes, None);

        let del = fs_svc.delete_path("escape_file", false).unwrap();
        assert!(del.deleted);
        assert_eq!(del.entry_type, EntryType::Symlink);
        assert!(outside_ws.path.join("secret.txt").exists());
    }

    #[test]
    fn read_file_supports_offset_limit_and_binary_detection() {
        let ws = TempWorkspace::new("read");
        let fs_svc = WorkspaceFs::new(&ws.path).unwrap();

        fs_svc
            .write_file("lines.txt", b"line1\nline2\nline3\nline4\n")
            .unwrap();
        let window = fs_svc
            .read_file(
                "lines.txt",
                ReadFileOptions {
                    offset: Some(2),
                    limit: Some(2),
                    max_bytes: None,
                },
            )
            .unwrap();
        assert!(!window.is_binary);
        assert_eq!(window.encoding, FileEncoding::Utf8);
        assert_eq!(window.content, "line2\nline3\n");
        assert_eq!(window.returned_lines, Some(2));
        assert_eq!(window.total_lines, Some(4));
        assert!(window.truncated);

        // Byte cap truncation sets total_lines to None and preserves valid UTF-8 boundary.
        fs_svc.write_file("utf8.txt", "ééé".as_bytes()).unwrap();
        let capped = fs_svc
            .read_file(
                "utf8.txt",
                ReadFileOptions {
                    offset: None,
                    limit: None,
                    max_bytes: Some(3),
                },
            )
            .unwrap();
        assert!(!capped.is_binary);
        assert_eq!(capped.content, "é");
        assert!(capped.truncated);
        assert_eq!(capped.total_lines, None);

        // Binary file with NUL bytes is detected and base64-encoded.
        let binary_payload = [0x89u8, b'P', b'N', b'G', 0x00, 0xff, 0x01];
        fs_svc.write_file("image.bin", &binary_payload).unwrap();
        let bin = fs_svc
            .read_file("image.bin", ReadFileOptions::default())
            .unwrap();
        assert!(bin.is_binary);
        assert_eq!(bin.encoding, FileEncoding::Base64);
        assert_eq!(bin.raw_bytes, binary_payload);
        assert_eq!(bin.content, encode_base64(&binary_payload));
    }

    #[test]
    fn write_edit_create_dir_stat_and_delete_lifecycle() {
        let ws = TempWorkspace::new("crud");
        let fs_svc = WorkspaceFs::new(&ws.path).unwrap();

        let dir = fs_svc.create_directory("src/nested", true).unwrap();
        assert!(dir.created);
        assert_eq!(dir.entry.entry_type, EntryType::Directory);

        let write_res = fs_svc
            .write_file("src/nested/app.rs", b"fn main() {\n    let x = 1;\n}\n")
            .unwrap();
        assert!(write_res.created);
        assert_eq!(write_res.bytes_written, 29);

        let edit_res = fs_svc
            .edit_file("src/nested/app.rs", "let x = 1;", "let x = 42;")
            .unwrap();
        assert_eq!(edit_res.replacements, 1);
        let after = fs_svc
            .read_file("src/nested/app.rs", ReadFileOptions::default())
            .unwrap();
        assert!(after.content.contains("let x = 42;"));

        // Non-unique match fails without replace_all.
        fs_svc.write_file("dup.txt", b"foo bar foo").unwrap();
        assert!(matches!(
            fs_svc.edit_file("dup.txt", "foo", "baz"),
            Err(WorkspaceFsError::InvalidEdit(_))
        ));
        let batch = fs_svc
            .edit_file_batch(
                "dup.txt",
                &[TextReplacement {
                    old_text: "foo".to_string(),
                    new_text: "baz".to_string(),
                }],
                EditFileOptions { replace_all: true },
            )
            .unwrap();
        assert_eq!(batch.replacements, 2);

        // Non-recursive delete of non-empty directory fails.
        assert!(matches!(
            fs_svc.delete_path("src", false),
            Err(WorkspaceFsError::DirectoryNotEmpty(_))
        ));
        let del_dir = fs_svc.delete_path("src", true).unwrap();
        assert!(del_dir.deleted);
        assert_eq!(del_dir.entry_type, EntryType::Directory);
        assert_eq!(del_dir.entries_deleted, Some(3));
        assert!(matches!(
            fs_svc.stat_path("src"),
            Err(WorkspaceFsError::NotFound(_))
        ));
    }

    #[test]
    fn list_directory_handles_hidden_gitignore_and_pagination() {
        let ws = TempWorkspace::new("gitignore");
        let fs_svc = WorkspaceFs::new(&ws.path).unwrap();

        fs_svc
            .write_file(".gitignore", b"ignored.log\ntarget/\n")
            .unwrap();
        fs_svc.write_file(".env", b"KEY=val").unwrap();
        fs_svc.write_file("ignored.log", b"noise").unwrap();
        fs_svc.create_directory("target", false).unwrap();
        fs_svc.write_file("a.rs", b"fn a() {}").unwrap();
        fs_svc.write_file("b.rs", b"fn b() {}").unwrap();

        assert!(fs_svc.is_ignored("ignored.log").unwrap());
        assert!(fs_svc.is_ignored("target").unwrap());
        assert!(!fs_svc.is_ignored("a.rs").unwrap());

        // Respect gitignore & exclude hidden files.
        let filtered = fs_svc
            .list_directory(
                "",
                ListDirectoryOptions {
                    include_hidden: false,
                    respect_gitignore: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let names: Vec<&str> = filtered.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["a.rs", "b.rs"]);

        // Pagination with cursor.
        let page1 = fs_svc
            .list_directory(
                "",
                ListDirectoryOptions {
                    limit: Some(1),
                    include_hidden: false,
                    respect_gitignore: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(page1.has_more);
        assert_eq!(page1.entries[0].name, "a.rs");

        let page2 = fs_svc
            .list_directory(
                "",
                ListDirectoryOptions {
                    limit: Some(1),
                    after: page1.last_id,
                    include_hidden: false,
                    respect_gitignore: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!page2.has_more);
        assert_eq!(page2.entries[0].name, "b.rs");
    }
}

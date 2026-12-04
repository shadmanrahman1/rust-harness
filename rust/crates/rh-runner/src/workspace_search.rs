//! Workspace fuzzy file search and regex/literal content search for Rust Harness.
//!
//! Uses `ignore::WalkBuilder` for gitignore-aware, deterministic file traversal,
//! a Smith-Waterman-style subsequence scorer for `frizbee`-compatible path
//! ranking, and `regex` for fast line-oriented content search.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use ignore::WalkBuilder;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::workspace_fs::is_binary_prefix;

/// Maximum query length accepted by [`content_search`] and fuzzy search.
pub const MAX_QUERY_LENGTH: usize = 4096;

const BINARY_SNIFF_BYTES: usize = 8192;
const SNIPPET_LEFT_CONTEXT: usize = 80;
const SNIPPET_WINDOW_CHARS: usize = 400;

// Fuzzy scoring weights tuned to match frizbee ranking priorities:
// exact match > prefix > word boundary > consecutive run > gapped subsequence.
const MATCH_SCORE: i64 = 16;
const EXACT_CASE_BONUS: i64 = 1;
const CONSECUTIVE_BONUS: i64 = 18;
const PATH_BOUNDARY_BONUS: i64 = 16;
const DELIM_BOUNDARY_BONUS: i64 = 12;
const CAMEL_BOUNDARY_BONUS: i64 = 12;
const GAP_OPEN_PENALTY: i64 = 5;
const GAP_EXTEND_PENALTY: i64 = 2;
const LEADING_GAP_PENALTY: i64 = 1;
const MAX_LEADING_GAP_PENALTY: i64 = 12;
const EXACT_MATCH_BONUS: i64 = 40;
const EXACT_CASE_MATCH_BONUS: i64 = 20;
const PREFIX_MATCH_BONUS: i64 = 24;

/// Errors returned by workspace search functions.
#[derive(Debug, Error)]
pub enum WorkspaceSearchError {
    #[error("invalid workspace root: {0}")]
    InvalidRoot(String),

    #[error("invalid query: {0}")]
    InvalidQuery(String),

    #[error("invalid regex: {0}")]
    InvalidRegex(String),

    #[error("invalid glob filter: {0}")]
    InvalidGlob(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Options controlling [`fuzzy_file_search_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzySearchOptions {
    pub limit: usize,
    pub include_hidden: bool,
    pub include_git_ignored: bool,
    pub include_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
}

impl Default for FuzzySearchOptions {
    fn default() -> Self {
        Self {
            limit: 500,
            include_hidden: false,
            include_git_ignored: false,
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
        }
    }
}

/// A single ranked file match returned by [`fuzzy_file_search`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzyFileMatch {
    pub path: String,
    pub name: String,
    pub score: i64,
    pub matched_indices: Vec<usize>,
    pub bytes: Option<u64>,
    pub modified_at: Option<i64>,
    pub is_symlink: bool,
}

/// Output of [`fuzzy_file_search`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzySearchResult {
    pub matches: Vec<FuzzyFileMatch>,
    pub truncated: bool,
    pub total_matched: usize,
}

/// Options controlling [`content_search_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentSearchOptions {
    pub regex: bool,
    pub case_sensitive: bool,
    pub include_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub include_hidden: bool,
    pub include_git_ignored: bool,
    pub limit: usize,
}

impl Default for ContentSearchOptions {
    fn default() -> Self {
        Self {
            regex: false,
            case_sensitive: false,
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
            include_hidden: false,
            include_git_ignored: false,
            limit: 500,
        }
    }
}

/// A single line match returned by [`content_search`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentMatch {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub match_start: usize,
    pub match_end: usize,
}

/// Output of [`content_search`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentSearchResult {
    pub matches: Vec<ContentMatch>,
    pub truncated: bool,
    pub files_searched: usize,
}

/// Enumerate workspace files via `ignore::WalkBuilder` and rank them with
/// `frizbee`-compatible fuzzy subsequence/boundary scoring.
pub fn fuzzy_file_search(
    root: impl AsRef<Path>,
    query: &str,
    limit: usize,
) -> Result<FuzzySearchResult, WorkspaceSearchError> {
    let options = FuzzySearchOptions {
        limit,
        ..Default::default()
    };
    fuzzy_file_search_with_options(root, query, &options)
}

/// Enumerate and fuzzy-rank workspace files with configurable hidden/gitignore
/// and glob options.
pub fn fuzzy_file_search_with_options(
    root: impl AsRef<Path>,
    query: &str,
    options: &FuzzySearchOptions,
) -> Result<FuzzySearchResult, WorkspaceSearchError> {
    let canonical_root = validate_root(root.as_ref())?;
    if query.len() > MAX_QUERY_LENGTH || query.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        return Err(WorkspaceSearchError::InvalidQuery(
            "query must be a single line of at most 4096 characters".to_string(),
        ));
    }
    if options.limit == 0 {
        return Ok(FuzzySearchResult {
            matches: Vec::new(),
            truncated: false,
            total_matched: 0,
        });
    }

    let include_res = compile_globs(&options.include_globs)?;
    let exclude_res = compile_globs(&options.exclude_globs)?;

    let walker = build_walker(
        &canonical_root,
        options.include_hidden,
        options.include_git_ignored,
    );

    let mut files: Vec<(String, Option<u64>, Option<i64>, bool)> = Vec::new();
    for entry in walker.build().flatten() {
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            continue;
        }
        let Ok(rel_path) = entry.path().strip_prefix(&canonical_root) else {
            continue;
        };
        let rel = normalize_rel_path(rel_path);
        if rel.is_empty() {
            continue;
        }
        if !passes_globs(&rel, &include_res, &exclude_res) {
            continue;
        }
        let is_symlink = ft.is_symlink();
        let (bytes, modified_at) = entry
            .metadata()
            .ok()
            .map(|m| {
                let b = if m.is_file() { Some(m.len()) } else { None };
                let t = m
                    .modified()
                    .ok()
                    .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64);
                (b, t)
            })
            .unwrap_or((None, None));
        files.push((rel, bytes, modified_at, is_symlink));
    }

    let words: Vec<&str> = query.split_whitespace().collect();
    if words.is_empty() {
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let total_matched = files.len();
        let truncated = total_matched > options.limit;
        let matches = files
            .into_iter()
            .take(options.limit)
            .map(|(path, bytes, modified_at, is_symlink)| FuzzyFileMatch {
                name: file_name(&path).to_string(),
                path,
                score: 0,
                matched_indices: Vec::new(),
                bytes,
                modified_at,
                is_symlink,
            })
            .collect();
        return Ok(FuzzySearchResult {
            matches,
            truncated,
            total_matched,
        });
    }

    let case_sensitive = words
        .iter()
        .any(|word| word.chars().any(|c| c.is_uppercase()));

    let mut scored: Vec<FuzzyFileMatch> = Vec::new();
    for (path, bytes, modified_at, is_symlink) in files {
        let Some(path_hit) = score_words(&path, &words, case_sensitive) else {
            continue;
        };
        let name = file_name(&path);
        let name_hit = score_words(name, &words, case_sensitive);
        let total_score = path_hit.score + name_hit.as_ref().map(|h| h.score).unwrap_or(0);

        let matched_indices = if let Some(nh) = name_hit {
            let folder_len = path.len() - name.len();
            let folder_utf16 = utf16_len(&path[..folder_len]);
            nh.indices
                .into_iter()
                .map(|idx| folder_utf16 + idx)
                .collect()
        } else {
            path_hit.indices
        };

        scored.push(FuzzyFileMatch {
            name: name.to_string(),
            path,
            score: total_score,
            matched_indices,
            bytes,
            modified_at,
            is_symlink,
        });
    }

    scored.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.path.len().cmp(&b.path.len()))
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_matched = scored.len();
    let truncated = total_matched > options.limit;
    scored.truncate(options.limit);

    Ok(FuzzySearchResult {
        matches: scored,
        truncated,
        total_matched,
    })
}

/// Search workspace file contents using `ignore::WalkBuilder` and `regex`.
pub fn content_search(
    root: impl AsRef<Path>,
    query: &str,
    regex: bool,
    case_sensitive: bool,
    include_globs: &[&str],
    limit: usize,
) -> Result<ContentSearchResult, WorkspaceSearchError> {
    let options = ContentSearchOptions {
        regex,
        case_sensitive,
        include_globs: include_globs.iter().map(|s| (*s).to_string()).collect(),
        limit,
        ..Default::default()
    };
    content_search_with_options(root, query, &options)
}

/// Search workspace file contents with full option control.
pub fn content_search_with_options(
    root: impl AsRef<Path>,
    query: &str,
    options: &ContentSearchOptions,
) -> Result<ContentSearchResult, WorkspaceSearchError> {
    let canonical_root = validate_root(root.as_ref())?;
    if query.trim().is_empty()
        || query.len() > MAX_QUERY_LENGTH
        || query.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
    {
        return Err(WorkspaceSearchError::InvalidQuery(
            "query must be a non-empty single line of at most 4096 characters".to_string(),
        ));
    }

    let pattern = if options.regex {
        query.to_string()
    } else {
        regex::escape(query)
    };
    let compiled = RegexBuilder::new(&pattern)
        .case_insensitive(!options.case_sensitive)
        .build()
        .map_err(|err| WorkspaceSearchError::InvalidRegex(err.to_string()))?;

    let include_res = compile_globs(&options.include_globs)?;
    let exclude_res = compile_globs(&options.exclude_globs)?;

    if options.limit == 0 {
        return Ok(ContentSearchResult {
            matches: Vec::new(),
            truncated: false,
            files_searched: 0,
        });
    }

    let walker = build_walker(
        &canonical_root,
        options.include_hidden,
        options.include_git_ignored,
    );

    let mut matches: Vec<ContentMatch> = Vec::new();
    let mut truncated = false;
    let mut files_searched = 0usize;

    'walk: for entry in walker.build().flatten() {
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let Ok(rel_path) = entry.path().strip_prefix(&canonical_root) else {
            continue;
        };
        let rel = normalize_rel_path(rel_path);
        if rel.is_empty() || !passes_globs(&rel, &include_res, &exclude_res) {
            continue;
        }

        let Ok(file) = File::open(entry.path()) else {
            continue;
        };
        let mut sniff = [0u8; BINARY_SNIFF_BYTES];
        let mut reader = BufReader::new(file);
        let sniff_len = match reader.read(&mut sniff) {
            Ok(n) => n,
            Err(_) => continue,
        };
        let more_follows = sniff_len == BINARY_SNIFF_BYTES;
        if is_binary_prefix(&sniff[..sniff_len], more_follows) {
            continue;
        }

        // Re-open or rewind to read lines cleanly from offset 0.
        let Ok(file) = File::open(entry.path()) else {
            continue;
        };
        files_searched += 1;
        let mut line_reader = BufReader::new(file);
        let mut line_buf = Vec::new();
        let mut line_num = 0usize;

        loop {
            line_buf.clear();
            let read_bytes = match line_reader.read_until(b'\n', &mut line_buf) {
                Ok(n) => n,
                Err(_) => break,
            };
            if read_bytes == 0 {
                break;
            }
            line_num += 1;
            if line_buf.contains(&0) {
                // Binary tail encountered mid-file; skip remaining lines.
                break;
            }
            let Ok(raw_line) = std::str::from_utf8(&line_buf) else {
                break;
            };
            let line = raw_line.trim_end_matches(['\r', '\n']);

            if let Some(found) = compiled.find(line) {
                if matches.len() >= options.limit {
                    truncated = true;
                    break 'walk;
                }
                let column = utf16_len(&line[..found.start()]) + 1;
                let (snippet, match_start, match_end) =
                    build_snippet(line, found.start(), found.end());
                matches.push(ContentMatch {
                    path: rel.clone(),
                    line: line_num,
                    column,
                    snippet,
                    match_start,
                    match_end,
                });
            }
        }
    }

    Ok(ContentSearchResult {
        matches,
        truncated,
        files_searched,
    })
}

fn validate_root(root: &Path) -> Result<PathBuf, WorkspaceSearchError> {
    let meta = std::fs::metadata(root)
        .map_err(|err| WorkspaceSearchError::InvalidRoot(format!("{}: {err}", root.display())))?;
    if !meta.is_dir() {
        return Err(WorkspaceSearchError::InvalidRoot(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    std::fs::canonicalize(root)
        .map_err(|err| WorkspaceSearchError::InvalidRoot(format!("{}: {err}", root.display())))
}

fn build_walker(
    canonical_root: &Path,
    include_hidden: bool,
    include_git_ignored: bool,
) -> WalkBuilder {
    let mut builder = WalkBuilder::new(canonical_root);
    builder
        .hidden(!include_hidden)
        .git_ignore(!include_git_ignored)
        .git_global(!include_git_ignored)
        .git_exclude(!include_git_ignored)
        .ignore(!include_git_ignored)
        .parents(true)
        .require_git(false)
        .follow_links(false)
        .filter_entry(|entry| entry.file_name() != ".git")
        .sort_by_file_name(|a, b| a.cmp(b));
    builder
}

fn normalize_rel_path(rel: &Path) -> String {
    let text = rel.to_string_lossy();
    if std::path::MAIN_SEPARATOR == '/' {
        text.into_owned()
    } else {
        text.replace(std::path::MAIN_SEPARATOR, "/")
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit_once('/').map(|(_, n)| n).unwrap_or(path)
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn build_snippet(line: &str, byte_start: usize, byte_end: usize) -> (String, usize, usize) {
    let char_starts: Vec<(usize, char)> = line.char_indices().collect();
    if char_starts.is_empty() {
        return (String::new(), 0, 0);
    }

    let match_char_start = char_starts
        .binary_search_by_key(&byte_start, |(idx, _)| *idx)
        .unwrap_or_else(|pos| pos);

    let left_char = match_char_start.saturating_sub(SNIPPET_LEFT_CONTEXT);
    let right_char = (left_char + SNIPPET_WINDOW_CHARS).min(char_starts.len());

    let left_byte = char_starts[left_char].0;
    let right_byte = if right_char < char_starts.len() {
        char_starts[right_char].0
    } else {
        line.len()
    };

    let prefix = if left_char > 0 { "…" } else { "" };
    let suffix = if right_char < char_starts.len() {
        "…"
    } else {
        ""
    };
    let slice = &line[left_byte..right_byte];
    let snippet = format!("{prefix}{slice}{suffix}");

    let clipped_start = byte_start.clamp(left_byte, right_byte);
    let clipped_end = byte_end.clamp(left_byte, right_byte);
    let prefix_u16 = utf16_len(prefix);
    let match_start = prefix_u16 + utf16_len(&line[left_byte..clipped_start]);
    let match_end = prefix_u16 + utf16_len(&line[left_byte..clipped_end]);

    (snippet, match_start, match_end)
}

fn compile_globs(globs: &[String]) -> Result<Vec<Regex>, WorkspaceSearchError> {
    let mut compiled = Vec::new();
    for raw in globs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_QUERY_LENGTH
            || trimmed.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
        {
            return Err(WorkspaceSearchError::InvalidGlob(
                "glob filter must be a single line of at most 4096 characters".to_string(),
            ));
        }
        if trimmed.starts_with('!') {
            return Err(WorkspaceSearchError::InvalidGlob(
                "negated '!' glob prefixes are not allowed in include_globs".to_string(),
            ));
        }
        let regex_str = glob_to_regex(trimmed);
        let re = RegexBuilder::new(&regex_str)
            .case_insensitive(true)
            .build()
            .map_err(|err| WorkspaceSearchError::InvalidGlob(err.to_string()))?;
        compiled.push(re);
    }
    Ok(compiled)
}

fn passes_globs(rel: &str, include: &[Regex], exclude: &[Regex]) -> bool {
    if exclude.iter().any(|re| re.is_match(rel)) {
        return false;
    }
    include.is_empty() || include.iter().any(|re| re.is_match(rel))
}

/// Translate a VSCode/Cursor-style glob pattern into an anchored regex over a
/// `/`-separated relative path.
fn glob_to_regex(pattern: &str) -> String {
    let mut pat = pattern.to_string();
    if !pat.contains('/') {
        pat = format!("**/{pat}");
    } else if pat.ends_with('/') {
        pat.push_str("**");
    }

    let chars: Vec<char> = pat.chars().collect();
    let n = chars.len();
    let mut out = String::from("^");
    let mut i = 0;

    while i < n {
        match chars[i] {
            '*' => {
                if i + 1 < n && chars[i + 1] == '*' {
                    if i + 2 < n && chars[i + 2] == '/' {
                        out.push_str("(?:.*/)?");
                        i += 3;
                    } else {
                        out.push_str(".*");
                        i += 2;
                    }
                } else {
                    out.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' => {
                out.push_str("[^/]");
                i += 1;
            }
            '{' => {
                if let Some(rel_close) = chars[i + 1..].iter().position(|&c| c == '}') {
                    let close = i + 1 + rel_close;
                    let inner: String = chars[i + 1..close].iter().collect();
                    let alts: Vec<String> = inner.split(',').map(regex::escape).collect();
                    out.push_str("(?:");
                    out.push_str(&alts.join("|"));
                    out.push(')');
                    i = close + 1;
                } else {
                    out.push_str(&regex::escape("{"));
                    i += 1;
                }
            }
            ch => {
                let mut buf = [0u8; 4];
                out.push_str(&regex::escape(ch.encode_utf8(&mut buf)));
                i += 1;
            }
        }
    }

    out.push('$');
    out
}

struct MultiWordScore {
    score: i64,
    indices: Vec<usize>,
}

fn score_words(haystack: &str, words: &[&str], case_sensitive: bool) -> Option<MultiWordScore> {
    let hay_chars: Vec<char> = haystack.chars().collect();
    if hay_chars.is_empty() {
        return None;
    }

    let mut utf16_offsets = Vec::with_capacity(hay_chars.len());
    let mut u16_pos = 0usize;
    for &ch in &hay_chars {
        utf16_offsets.push(u16_pos);
        u16_pos += ch.len_utf16();
    }

    let mut total_score = 0i64;
    let mut all_indices = Vec::new();

    for &word in words {
        let ndl_chars: Vec<char> = word.chars().collect();
        let hit = fuzzy_match_word(&hay_chars, &ndl_chars, case_sensitive)?;
        total_score += hit.score;
        for char_idx in hit.char_indices {
            all_indices.push(utf16_offsets[char_idx]);
        }
    }

    all_indices.sort_unstable();
    all_indices.dedup();

    Some(MultiWordScore {
        score: total_score,
        indices: all_indices,
    })
}

struct WordMatch {
    score: i64,
    char_indices: Vec<usize>,
}

fn fuzzy_match_word(hay: &[char], ndl: &[char], case_sensitive: bool) -> Option<WordMatch> {
    let m = hay.len();
    let n = ndl.len();
    if n == 0 {
        return Some(WordMatch {
            score: 0,
            char_indices: Vec::new(),
        });
    }
    if n > m || !is_subsequence(hay, ndl, case_sensitive) {
        return None;
    }

    const NEG_INF: i64 = i64::MIN / 4;
    let mut dp_prev = vec![NEG_INF; m];
    let mut dp_curr = vec![NEG_INF; m];
    let mut back = vec![usize::MAX; n * m];

    for i in 0..m {
        if chars_match(hay[i], ndl[0], case_sensitive) {
            let exact_case = if hay[i] == ndl[0] {
                EXACT_CASE_BONUS
            } else {
                0
            };
            let boundary = boundary_bonus(hay, i) * 2;
            let leading = (i as i64 * LEADING_GAP_PENALTY).min(MAX_LEADING_GAP_PENALTY);
            dp_prev[i] = MATCH_SCORE + exact_case + boundary - leading;
        }
    }

    for j in 1..n {
        dp_curr.fill(NEG_INF);
        let mut best_gapped = NEG_INF;
        let mut best_gapped_prev = usize::MAX;

        for i in j..m {
            if i >= 2 && dp_prev[i - 2] > NEG_INF / 2 {
                if best_gapped > NEG_INF / 2 {
                    best_gapped -= GAP_EXTEND_PENALTY;
                }
                let enter = dp_prev[i - 2] - GAP_OPEN_PENALTY;
                if enter > best_gapped {
                    best_gapped = enter;
                    best_gapped_prev = i - 2;
                }
            } else if best_gapped > NEG_INF / 2 {
                best_gapped -= GAP_EXTEND_PENALTY;
            }

            if !chars_match(hay[i], ndl[j], case_sensitive) {
                continue;
            }

            let exact_case = if hay[i] == ndl[j] {
                EXACT_CASE_BONUS
            } else {
                0
            };
            let b_bonus = boundary_bonus(hay, i);

            let consec = if dp_prev[i - 1] > NEG_INF / 2 {
                dp_prev[i - 1] + MATCH_SCORE + exact_case + CONSECUTIVE_BONUS + b_bonus
            } else {
                NEG_INF
            };

            let gapped = if best_gapped > NEG_INF / 2 {
                best_gapped + MATCH_SCORE + exact_case + b_bonus
            } else {
                NEG_INF
            };

            if consec >= gapped && consec > NEG_INF / 2 {
                dp_curr[i] = consec;
                back[j * m + i] = i - 1;
            } else if gapped > NEG_INF / 2 {
                dp_curr[i] = gapped;
                back[j * m + i] = best_gapped_prev;
            }
        }

        std::mem::swap(&mut dp_prev, &mut dp_curr);
    }

    let (best_end, mut best_score) = dp_prev
        .iter()
        .enumerate()
        .filter(|(_, s)| **s > NEG_INF / 2)
        .map(|(i, s)| (i, *s))
        .max_by(|(ia, sa), (ib, sb)| sa.cmp(sb).then_with(|| ib.cmp(ia)))?;

    // Apply exact / prefix match bonuses matching frizbee ranking priorities.
    if m == n
        && hay
            .iter()
            .zip(ndl.iter())
            .all(|(&h, &q)| chars_match(h, q, case_sensitive))
    {
        best_score += EXACT_MATCH_BONUS;
        if hay == ndl {
            best_score += EXACT_CASE_MATCH_BONUS;
        }
    } else if m >= n
        && hay[..n]
            .iter()
            .zip(ndl.iter())
            .all(|(&h, &q)| chars_match(h, q, case_sensitive))
    {
        best_score += PREFIX_MATCH_BONUS;
    }

    let mut char_indices = vec![0usize; n];
    let mut cur = best_end;
    for j in (0..n).rev() {
        char_indices[j] = cur;
        if j > 0 {
            cur = back[j * m + cur];
            if cur == usize::MAX {
                return None;
            }
        }
    }

    Some(WordMatch {
        score: best_score,
        char_indices,
    })
}

fn is_subsequence(hay: &[char], ndl: &[char], case_sensitive: bool) -> bool {
    let mut ni = 0usize;
    for &hc in hay {
        if chars_match(hc, ndl[ni], case_sensitive) {
            ni += 1;
            if ni == ndl.len() {
                return true;
            }
        }
    }
    false
}

#[inline]
fn chars_match(h: char, q: char, case_sensitive: bool) -> bool {
    if case_sensitive {
        h == q
    } else {
        h == q || h.to_lowercase().eq(q.to_lowercase())
    }
}

fn boundary_bonus(hay: &[char], idx: usize) -> i64 {
    if idx == 0 {
        return PATH_BOUNDARY_BONUS;
    }
    let prev = hay[idx - 1];
    let curr = hay[idx];
    if prev == '/' {
        PATH_BOUNDARY_BONUS
    } else if matches!(prev, '_' | '-' | '.' | ' ' | ':') {
        DELIM_BOUNDARY_BONUS
    } else if (prev.is_lowercase() || prev.is_ascii_digit()) && curr.is_uppercase() {
        CAMEL_BOUNDARY_BONUS
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "rh-runner-search-{label}-{}-{}",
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

        fn write(&self, rel: &str, content: &[u8]) {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, content).unwrap();
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn fuzzy_search_respects_hidden_and_gitignore() {
        let dir = TempDir::new("fuzzy-ignore");
        dir.write(".gitignore", b"*.log\nignored_dir/\n");
        dir.write(".hidden_file", b"secret");
        dir.write(".git/config", b"[core]");
        dir.write("debug.log", b"log");
        dir.write("ignored_dir/main.rs", b"ignored");
        dir.write("src/main.rs", b"fn main() {}");

        let res = fuzzy_file_search(&dir.path, "main", 50).unwrap();
        let paths: Vec<&str> = res.matches.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(paths, vec!["src/main.rs"]);

        let hidden_res = fuzzy_file_search(&dir.path, "hidden", 50).unwrap();
        assert!(hidden_res.matches.is_empty());
    }

    #[test]
    fn fuzzy_ranking_prioritizes_exact_prefix_boundary_and_consecutive() {
        let dir = TempDir::new("fuzzy-rank");
        // 1) Exact match vs prefix vs non-prefix vs gapped
        dir.write("main.rs", b"");
        dir.write("main_test.rs", b"");
        dir.write("domain.rs", b"");
        dir.write("src/m_a_i_n_helper.rs", b"");

        let res = fuzzy_file_search(&dir.path, "main.rs", 10).unwrap();
        let paths: Vec<&str> = res.matches.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(paths[0], "main.rs");
        assert_eq!(paths[1], "main_test.rs");
        let domain_pos = paths.iter().position(|&p| p == "domain.rs").unwrap();
        let gapped_pos = paths
            .iter()
            .position(|&p| p == "src/m_a_i_n_helper.rs")
            .unwrap();
        assert!(domain_pos < gapped_pos);

        // 2) Name match outranks directory-only match; prefix/boundary/consecutive outrank gapped.
        let dir2 = TempDir::new("fuzzy-boundary");
        dir2.write("src/foo/bar.rs", b"");
        dir2.write("src/foo/sub_bar.rs", b"");
        dir2.write("src/foo/b_a_r_extra.rs", b"");
        dir2.write("src/bar/foo.rs", b"");

        let res2 = fuzzy_file_search(&dir2.path, "bar", 10).unwrap();
        let paths2: Vec<&str> = res2.matches.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(
            paths2,
            vec![
                "src/foo/bar.rs",
                "src/foo/sub_bar.rs",
                "src/foo/b_a_r_extra.rs",
                "src/bar/foo.rs",
            ]
        );

        // 3) CamelCase / delimiter boundary outranks mid-word match.
        let dir3 = TempDir::new("fuzzy-camel");
        dir3.write("src/UserController.rs", b"");
        dir3.write("src/unaccounted.rs", b"");
        let res3 = fuzzy_file_search(&dir3.path, "uc", 10).unwrap();
        let paths3: Vec<&str> = res3.matches.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(paths3, vec!["src/UserController.rs", "src/unaccounted.rs"]);

        // 4) Blank query lists files in deterministic path order respecting limit.
        let browse = fuzzy_file_search(&dir2.path, "   ", 2).unwrap();
        assert!(browse.truncated);
        assert_eq!(browse.total_matched, 4);
        assert_eq!(browse.matches.len(), 2);
        assert_eq!(browse.matches[0].path, "src/bar/foo.rs");
        assert_eq!(browse.matches[1].path, "src/foo/b_a_r_extra.rs");
    }

    #[test]
    fn fuzzy_smart_case_and_multi_word_matching() {
        let dir = TempDir::new("fuzzy-case");
        dir.write("src/UserService.rs", b"");
        dir.write("src/user_helper.rs", b"");

        // Lowercase query matches both case-insensitively.
        let lower = fuzzy_file_search(&dir.path, "src user", 10).unwrap();
        assert_eq!(lower.matches.len(), 2);

        // Uppercase letter in query triggers case-sensitive matching.
        let upper = fuzzy_file_search(&dir.path, "UserService", 10).unwrap();
        let paths: Vec<&str> = upper.matches.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(paths, vec!["src/UserService.rs"]);
    }

    #[test]
    fn content_search_supports_regex_case_globs_limit_and_skips_binary() {
        let dir = TempDir::new("content");
        dir.write(".gitignore", b"ignored.rs\n");
        dir.write(".secret.rs", b"fn hidden_needle() {}\n");
        dir.write("ignored.rs", b"fn ignored_needle() {}\n");
        dir.write("src/lib.rs", b"pub fn HelloWorld() {}\nfn other() {}\n");
        dir.write("src/sub/mod.rs", b"let val = 42;\nlet hello_world = 1;\n");
        dir.write("docs/notes.md", b"HelloWorld in markdown\n");
        dir.write("assets/bin.dat", b"HelloWorld\x00\xff\xfe");

        // Case-insensitive literal search with include_globs.
        let lit = content_search(&dir.path, "helloworld", false, false, &["*.rs"], 50).unwrap();
        assert!(!lit.truncated);
        assert_eq!(lit.matches.len(), 1);
        assert_eq!(lit.matches[0].path, "src/lib.rs");
        assert_eq!(lit.matches[0].line, 1);
        assert_eq!(lit.matches[0].column, 8);
        assert!(lit.matches[0].snippet.contains("HelloWorld"));

        // Case-sensitive search distinguishes case.
        let cs = content_search(&dir.path, "helloworld", false, true, &["*.rs"], 50).unwrap();
        assert!(cs.matches.is_empty());

        // Regex search across multiple files and limit truncation.
        let rx = content_search(
            &dir.path,
            r"hello[_]?world",
            true,
            false,
            &["src/**/*.rs"],
            1,
        )
        .unwrap();
        assert!(rx.truncated);
        assert_eq!(rx.matches.len(), 1);

        let rx_all = content_search(
            &dir.path,
            r"hello[_]?world",
            true,
            false,
            &["src/**/*.rs"],
            50,
        )
        .unwrap();
        assert!(!rx_all.truncated);
        assert_eq!(rx_all.matches.len(), 2);
        assert_eq!(rx_all.matches[0].path, "src/lib.rs");
        assert_eq!(rx_all.matches[1].path, "src/sub/mod.rs");
        assert_eq!(rx_all.matches[1].line, 2);

        // Invalid regex returns InvalidRegex.
        assert!(matches!(
            content_search(&dir.path, "[unclosed", true, false, &[], 10),
            Err(WorkspaceSearchError::InvalidRegex(_))
        ));
    }
}

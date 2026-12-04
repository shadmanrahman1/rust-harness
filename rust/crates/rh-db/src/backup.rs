//! Online SQLite backup and restore helpers built on `rusqlite::backup::Backup`.

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::Connection;

use crate::Db;
use crate::error::Result;
use crate::schema::verify_or_upgrade_schema;

/// Summary statistics from an online SQLite backup or restore operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupStats {
    /// Total database pages reported by SQLite at completion.
    pub pages_total: i32,
    /// Remaining pages at completion (`0` when fully copied).
    pub pages_remaining: i32,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// Progress snapshot passed to [`backup_with_progress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupProgress {
    /// Total pages in the source database.
    pub total_pages: i32,
    /// Pages still remaining to copy.
    pub remaining_pages: i32,
}

/// Copy `src` online into `dst` using SQLite's incremental backup API,
/// safe while WAL readers and writers remain active on `src`.
pub fn backup_with_progress<F>(
    src: &Connection,
    dst: &mut Connection,
    pages_per_step: i32,
    pause: Duration,
    mut on_progress: F,
) -> Result<BackupStats>
where
    F: FnMut(BackupProgress),
{
    let started = Instant::now();
    let step_pages = pages_per_step.max(1);
    let backup = rusqlite::backup::Backup::new(src, dst)?;

    loop {
        let step_result = backup.step(step_pages)?;
        let progress = backup.progress();
        on_progress(BackupProgress {
            total_pages: progress.pagecount,
            remaining_pages: progress.remaining,
        });
        match step_result {
            rusqlite::backup::StepResult::Done => break,
            rusqlite::backup::StepResult::More | rusqlite::backup::StepResult::Busy => {
                if !pause.is_zero() {
                    std::thread::sleep(pause);
                }
            }
            _ => {
                if !pause.is_zero() {
                    std::thread::sleep(pause);
                }
            }
        }
    }

    let final_progress = backup.progress();
    Ok(BackupStats {
        pages_total: final_progress.pagecount,
        pages_remaining: final_progress.remaining,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

/// Take a consistent online snapshot of `db` to `dest_path`.
pub fn backup_to_path(db: &Db, dest_path: impl AsRef<Path>) -> Result<BackupStats> {
    let dest = dest_path.as_ref();
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut dst_conn = Connection::open(dest)?;
    dst_conn.execute_batch(
        "PRAGMA busy_timeout = 20000;
         PRAGMA synchronous = NORMAL;",
    )?;
    db.with_conn(|src_conn| {
        backup_with_progress(src_conn, &mut dst_conn, 256, Duration::ZERO, |_| {})
    })
}

/// Restore a SQLite backup file at `src_path` into a new database file at `dest_path`,
/// configuring WAL mode and verifying schema compatibility.
pub fn restore_to_path(
    src_path: impl AsRef<Path>,
    dest_path: impl AsRef<Path>,
) -> Result<BackupStats> {
    let dest = dest_path.as_ref();
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let src_conn = Connection::open(src_path)?;
    let mut dst_conn = Connection::open(dest)?;
    let stats = backup_with_progress(&src_conn, &mut dst_conn, 256, Duration::ZERO, |_| {})?;
    dst_conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 20000;
         PRAGMA foreign_keys = OFF;",
    )?;
    verify_or_upgrade_schema(&dst_conn)?;
    Ok(stats)
}

/// Restore a SQLite backup file at `src_path` directly into the open `db` handle.
pub fn restore_from_path(src_path: impl AsRef<Path>, db: &Db) -> Result<BackupStats> {
    let src_conn = Connection::open(src_path)?;
    db.with_conn(|dst_conn| {
        let stats = backup_with_progress(&src_conn, dst_conn, 256, Duration::ZERO, |_| {})?;
        verify_or_upgrade_schema(dst_conn)?;
        Ok(stats)
    })
}

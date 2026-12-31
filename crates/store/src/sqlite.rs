// SPDX-License-Identifier: AGPL-3.0-only

//! Synchronous SQLite WAL + FTS5 store with restrictive Unix file permissions.

mod admission;
mod events;
mod events_fts;
mod file_activity;
mod fork;
mod policies;
mod sessions;
mod tasks;
mod workspace_memory;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::PayloadBlob;
use kat0_nexus_core::traits::NewSessionEvent;
use rusqlite::{Connection, OpenFlags};

use crate::migrations::apply_migrations;

pub use self::admission::RevocationDelta;
use self::events_fts::{event_id_from_sql, event_id_to_sql, map_event_row};
pub(crate) use self::sessions::WorkspaceScope;

const BUSY_TIMEOUT_MS: u64 = 5_000;
const WAL_JOURNAL_SIZE_LIMIT_BYTES: i64 = 67_108_864;

/// Health snapshot reported by [`crate::AsyncSqliteStore::health_check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreHealth {
    /// Active SQLite journal mode (for example `wal` or `memory`).
    pub journal_mode: String,
    /// Whether the FTS5 virtual table is operational.
    pub fts5_ready: bool,
    /// Latest applied schema migration version.
    pub schema_version: u32,
    /// Whether on-disk permissions are restricted to the owner (always `true` in memory).
    pub permissions_restricted: bool,
    /// Read-only WAL connections serving FTS5 searches. `0` means searches run
    /// on the writer connection.
    pub fts_readers: usize,
}

/// Thread-safe handle to the local SQLite database (internal to `kat0-nexus-store`;
/// external callers use [`crate::AsyncSqliteStore`] so Tokio threads never block).
#[derive(Debug)]
pub(crate) struct SqliteStore {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
    retrieval_boosts: bool,
}

// Concurrent journal-mode upgrades can return SQLITE_BUSY without invoking
// SQLite's busy handler. Share the existing timeout across all attempts.
fn activate_wal(conn: &Connection) -> Result<(), CoreError> {
    let timeout = Duration::from_millis(BUSY_TIMEOUT_MS);
    let start = Instant::now();
    let mut delay = Duration::from_millis(2);
    loop {
        match conn.pragma_update(None, "journal_mode", "WAL") {
            Ok(()) => break,
            Err(err)
                if err.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)
                    && start.elapsed() + delay < timeout =>
            {
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_millis(50));
                conn.busy_timeout(timeout.saturating_sub(start.elapsed()))
                    .map_err(|err| CoreError::storage("failed to adjust busy_timeout", err))?;
            }
            Err(err) => return Err(CoreError::storage("failed to set WAL mode", err)),
        }
    }
    conn.busy_timeout(timeout)
        .map_err(|err| CoreError::storage("failed to restore busy_timeout", err))
}

impl SqliteStore {
    pub(crate) fn append_tool_exchange(
        &self,
        call: &NewSessionEvent,
        result: &NewSessionEvent,
        blobs: &[PayloadBlob],
    ) -> Result<(), CoreError> {
        events::append_tool_exchange(&mut *self.lock_conn()?, call, result, blobs)
    }

    /// Opens or creates a file-backed SQLite database in WAL mode with FTS5
    /// and restrictive owner-only Unix permissions (`0700` dir / `0600` file).
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let parent_existed = parent.exists();
            std::fs::create_dir_all(parent)
                .map_err(|err| CoreError::storage("failed to create data dir", err))?;
            if should_restrict_parent_dir(parent, parent_existed) {
                restrict_dir_permissions(parent)?;
            }
        }

        let conn = Connection::open(path)
            .map_err(|err| CoreError::storage("failed to open sqlite db", err))?;
        let store = Self::initialize(conn, Some(path.to_path_buf()), true)?;
        restrict_db_files(path)?;
        Ok(store)
    }

    /// Opens a read-only WAL connection without applying migrations or writing pragmas to disk.
    pub(crate) fn open_read_only_wal(path: &Path) -> Result<Self, CoreError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|err| CoreError::storage("failed to open read-only sqlite db", err))?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|err| CoreError::storage("failed to set reader busy_timeout", err))?;
        conn.execute_batch(
            "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY;",
        )
        .map_err(|err| CoreError::storage("failed to configure read-only sqlite db", err))?;
        let journal: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(|err| CoreError::storage("failed to verify reader WAL mode", err))?;
        if journal != "wal" {
            return Err(CoreError::Storage(
                "read-only sqlite db is not in WAL mode".into(),
            ));
        }
        Ok(Self {
            conn: Mutex::new(conn),
            retrieval_boosts: true,
            path: Some(path.to_path_buf()),
        })
    }

    /// Opens an in-memory SQLite database for deterministic unit tests.
    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()
            .map_err(|err| CoreError::storage("failed to open in-memory sqlite db", err))?;
        Self::initialize(conn, None, false)
    }

    pub(crate) fn open_bm25_benchmark() -> Result<Self, CoreError> {
        let mut store = Self::open_in_memory()?;
        store.retrieval_boosts = false;
        Ok(store)
    }

    fn initialize(
        mut conn: Connection,
        path: Option<PathBuf>,
        enable_wal: bool,
    ) -> Result<Self, CoreError> {
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|err| CoreError::Storage(format!("failed to set busy_timeout: {err}")))?;
        conn.pragma_update(None, "trusted_schema", "OFF")
            .map_err(|err| {
                CoreError::Storage(format!("failed to set trusted_schema=OFF: {err}"))
            })?;
        conn.pragma_update(None, "temp_store", "MEMORY")
            .map_err(|err| CoreError::Storage(format!("failed to set temp_store=MEMORY: {err}")))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|err| CoreError::Storage(format!("failed to enable foreign_keys: {err}")))?;
        if enable_wal {
            activate_wal(&conn)?;
            conn.pragma_update(None, "journal_size_limit", WAL_JOURNAL_SIZE_LIMIT_BYTES)
                .map_err(|err| CoreError::storage("failed to set journal_size_limit", err))?;
            conn.pragma_update(None, "synchronous", "NORMAL")
                .map_err(|err| CoreError::Storage(format!("failed to set synchronous: {err}")))?;
        }

        apply_migrations(&mut conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
            retrieval_boosts: true,
            path,
        })
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CoreError> {
        self.conn
            .lock()
            .map_err(|_| CoreError::Storage("sqlite mutex poisoned".to_owned()))
    }

    /// Refreshes planner statistics for a newly opened long-lived connection.
    pub(crate) fn optimize_on_open(&self) -> Result<(), CoreError> {
        self.lock_conn()?
            .execute_batch("PRAGMA optimize=0x10002")
            .map_err(|err| CoreError::storage("SQLite startup optimization failed", err))
    }

    /// Lets SQLite refresh the statistics used by the connection before closing.
    pub(crate) fn optimize_on_close(&self) -> Result<(), CoreError> {
        self.lock_conn()?
            .execute_batch("PRAGMA optimize")
            .map_err(|err| CoreError::storage("SQLite shutdown optimization failed", err))
    }

    /// Closes the connection and reports any error from SQLite.
    pub(crate) fn close(self) -> Result<(), CoreError> {
        self.conn
            .into_inner()
            .map_err(|_| CoreError::Storage("sqlite mutex poisoned".to_owned()))?
            .close()
            .map_err(|(_, err)| CoreError::storage("failed to close SQLite connection", err))
    }

    /// Verifies WAL mode, schema version, FTS5 readiness, and restrictive permissions.
    pub fn health_check(&self) -> Result<StoreHealth, CoreError> {
        let conn = self.lock_conn()?;
        let journal_mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(|err| CoreError::Storage(format!("failed to query journal_mode: {err}")))?;

        let schema_version: u32 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|err| CoreError::Storage(format!("failed to query schema_version: {err}")))?;

        let fts5_ready = conn
            .query_row("SELECT count(*) FROM session_events_fts", [], |row| {
                row.get::<_, i64>(0)
            })
            .is_ok();

        let permissions_restricted = match &self.path {
            Some(path) => is_file_owner_only(path)?,
            None => true,
        };

        Ok(StoreHealth {
            journal_mode,
            fts5_ready,
            schema_version,
            permissions_restricted,
            fts_readers: 0,
        })
    }
}

fn should_restrict_parent_dir(parent: &Path, existed_before_open: bool) -> bool {
    if !existed_before_open {
        return true;
    }
    // Only tighten permissions on dedicated application directories (never chmod 0700
    // on pre-existing shared directories like `$HOME` or `/tmp` when `--db ~/custom.db`).
    parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "kat0-nexus")
}

#[cfg(unix)]
fn restrict_dir_permissions(dir: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;

    let perms = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir, perms).map_err(|err| {
        CoreError::Storage(format!(
            "failed to set 0700 permissions on '{}': {err}",
            dir.display()
        ))
    })
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_dir: &Path) -> Result<(), CoreError> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;

    if path.exists() {
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perms).map_err(|err| {
            CoreError::Storage(format!(
                "failed to set 0600 permissions on '{}': {err}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) -> Result<(), CoreError> {
    Ok(())
}

fn restrict_db_files(db_path: &Path) -> Result<(), CoreError> {
    restrict_file_permissions(db_path)?;
    let mut wal = db_path.as_os_str().to_os_string();
    wal.push("-wal");
    restrict_file_permissions(Path::new(&wal))?;

    let mut shm = db_path.as_os_str().to_os_string();
    shm.push("-shm");
    restrict_file_permissions(Path::new(&shm))?;
    Ok(())
}

#[cfg(unix)]
fn is_file_owner_only(path: &Path) -> Result<bool, CoreError> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(path).map_err(|err| {
        CoreError::Storage(format!(
            "failed to read metadata for '{}': {err}",
            path.display()
        ))
    })?;
    Ok((meta.permissions().mode() & 0o077) == 0)
}

#[cfg(not(unix))]
fn is_file_owner_only(_path: &Path) -> Result<bool, CoreError> {
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_reader_refuses_writes_and_releases_its_snapshot()
    -> Result<(), Box<dyn std::error::Error>> {
        use rusqlite::ErrorCode;

        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("wal-reader.db");
        let writer = SqliteStore::open(&path)?;
        let reader = SqliteStore::open_read_only_wal(&path)?;
        {
            let conn = reader.lock_conn()?;
            let query_only: bool = conn.pragma_query_value(None, "query_only", |row| row.get(0))?;
            assert!(query_only);
            assert!(conn.is_readonly("main")?);
            let error = conn.execute("CREATE TABLE forbidden_write (id INTEGER)", []);
            assert_eq!(
                error.err().and_then(|err| err.sqlite_error_code()),
                Some(ErrorCode::ReadOnly)
            );
        }

        reader.search_events_fts_snapshot(
            &kat0_nexus_core::session::SessionId::new("checkpoint-probe")?,
            "event",
            5,
            None,
        )?;
        let busy: u32 =
            writer
                .lock_conn()?
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
        assert_eq!(busy, 0);
        assert!(writer.health_check()?.permissions_restricted);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["wal-reader.db", "wal-reader.db-wal", "wal-reader.db-shm"] {
                let file = dir.path().join(name);
                assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
            }
        }
        Ok(())
    }

    #[test]
    fn wal_reader_rejects_databases_outside_wal_mode() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("rollback.db");
        {
            let conn = Connection::open(&path)?;
            let mode: String =
                conn.pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))?;
            assert_eq!(mode, "delete");
            conn.execute_batch("CREATE TABLE probe (id INTEGER);")?;
        }
        assert!(matches!(
            SqliteStore::open_read_only_wal(&path),
            Err(CoreError::Storage(message)) if message.contains("WAL")
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn wal_reader_refuses_symlinked_paths() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let target = root.join("target.db");
        let link = root.join("link.db");
        let _writer = SqliteStore::open(&target)?;
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(SqliteStore::open_read_only_wal(&target).is_ok());
        assert!(SqliteStore::open_read_only_wal(&link).is_err());
        Ok(())
    }

    #[test]
    fn file_backed_connections_apply_wal_and_safety_pragmas()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("data").join("session.db");
        let first = SqliteStore::open(&path)?;
        let second = SqliteStore::open(&path)?;
        for store in [&first, &second] {
            let conn = store.lock_conn()?;
            let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
            assert_eq!(mode, "wal");
            for (pragma, expected) in [
                ("journal_size_limit", 67_108_864_i64),
                ("busy_timeout", 5_000),
                ("foreign_keys", 1),
                ("trusted_schema", 0),
            ] {
                let actual: i64 = conn.pragma_query_value(None, pragma, |row| row.get(0))?;
                assert_eq!(actual, expected, "{pragma}");
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let parent = path.parent().ok_or("missing database directory")?;
            assert_eq!(parent.metadata()?.permissions().mode() & 0o777, 0o700);
            for name in ["session.db", "session.db-wal", "session.db-shm"] {
                let mode = parent.join(name).metadata()?.permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{name}");
            }
        }
        Ok(())
    }
}

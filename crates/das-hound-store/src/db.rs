use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::paths::{ensure_private_dir, restrict_private_file};
use crate::schema::{SCHEMA_SQL, SCHEMA_VERSION};
use crate::{
    META_INTERVAL_SECONDS, META_LAST_SUCCESS_BULLETINS, META_LAST_SUCCESS_MSINS,
    META_SCHEMA_VERSION, META_SERVICE_HEARTBEAT_UNIX, META_SERVICE_PID, META_SERVICE_RUNNING,
    SOURCE_BULLETINS, SOURCE_MSINS,
};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Message(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BulletinRecord {
    pub guid: String,
    pub bulletin_id: String,
    pub title: String,
    pub link: Option<String>,
    pub published_at: Option<String>,
    pub product: Option<String>,
    pub publisher: Option<String>,
    pub operating_system: Option<String>,
    pub resolution: Option<String>,
    pub cve_names: Vec<String>,
    pub cvss_max: Option<f64>,
    pub raw_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MsinRecord {
    pub id: String,
    pub severity: Option<String>,
    pub endpoint_hostname: Option<String>,
    pub endpoint_ip: Option<String>,
    pub endpoint_port: Option<i64>,
    pub exposure_id: Option<String>,
    pub exposure_taxonomy: Option<String>,
    pub exposure_type: Option<String>,
    pub exposure_name: Option<String>,
    pub source: Option<String>,
    pub source_documentation: Option<String>,
    pub cves: Vec<String>,
    pub observed_datetime: Option<String>,
    pub observed_epoch_time: Option<i64>,
    pub raw_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FetchRunRecord {
    pub id: i64,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub source: String,
    pub success: bool,
    pub skipped: bool,
    pub error_summary: Option<String>,
    pub items_upserted: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Freshness {
    pub interval_seconds: Option<u64>,
    pub last_success_bulletins: Option<String>,
    pub last_success_msins: Option<String>,
    pub service_running: bool,
    pub service_pid: Option<u32>,
    pub service_heartbeat_unix: Option<i64>,
}

pub struct Store {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_private_dir(parent)?;
            }
        }

        let conn = Connection::open(&path)?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(SCHEMA_SQL)?;

        let store = Self {
            conn: Mutex::new(conn),
            path,
        };
        store.migrate_meta()?;
        store.restrict_files()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.conn
            .lock()
            .map_err(|_| StoreError::Message("database lock poisoned".into()))
    }

    fn migrate_meta(&self) -> Result<(), StoreError> {
        self.set_meta(META_SCHEMA_VERSION, &SCHEMA_VERSION.to_string())?;
        Ok(())
    }

    pub fn restrict_files(&self) -> Result<(), StoreError> {
        restrict_private_file(&self.path)?;
        restrict_private_file(&wal_path(&self.path))?;
        restrict_private_file(&shm_path(&self.path))?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                crate::paths::restrict_private_dir(parent)?;
            }
        }
        Ok(())
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self.conn()?;
        let value = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value)
    }

    pub fn upsert_bulletin(&self, record: &BulletinRecord) -> Result<(), StoreError> {
        let now = now_rfc3339();
        let cve_json = serde_json::to_string(&record.cve_names)?;
        let conn = self.conn()?;

        let existing_guid: Option<String> = conn
            .query_row(
                "SELECT guid FROM bulletins WHERE guid = ?1 OR bulletin_id = ?2",
                params![record.guid, record.bulletin_id],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(guid) = existing_guid {
            conn.execute(
                "UPDATE bulletins SET
                    guid = ?1,
                    bulletin_id = ?2,
                    title = ?3,
                    link = ?4,
                    published_at = ?5,
                    product = ?6,
                    publisher = ?7,
                    operating_system = ?8,
                    resolution = ?9,
                    cve_names = ?10,
                    cvss_max = ?11,
                    raw_text = ?12,
                    last_seen_at = ?13,
                    updated_at = ?13
                 WHERE guid = ?14",
                params![
                    record.guid,
                    record.bulletin_id,
                    record.title,
                    record.link,
                    record.published_at,
                    record.product,
                    record.publisher,
                    record.operating_system,
                    record.resolution,
                    cve_json,
                    record.cvss_max,
                    record.raw_text,
                    now,
                    guid,
                ],
            )?;
        } else {
            conn.execute(
                "INSERT INTO bulletins (
                    guid, bulletin_id, title, link, published_at, product, publisher,
                    operating_system, resolution, cve_names, cvss_max, raw_text,
                    first_seen_at, last_seen_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13, ?13)",
                params![
                    record.guid,
                    record.bulletin_id,
                    record.title,
                    record.link,
                    record.published_at,
                    record.product,
                    record.publisher,
                    record.operating_system,
                    record.resolution,
                    cve_json,
                    record.cvss_max,
                    record.raw_text,
                    now,
                ],
            )?;
        }
        drop(conn);
        self.restrict_files()?;
        Ok(())
    }

    pub fn upsert_msin(&self, record: &MsinRecord) -> Result<(), StoreError> {
        let now = now_rfc3339();
        let cve_json = serde_json::to_string(&record.cves)?;
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO msins (
                id, severity, endpoint_hostname, endpoint_ip, endpoint_port,
                exposure_id, exposure_taxonomy, exposure_type, exposure_name,
                source, source_documentation, cves, observed_datetime,
                observed_epoch_time, raw_json, first_seen_at, last_seen_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16, ?16)
             ON CONFLICT(id) DO UPDATE SET
                severity = excluded.severity,
                endpoint_hostname = excluded.endpoint_hostname,
                endpoint_ip = excluded.endpoint_ip,
                endpoint_port = excluded.endpoint_port,
                exposure_id = excluded.exposure_id,
                exposure_taxonomy = excluded.exposure_taxonomy,
                exposure_type = excluded.exposure_type,
                exposure_name = excluded.exposure_name,
                source = excluded.source,
                source_documentation = excluded.source_documentation,
                cves = excluded.cves,
                observed_datetime = excluded.observed_datetime,
                observed_epoch_time = excluded.observed_epoch_time,
                raw_json = excluded.raw_json,
                last_seen_at = excluded.last_seen_at,
                updated_at = excluded.updated_at",
            params![
                record.id,
                record.severity,
                record.endpoint_hostname,
                record.endpoint_ip,
                record.endpoint_port,
                record.exposure_id,
                record.exposure_taxonomy,
                record.exposure_type,
                record.exposure_name,
                record.source,
                record.source_documentation,
                cve_json,
                record.observed_datetime,
                record.observed_epoch_time,
                record.raw_json,
                now,
            ],
        )?;
        drop(conn);
        self.restrict_files()?;
        Ok(())
    }

    pub fn record_fetch(
        &self,
        source: &str,
        started_at: &str,
        success: bool,
        skipped: bool,
        error_summary: Option<&str>,
        items_upserted: i64,
    ) -> Result<(), StoreError> {
        let finished = now_rfc3339();
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO fetch_runs (
                started_at, finished_at, source, success, skipped, error_summary, items_upserted
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                started_at,
                finished,
                source,
                success as i64,
                skipped as i64,
                error_summary,
                items_upserted,
            ],
        )?;
        drop(conn);

        if success && !skipped {
            match source {
                SOURCE_BULLETINS => self.set_meta(META_LAST_SUCCESS_BULLETINS, &finished)?,
                SOURCE_MSINS => self.set_meta(META_LAST_SUCCESS_MSINS, &finished)?,
                _ => {}
            }
        }
        self.restrict_files()?;
        Ok(())
    }

    pub fn latest_fetch(&self, source: &str) -> Result<Option<FetchRunRecord>, StoreError> {
        let conn = self.conn()?;
        let row = conn
            .query_row(
                "SELECT id, started_at, finished_at, source, success, skipped, error_summary, items_upserted
                 FROM fetch_runs WHERE source = ?1 ORDER BY id DESC LIMIT 1",
                params![source],
                map_fetch_run,
            )
            .optional()?;
        Ok(row)
    }

    pub fn bulletin_count(&self) -> Result<i64, StoreError> {
        let conn = self.conn()?;
        let count = conn.query_row("SELECT COUNT(*) FROM bulletins", [], |row| row.get(0))?;
        Ok(count)
    }

    pub fn msin_count(&self) -> Result<i64, StoreError> {
        let conn = self.conn()?;
        let count = conn.query_row("SELECT COUNT(*) FROM msins", [], |row| row.get(0))?;
        Ok(count)
    }

    pub fn get_bulletin_by_id(
        &self,
        bulletin_id: &str,
    ) -> Result<Option<BulletinRecord>, StoreError> {
        let conn = self.conn()?;
        let row = conn
            .query_row(
                "SELECT guid, bulletin_id, title, link, published_at, product, publisher,
                        operating_system, resolution, cve_names, cvss_max, raw_text
                 FROM bulletins WHERE bulletin_id = ?1",
                params![bulletin_id],
                |row| {
                    let cve_json: String = row.get(9)?;
                    Ok(BulletinRecord {
                        guid: row.get(0)?,
                        bulletin_id: row.get(1)?,
                        title: row.get(2)?,
                        link: row.get(3)?,
                        published_at: row.get(4)?,
                        product: row.get(5)?,
                        publisher: row.get(6)?,
                        operating_system: row.get(7)?,
                        resolution: row.get(8)?,
                        cve_names: serde_json::from_str(&cve_json).unwrap_or_default(),
                        cvss_max: row.get(10)?,
                        raw_text: row.get(11)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn get_msin(&self, id: &str) -> Result<Option<MsinRecord>, StoreError> {
        let conn = self.conn()?;
        let row = conn
            .query_row(
                "SELECT id, severity, endpoint_hostname, endpoint_ip, endpoint_port,
                        exposure_id, exposure_taxonomy, exposure_type, exposure_name,
                        source, source_documentation, cves, observed_datetime,
                        observed_epoch_time, raw_json
                 FROM msins WHERE id = ?1",
                params![id],
                |row| {
                    let cve_json: String = row.get(11)?;
                    Ok(MsinRecord {
                        id: row.get(0)?,
                        severity: row.get(1)?,
                        endpoint_hostname: row.get(2)?,
                        endpoint_ip: row.get(3)?,
                        endpoint_port: row.get(4)?,
                        exposure_id: row.get(5)?,
                        exposure_taxonomy: row.get(6)?,
                        exposure_type: row.get(7)?,
                        exposure_name: row.get(8)?,
                        source: row.get(9)?,
                        source_documentation: row.get(10)?,
                        cves: serde_json::from_str(&cve_json).unwrap_or_default(),
                        observed_datetime: row.get(12)?,
                        observed_epoch_time: row.get(13)?,
                        raw_json: row.get(14)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn set_interval_seconds(&self, seconds: u64) -> Result<(), StoreError> {
        self.set_meta(META_INTERVAL_SECONDS, &seconds.to_string())
    }

    pub fn mark_service_running(&self, pid: u32) -> Result<(), StoreError> {
        self.set_meta(META_SERVICE_RUNNING, "1")?;
        self.set_meta(META_SERVICE_PID, &pid.to_string())?;
        self.heartbeat()?;
        Ok(())
    }

    pub fn heartbeat(&self) -> Result<(), StoreError> {
        let unix = Utc::now().timestamp().to_string();
        self.set_meta(META_SERVICE_HEARTBEAT_UNIX, &unix)?;
        self.restrict_files()?;
        Ok(())
    }

    pub fn mark_service_stopped(&self) -> Result<(), StoreError> {
        self.set_meta(META_SERVICE_RUNNING, "0")?;
        self.restrict_files()?;
        Ok(())
    }

    pub fn freshness(&self) -> Result<Freshness, StoreError> {
        Ok(Freshness {
            interval_seconds: self
                .get_meta(META_INTERVAL_SECONDS)?
                .and_then(|v| v.parse().ok()),
            last_success_bulletins: self.get_meta(META_LAST_SUCCESS_BULLETINS)?,
            last_success_msins: self.get_meta(META_LAST_SUCCESS_MSINS)?,
            service_running: self.get_meta(META_SERVICE_RUNNING)?.as_deref() == Some("1"),
            service_pid: self
                .get_meta(META_SERVICE_PID)?
                .and_then(|v| v.parse().ok()),
            service_heartbeat_unix: self
                .get_meta(META_SERVICE_HEARTBEAT_UNIX)?
                .and_then(|v| v.parse().ok()),
        })
    }

    pub fn msin_requests_today(&self, day: &str) -> Result<u32, StoreError> {
        let conn = self.conn()?;
        let count: Option<i64> = conn
            .query_row(
                "SELECT request_count FROM msin_api_usage WHERE day = ?1",
                params![day],
                |row| row.get(0),
            )
            .optional()?;
        Ok(count.unwrap_or(0) as u32)
    }

    pub fn increment_msin_requests(&self, day: &str) -> Result<u32, StoreError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO msin_api_usage(day, request_count) VALUES (?1, 1)
             ON CONFLICT(day) DO UPDATE SET request_count = request_count + 1",
            params![day],
        )?;
        let count: i64 = conn.query_row(
            "SELECT request_count FROM msin_api_usage WHERE day = ?1",
            params![day],
            |row| row.get(0),
        )?;
        Ok(count as u32)
    }
}

fn map_fetch_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<FetchRunRecord> {
    Ok(FetchRunRecord {
        id: row.get(0)?,
        started_at: row.get(1)?,
        finished_at: row.get(2)?,
        source: row.get(3)?,
        success: row.get::<_, i64>(4)? != 0,
        skipped: row.get::<_, i64>(5)? != 0,
        error_summary: row.get(6)?,
        items_upserted: row.get(7)?,
    })
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn wal_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", path.display()))
}

fn shm_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-shm", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_bulletin(id: &str) -> BulletinRecord {
        BulletinRecord {
            guid: format!("http://portal.auscert.org.au/bulletins/{id}/"),
            bulletin_id: id.to_string(),
            title: format!("{id} title"),
            link: Some(format!("http://portal.auscert.org.au/bulletins/{id}/")),
            published_at: Some("2026-12-23T03:52:20Z".into()),
            product: Some("example".into()),
            publisher: Some("Example".into()),
            operating_system: Some("Linux".into()),
            resolution: Some("Patch/Upgrade".into()),
            cve_names: vec!["CVE-2026-1".into()],
            cvss_max: Some(7.4),
            raw_text: "raw".into(),
        }
    }

    #[test]
    fn upsert_keeps_bulletin_after_later_runs() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path().join("das-hound.db")).unwrap();
        store
            .upsert_bulletin(&sample_bulletin("ESB-2026.1"))
            .unwrap();
        store
            .upsert_bulletin(&sample_bulletin("ESB-2026.1"))
            .unwrap();
        assert_eq!(store.bulletin_count().unwrap(), 1);
        store
            .upsert_bulletin(&sample_bulletin("ESB-2026.2"))
            .unwrap();
        assert_eq!(store.bulletin_count().unwrap(), 2);
        assert!(store.get_bulletin_by_id("ESB-2026.1").unwrap().is_some());
    }

    #[test]
    fn records_skipped_msin_fetch_without_marking_success() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path().join("das-hound.db")).unwrap();
        store
            .record_fetch(
                SOURCE_MSINS,
                &now_rfc3339(),
                true,
                true,
                Some("MSIN fetch skipped because no AusCert API key is configured"),
                0,
            )
            .unwrap();
        let freshness = store.freshness().unwrap();
        assert!(freshness.last_success_msins.is_none());
        let latest = store.latest_fetch(SOURCE_MSINS).unwrap().unwrap();
        assert!(latest.skipped);
        assert!(latest.success);
    }

    #[cfg(unix)]
    #[test]
    fn database_directory_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let store = Store::open(data.join("das-hound.db")).unwrap();
        store
            .upsert_bulletin(&sample_bulletin("ESB-2026.1"))
            .unwrap();
        let dir_mode = std::fs::metadata(&data).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(store.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }
}

/// Current schema version stored in `meta.schema_version`.
pub const SCHEMA_VERSION: i32 = 1;

/// Full SQLite schema. Documented in the repository README.
pub const SCHEMA_SQL: &str = r#"
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bulletins (
    guid TEXT PRIMARY KEY,
    bulletin_id TEXT NOT NULL,
    title TEXT NOT NULL,
    link TEXT,
    published_at TEXT,
    product TEXT,
    publisher TEXT,
    operating_system TEXT,
    resolution TEXT,
    cve_names TEXT NOT NULL DEFAULT '[]',
    cvss_max REAL,
    raw_text TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_bulletins_bulletin_id
    ON bulletins(bulletin_id);

CREATE TABLE IF NOT EXISTS msins (
    id TEXT PRIMARY KEY,
    severity TEXT,
    endpoint_hostname TEXT,
    endpoint_ip TEXT,
    endpoint_port INTEGER,
    exposure_id TEXT,
    exposure_taxonomy TEXT,
    exposure_type TEXT,
    exposure_name TEXT,
    source TEXT,
    source_documentation TEXT,
    cves TEXT NOT NULL DEFAULT '[]',
    observed_datetime TEXT,
    observed_epoch_time INTEGER,
    raw_json TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fetch_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    source TEXT NOT NULL,
    success INTEGER NOT NULL,
    skipped INTEGER NOT NULL DEFAULT 0,
    error_summary TEXT,
    items_upserted INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_fetch_runs_source_finished
    ON fetch_runs(source, finished_at);

CREATE TABLE IF NOT EXISTS msin_api_usage (
    day TEXT PRIMARY KEY,
    request_count INTEGER NOT NULL
);
"#;

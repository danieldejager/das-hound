//! SQLite schema, paths, and freshness records for D.A.S.Hound.
//!
//! A later CLI can open the same database, read bulletins and MSINs, and
//! decide whether the collector data is still fresh.

mod db;
mod paths;
mod schema;

pub use db::{
    now_rfc3339, BulletinRecord, FetchRunRecord, Freshness, MsinRecord, Store, StoreError,
};
pub use paths::{
    default_config_path, default_data_dir, default_database_path, ensure_private_dir,
    restrict_private_file,
};
pub use schema::{SCHEMA_SQL, SCHEMA_VERSION};

/// Sources recorded in `fetch_runs`.
pub const SOURCE_BULLETINS: &str = "bulletins";
pub const SOURCE_MSINS: &str = "msins";

/// Meta keys the later CLI can read to judge freshness and service liveness.
pub const META_SCHEMA_VERSION: &str = "schema_version";
pub const META_INTERVAL_SECONDS: &str = "interval_seconds";
pub const META_SERVICE_RUNNING: &str = "service_running";
pub const META_SERVICE_PID: &str = "service_pid";
pub const META_SERVICE_HEARTBEAT_UNIX: &str = "service_heartbeat_unix";
pub const META_LAST_SUCCESS_BULLETINS: &str = "last_success_bulletins";
pub const META_LAST_SUCCESS_MSINS: &str = "last_success_msins";

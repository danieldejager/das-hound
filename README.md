# das-hound

D.A.S.Hound, Digital Assurance for Secure Harbours, is a SecOps and GRC tool for analysts and management. This repository currently holds the local background collector. A later command line tool will read the same SQLite database, compare alerts with Qualys assets, and report SLAs. That comparison work is not part of this service.

The collector is a local process. It is not a network API, and other machines are not expected to call it.

## Mark

The app icon is [assets/icon-512.png](assets/icon-512.png): a 512×512 PNG of the synthwave dash-hound.

## What the collector does

On a schedule, the service downloads the public AusCert security bulletin RSS feed and, when an API key is present, Member Security Incident Notifications (MSINs). It upserts those records into a local SQLite database and records whether each fetch succeeded.

The bulletin feed is public and needs no login: `https://portal.auscert.org.au/rss/bulletins/`. It returns the latest 100 items. Those items can turn over in a few hours, so the schedule interval is configurable and defaults to one hour. Bulletins that later drop off the feed stay in the database.

MSIN collection uses `https://portal.auscert.org.au/api/msins/v1` with the `API-Key` header. Search results are paged. The published search sample can contain empty objects, so the collector does not assume a search row includes host or CVE fields. If a row has an id but lacks the fields needed later, the service fetches `/get` for that id. Requests stay within 30 per minute and 1000 per day, and HTTP 429 responses are retried after a wait.

If no AusCert API key is stored, the service still collects the public bulletin feed and records that the MSIN fetch was skipped because no key is configured. A missing key does not fail the whole run.

## Crate layout

The workspace has two crates.

`das-hound-store` owns the SQLite schema, default paths, upserts, and freshness records. A later CLI can depend on this crate and read the same database.

`das-hound` is the collector binary. It parses the RSS feed, talks to the MSIN API, stores the API key in the operating system secret store, and runs once or on an interval.

## Database path

The database file and its directory are readable and writable only by the user who runs the service. On Unix the directory mode is `0700` and the database mode is `0600`.

Default locations:

- macOS: `~/Library/Application Support/das-hound/das-hound.db`
- Linux: `$XDG_DATA_HOME/das-hound/das-hound.db`, or `~/.local/share/das-hound/das-hound.db`
- Windows: `%LOCALAPPDATA%\das-hound\das-hound.db`

Set `DAS_HOUND_HOME` or pass `--database` to override the path. Config files never store the API key.

Default config locations:

- macOS: `~/Library/Application Support/das-hound/config.toml`
- Linux: `$XDG_CONFIG_HOME/das-hound/config.toml`, or `~/.config/das-hound/config.toml`
- Windows: `%LOCALAPPDATA%\das-hound\config.toml`

Example config:

```toml
interval = "1h"
rss_url = "https://portal.auscert.org.au/rss/bulletins/"
msin_api_base = "https://portal.auscert.org.au/api/msins/v1"
msin_age_filter_days = 7
msin_page_size = 100
```

## Schema

`meta` holds key and value strings. The later CLI can read these keys:

- `schema_version`
- `interval_seconds`
- `last_success_bulletins`
- `last_success_msins`
- `service_running` (`1` while the scheduler loop is active)
- `service_pid`
- `service_heartbeat_unix`

`bulletins` keeps one row per bulletin. Deduplication uses `guid`, with `bulletin_id` as a unique secondary key. Columns are `guid`, `bulletin_id`, `title`, `link`, `published_at`, `product`, `publisher`, `operating_system`, `resolution`, `cve_names` (JSON array), `cvss_max`, `raw_text`, `first_seen_at`, `last_seen_at`, and `updated_at`. Items that drop off the feed remain in this table.

`msins` keeps one row per notification id. Columns are `id`, `severity`, `endpoint_hostname`, `endpoint_ip`, `endpoint_port`, `exposure_id`, `exposure_taxonomy`, `exposure_type`, `exposure_name`, `source`, `source_documentation`, `cves` (JSON array), `observed_datetime`, `observed_epoch_time`, `raw_json`, `first_seen_at`, `last_seen_at`, and `updated_at`.

`fetch_runs` records each attempt. Columns are `id`, `started_at`, `finished_at`, `source` (`bulletins` or `msins`), `success`, `skipped`, `error_summary`, and `items_upserted`. Error summaries contain no secrets.

`msin_api_usage` stores the UTC day and the number of MSIN API requests made that day.

Freshness for the later CLI works like this. If the last successful fetch is older than `interval_seconds`, or `service_running` is not `1`, or `service_heartbeat_unix` is stale, that CLI can fetch once itself. A skipped MSIN fetch does not update `last_success_msins`.

## Build and local use

The collector needs a current stable Rust toolchain. On Linux, building the secret store support also needs the D-Bus development files, for example `libdbus-1-dev` on Debian or Ubuntu.

```bash
cargo build --release
```

Save an existing AusCert API key. The command prompts for the key, or reads it from stdin. It does not accept the key as a command line argument, and it does not print the key.

```bash
cargo run -- configure
```

Fetch once:

```bash
cargo run -- fetch
cargo run -- status
```

Run in the foreground:

```bash
cargo run -- run
cargo run -- run --interval 1h
```

Print a service unit for the current operating system:

```bash
cargo run -- service print
```

## Service install examples

These examples assume the release binary is installed at the path shown. Adjust the path to match the machine.

### macOS launchd agent

Copy `packaging/macos/au.dashound.das-hound.plist` to `~/Library/LaunchAgents/au.dashound.das-hound.plist`, then load it:

```bash
cp packaging/macos/au.dashound.das-hound.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/au.dashound.das-hound.plist
```

The agent runs `das-hound run` as the logged-in user, which keeps the database in that user's Application Support directory.

### Linux systemd user service

Copy `packaging/linux/das-hound.service` to `~/.config/systemd/user/das-hound.service`, then enable it:

```bash
mkdir -p ~/.config/systemd/user
cp packaging/linux/das-hound.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now das-hound.service
```

A system unit can use the same file under `/etc/systemd/system/` if the service account and database path are set to match.

### Windows service

From an elevated prompt, using `packaging/windows/install-service.ps1` as a guide:

```powershell
sc.exe create DasHound binPath= "\"C:\Program Files\das-hound\das-hound.exe\" run --windows-service" start= auto
sc.exe start DasHound
```

The Windows service entry point is `das-hound run --windows-service`.

## Tests

Tests use the attached RSS fixture and a local mock HTTP server. They do not call the live AusCert portal.

```bash
cargo test
```

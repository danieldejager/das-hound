use das_hound_store::{now_rfc3339, Store, SOURCE_BULLETINS, SOURCE_MSINS};
use reqwest::Client;
use tracing::{info, warn};

use crate::bulletin::{item_to_bulletin, parse_rss};
use crate::config::Config;
use crate::error::{AppError, Result};
use crate::http::{get_text, msin_get};
use crate::msin::{
    msin_from_value, parse_search_page, search_row_id, search_row_is_complete, valid_msin_id,
};
use crate::ratelimit::RateLimiter;
use crate::secrets::SecretStore;

#[derive(Debug, Clone)]
pub struct SourceOutcome {
    pub source: &'static str,
    pub success: bool,
    pub skipped: bool,
    pub items_upserted: i64,
    pub error_summary: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FetchReport {
    pub bulletins: SourceOutcome,
    pub msins: SourceOutcome,
}

impl FetchReport {
    pub fn ok(&self) -> bool {
        self.bulletins.success && (self.msins.success || self.msins.skipped)
    }
}

pub async fn fetch_once(
    config: &Config,
    store: &Store,
    secrets: &dyn SecretStore,
    client: &Client,
) -> Result<FetchReport> {
    store.set_interval_seconds(config.interval.as_secs())?;
    let bulletins = fetch_bulletins(config, store, client).await;
    let msins = fetch_msins(config, store, secrets, client).await;
    Ok(FetchReport { bulletins, msins })
}

async fn fetch_bulletins(config: &Config, store: &Store, client: &Client) -> SourceOutcome {
    let started = now_rfc3339();
    match fetch_bulletins_inner(config, store, client).await {
        Ok(count) => {
            let _ = store.record_fetch(SOURCE_BULLETINS, &started, true, false, None, count);
            info!(items = count, "stored AusCert bulletins");
            SourceOutcome {
                source: SOURCE_BULLETINS,
                success: true,
                skipped: false,
                items_upserted: count,
                error_summary: None,
            }
        }
        Err(err) => {
            let summary = err.summary();
            let _ = store.record_fetch(SOURCE_BULLETINS, &started, false, false, Some(&summary), 0);
            warn!(error = %summary, "bulletin fetch failed");
            SourceOutcome {
                source: SOURCE_BULLETINS,
                success: false,
                skipped: false,
                items_upserted: 0,
                error_summary: Some(summary),
            }
        }
    }
}

async fn fetch_bulletins_inner(config: &Config, store: &Store, client: &Client) -> Result<i64> {
    let xml = get_text(client, &config.rss_url).await?;
    let items = parse_rss(&xml)?;
    let mut count = 0;
    for item in items {
        match item_to_bulletin(&item) {
            Ok(record) => {
                store.upsert_bulletin(&record)?;
                count += 1;
            }
            Err(err) => {
                warn!(error = %err.summary(), "skipping rss item that could not be parsed");
            }
        }
    }
    Ok(count)
}

async fn fetch_msins(
    config: &Config,
    store: &Store,
    secrets: &dyn SecretStore,
    client: &Client,
) -> SourceOutcome {
    let started = now_rfc3339();
    let api_key = match secrets.get_api_key() {
        Ok(Some(key)) => key,
        Ok(None) => {
            let summary = "MSIN fetch skipped because no AusCert API key is configured";
            let _ = store.record_fetch(SOURCE_MSINS, &started, true, true, Some(summary), 0);
            info!("{summary}");
            return SourceOutcome {
                source: SOURCE_MSINS,
                success: true,
                skipped: true,
                items_upserted: 0,
                error_summary: Some(summary.into()),
            };
        }
        Err(err) => {
            let summary = err.summary();
            let _ = store.record_fetch(SOURCE_MSINS, &started, false, false, Some(&summary), 0);
            return SourceOutcome {
                source: SOURCE_MSINS,
                success: false,
                skipped: false,
                items_upserted: 0,
                error_summary: Some(summary),
            };
        }
    };

    match fetch_msins_inner(config, store, client, &api_key).await {
        Ok(count) => {
            let _ = store.record_fetch(SOURCE_MSINS, &started, true, false, None, count);
            info!(items = count, "stored AusCert MSINs");
            SourceOutcome {
                source: SOURCE_MSINS,
                success: true,
                skipped: false,
                items_upserted: count,
                error_summary: None,
            }
        }
        Err(err) => {
            let summary = err.summary();
            let _ = store.record_fetch(SOURCE_MSINS, &started, false, false, Some(&summary), 0);
            warn!(error = %summary, "MSIN fetch failed");
            SourceOutcome {
                source: SOURCE_MSINS,
                success: false,
                skipped: false,
                items_upserted: 0,
                error_summary: Some(summary),
            }
        }
    }
}

async fn fetch_msins_inner(
    config: &Config,
    store: &Store,
    client: &Client,
    api_key: &zeroize::Zeroizing<String>,
) -> Result<i64> {
    let mut limiter = RateLimiter::new();
    let mut page = 1u32;
    let mut upserted = 0i64;
    let mut unresolved = 0i64;

    loop {
        let url = format!(
            "{}/search?page={page}&page_size={}&age_filter={}&include_exclude=include&search_field=any&sort_by=age&order=desc&severity=info&severity=low&severity=medium&severity=high&severity=critical",
            config.msin_api_base.trim_end_matches('/'),
            config.msin_page_size,
            config.msin_age_filter_days
        );
        let body = msin_get(client, store, &mut limiter, &url, api_key).await?;
        let parsed = parse_search_page(&body)?;

        for row in &parsed.rows {
            if search_row_is_complete(row) {
                let record = msin_from_value(row)?;
                store.upsert_msin(&record)?;
                upserted += 1;
                continue;
            }

            let Some(id) = search_row_id(row) else {
                unresolved += 1;
                continue;
            };
            if !valid_msin_id(&id) {
                warn!(msin_id = %id, "skipping MSIN id that does not match the documented format");
                unresolved += 1;
                continue;
            }

            let detail_url = format!(
                "{}/get?msin_id={id}",
                config.msin_api_base.trim_end_matches('/')
            );
            let detail_body = msin_get(client, store, &mut limiter, &detail_url, api_key).await?;
            let detail: serde_json::Value = serde_json::from_str(&detail_body)?;
            let record = msin_from_value(&detail)?;
            store.upsert_msin(&record)?;
            upserted += 1;
        }

        match parsed.next_page {
            Some(next) if next > page => page = next,
            _ => break,
        }

        if let Some(total) = parsed.total_pages {
            if page > total {
                break;
            }
        }
    }

    if unresolved > 0 && upserted == 0 {
        return Err(AppError::Parse(format!(
            "MSIN search returned {unresolved} rows without an id or usable detail fields"
        )));
    }
    if unresolved > 0 {
        warn!(
            unresolved,
            "some MSIN search rows had no id, so detail could not be fetched"
        );
    }
    Ok(upserted)
}

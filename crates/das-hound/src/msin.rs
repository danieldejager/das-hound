use das_hound_store::MsinRecord;
use serde_json::Value;

use crate::error::{AppError, Result};

pub const MSIN_ID_MIN: usize = 20;
pub const MSIN_ID_MAX: usize = 22;

#[derive(Debug, Clone)]
pub struct SearchPage {
    pub rows: Vec<Value>,
    pub next_page: Option<u32>,
    pub page: u32,
    pub total_pages: Option<u32>,
}

pub fn parse_search_page(body: &str) -> Result<SearchPage> {
    let value: Value = serde_json::from_str(body)?;
    let rows = value
        .get("msins")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let next_page = match value.get("next_page") {
        Some(Value::Number(n)) => n.as_u64().map(|v| v as u32),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    };
    let page = value.get("page").and_then(Value::as_u64).unwrap_or(1) as u32;
    let total_pages = value
        .get("total_pages")
        .and_then(Value::as_u64)
        .map(|v| v as u32);
    Ok(SearchPage {
        rows,
        next_page,
        page,
        total_pages,
    })
}

pub fn search_row_id(row: &Value) -> Option<String> {
    for key in ["id", "msin_id"] {
        if let Some(id) = row.get(key).and_then(Value::as_str) {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Search samples can contain empty objects. A row is complete only when the
/// fields the later CLI needs are already present.
pub fn search_row_is_complete(row: &Value) -> bool {
    let Some(_) = search_row_id(row) else {
        return false;
    };
    let has_endpoint = string_field(row, "endpoint_hostname").is_some()
        || string_field(row, "endpoint_ip").is_some();
    has_endpoint
        && string_field(row, "severity").is_some()
        && string_field(row, "observed_datetime").is_some()
        && row.get("cves").is_some()
}

pub fn valid_msin_id(id: &str) -> bool {
    let len = id.len();
    (MSIN_ID_MIN..=MSIN_ID_MAX).contains(&len)
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
}

pub fn msin_from_value(value: &Value) -> Result<MsinRecord> {
    let id = search_row_id(value)
        .ok_or_else(|| AppError::Parse("MSIN record is missing an id".into()))?;
    let raw_json = serde_json::to_string(value)?;
    Ok(MsinRecord {
        id,
        severity: string_field(value, "severity"),
        endpoint_hostname: string_field(value, "endpoint_hostname"),
        endpoint_ip: string_field(value, "endpoint_ip"),
        endpoint_port: int_field(value, "endpoint_port"),
        exposure_id: string_field(value, "exposure_id"),
        exposure_taxonomy: string_field(value, "exposure_taxonomy"),
        exposure_type: string_field(value, "exposure_type"),
        exposure_name: string_field(value, "exposure_name"),
        source: string_field(value, "source"),
        source_documentation: string_field(value, "source_documentation"),
        cves: cve_list(value.get("cves")),
        observed_datetime: string_field(value, "observed_datetime"),
        observed_epoch_time: int_field(value, "observed_epoch_time"),
        raw_json,
    })
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    match value.get(key) {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn int_field(value: &Value, key: &str) -> Option<i64> {
    match value.get(key) {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_u64().map(|v| v as i64)),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
}

fn cve_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(|s| s.to_string()))
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_search_row_is_incomplete() {
        let page =
            parse_search_page(include_str!("../tests/fixtures/msin-search-empty.json")).unwrap();
        assert_eq!(page.rows.len(), 1);
        assert!(search_row_id(&page.rows[0]).is_none());
        assert!(!search_row_is_complete(&page.rows[0]));
        assert_eq!(page.next_page, Some(2));
    }

    #[test]
    fn detail_record_maps_host_and_cves() {
        let value: Value =
            serde_json::from_str(include_str!("../tests/fixtures/msin-get.json")).unwrap();
        let record = msin_from_value(&value).unwrap();
        assert_eq!(record.id, "msin-id-example-0001");
        assert_eq!(
            record.endpoint_hostname.as_deref(),
            Some("example-host1.network.org")
        );
        assert_eq!(record.endpoint_port, Some(22));
        assert!(record.cves.is_empty());
    }
}

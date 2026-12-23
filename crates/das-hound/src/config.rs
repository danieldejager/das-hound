use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use das_hound_store::{default_config_path, default_database_path};
use serde::Deserialize;

use crate::error::{AppError, Result};

pub const DEFAULT_INTERVAL_SECONDS: u64 = 3600;
pub const DEFAULT_RSS_URL: &str = "https://portal.auscert.org.au/rss/bulletins/";
pub const DEFAULT_MSIN_API_BASE: &str = "https://portal.auscert.org.au/api/msins/v1";
pub const DEFAULT_MSIN_AGE_FILTER_DAYS: u32 = 7;
pub const DEFAULT_MSIN_PAGE_SIZE: u32 = 100;

#[derive(Debug, Clone)]
pub struct Config {
    pub interval: Duration,
    pub rss_url: String,
    pub msin_api_base: String,
    pub msin_age_filter_days: u32,
    pub msin_page_size: u32,
    pub database_path: PathBuf,
    pub config_path: PathBuf,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    interval: Option<String>,
    interval_seconds: Option<u64>,
    rss_url: Option<String>,
    msin_api_base: Option<String>,
    msin_age_filter_days: Option<u32>,
    msin_page_size: Option<u32>,
    database_path: Option<PathBuf>,
}

impl Config {
    pub fn load(config_path: Option<&Path>, database_path: Option<&Path>) -> Result<Self> {
        let config_path = config_path
            .map(Path::to_path_buf)
            .unwrap_or_else(default_config_path);

        let file = if config_path.exists() {
            let text = fs::read_to_string(&config_path)?;
            toml::from_str::<FileConfig>(&text).map_err(|err| {
                AppError::Config(format!("could not parse {}: {err}", config_path.display()))
            })?
        } else {
            FileConfig::default()
        };

        let interval_seconds = if let Some(seconds) = file.interval_seconds {
            seconds
        } else if let Some(interval) = file.interval.as_deref() {
            parse_interval(interval)?
        } else {
            DEFAULT_INTERVAL_SECONDS
        };

        if interval_seconds == 0 {
            return Err(AppError::Config(
                "interval must be greater than zero".into(),
            ));
        }

        let page_size = file.msin_page_size.unwrap_or(DEFAULT_MSIN_PAGE_SIZE);
        if page_size == 0 || page_size > 100 {
            return Err(AppError::Config(
                "msin_page_size must be between 1 and 100".into(),
            ));
        }

        let age = file
            .msin_age_filter_days
            .unwrap_or(DEFAULT_MSIN_AGE_FILTER_DAYS);
        if age == 0 {
            return Err(AppError::Config(
                "msin_age_filter_days must be at least 1".into(),
            ));
        }

        Ok(Self {
            interval: Duration::from_secs(interval_seconds),
            rss_url: file.rss_url.unwrap_or_else(|| DEFAULT_RSS_URL.to_string()),
            msin_api_base: file
                .msin_api_base
                .unwrap_or_else(|| DEFAULT_MSIN_API_BASE.to_string()),
            msin_age_filter_days: age,
            msin_page_size: page_size,
            database_path: database_path
                .map(Path::to_path_buf)
                .or(file.database_path)
                .unwrap_or_else(default_database_path),
            config_path,
        })
    }

    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }
}

pub fn parse_interval(value: &str) -> Result<u64> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AppError::Config("interval is empty".into()));
    }
    if let Ok(seconds) = value.parse::<u64>() {
        return Ok(seconds);
    }

    let (number, unit) = value.split_at(value.len() - 1);
    let amount: u64 = number.parse().map_err(|_| {
        AppError::Config(format!(
            "could not parse interval '{value}', use seconds or a suffix such as 1h"
        ))
    })?;
    match unit {
        "s" | "S" => Ok(amount),
        "m" | "M" => Ok(amount.saturating_mul(60)),
        "h" | "H" => Ok(amount.saturating_mul(3600)),
        _ => Err(AppError::Config(format!(
            "could not parse interval '{value}', use seconds or a suffix such as 1h"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hour_interval() {
        assert_eq!(parse_interval("1h").unwrap(), 3600);
        assert_eq!(parse_interval("90m").unwrap(), 5400);
        assert_eq!(parse_interval("3600").unwrap(), 3600);
    }
}

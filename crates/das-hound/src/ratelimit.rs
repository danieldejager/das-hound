use std::collections::VecDeque;
use std::time::{Duration, Instant};

use chrono::Utc;
use das_hound_store::Store;

use crate::error::{AppError, Result};

pub const MAX_REQUESTS_PER_MINUTE: u32 = 30;
pub const MAX_REQUESTS_PER_DAY: u32 = 1000;

pub struct RateLimiter {
    recent: VecDeque<Instant>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            recent: VecDeque::new(),
        }
    }

    pub async fn before_request(&mut self, store: &Store) -> Result<()> {
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let used = store.msin_requests_today(&day)?;
        if used >= MAX_REQUESTS_PER_DAY {
            return Err(AppError::Http(
                "MSIN daily request limit of 1000 has been reached".into(),
            ));
        }

        loop {
            let now = Instant::now();
            while self
                .recent
                .front()
                .is_some_and(|stamp| now.duration_since(*stamp) >= Duration::from_secs(60))
            {
                self.recent.pop_front();
            }
            if (self.recent.len() as u32) < MAX_REQUESTS_PER_MINUTE {
                break;
            }
            if let Some(oldest) = self.recent.front() {
                let wait = Duration::from_secs(60).saturating_sub(now.duration_since(*oldest));
                tokio::time::sleep(wait.max(Duration::from_millis(50))).await;
            } else {
                break;
            }
        }

        self.recent.push_back(Instant::now());
        store.increment_msin_requests(&day)?;
        Ok(())
    }
}

pub fn retry_after_delay(header: Option<&str>, attempt: u32) -> Duration {
    if let Some(value) = header {
        if let Ok(seconds) = value.trim().parse::<u64>() {
            return Duration::from_secs(seconds.clamp(1, 300));
        }
    }
    Duration::from_secs((2u64.saturating_pow(attempt)).clamp(2, 60))
}

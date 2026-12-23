use std::sync::Arc;
use std::time::Duration;

use das_hound_store::Store;
use tokio::sync::watch;
use tracing::{error, info};

use crate::collect::fetch_once;
use crate::config::Config;
use crate::error::Result;
use crate::http::build_client;
use crate::secrets::SecretStore;

pub async fn run_scheduler(
    config: Config,
    store: Arc<Store>,
    secrets: Arc<dyn SecretStore>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let client = build_client()?;
    store.mark_service_running(std::process::id())?;
    store.set_interval_seconds(config.interval.as_secs())?;

    let heartbeat_store = Arc::clone(&store);
    let mut heartbeat_stop = stop.clone();
    let heartbeat = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(err) = heartbeat_store.heartbeat() {
                        error!(error = %err, "could not write service heartbeat");
                    }
                }
                _ = heartbeat_stop.changed() => {
                    if *heartbeat_stop.borrow() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        if *stop.borrow() {
            break;
        }

        match fetch_once(&config, &store, secrets.as_ref(), &client).await {
            Ok(report) => {
                info!(
                    bulletins_ok = report.bulletins.success,
                    msins_ok = report.msins.success,
                    msins_skipped = report.msins.skipped,
                    "collection cycle finished"
                );
            }
            Err(err) => {
                error!(error = %err.summary(), "collection cycle failed");
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(config.interval) => {}
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
            }
        }
    }

    let _ = heartbeat.await;
    store.mark_service_stopped()?;
    info!("scheduler stopped");
    Ok(())
}

pub fn stop_channel() -> (watch::Sender<bool>, watch::Receiver<bool>) {
    watch::channel(false)
}

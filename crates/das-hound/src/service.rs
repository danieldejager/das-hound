use std::path::Path;

pub fn launchd_plist(binary: &Path, home: Option<&Path>) -> String {
    let home_xml = home
        .map(|path| {
            format!(
                "    <key>EnvironmentVariables</key>\n    <dict>\n      <key>DAS_HOUND_HOME</key>\n      <string>{}</string>\n    </dict>\n",
                xml_escape(&path.display().to_string())
            )
        })
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>au.dashound.das-hound</string>
    <key>ProgramArguments</key>
    <array>
      <string>{}</string>
      <string>run</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
{home_xml}    <key>StandardOutPath</key>
    <string>/tmp/das-hound.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/das-hound.log</string>
</dict>
</plist>
"#,
        xml_escape(&binary.display().to_string())
    )
}

pub fn systemd_unit(binary: &Path, home: Option<&Path>) -> String {
    let env = home
        .map(|path| format!("Environment=DAS_HOUND_HOME={}\n", path.display()))
        .unwrap_or_default();
    format!(
        "[Unit]\nDescription=D.A.S.Hound AusCert collector\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={} run\nRestart=on-failure\nRestartSec=30\n{env}\n[Install]\nWantedBy=default.target\n",
        binary.display()
    )
}

pub fn windows_service_example(binary: &Path) -> String {
    format!(
        "sc.exe create DasHound binPath= \"\\\"{}\\\" run --windows-service\" start= auto\nsc.exe description DasHound \"D.A.S.Hound AusCert collector\"\nsc.exe start DasHound\n",
        binary.display()
    )
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(windows)]
pub fn run_windows_service() -> crate::error::Result<()> {
    windows_service_impl::run()
}

#[cfg(windows)]
mod windows_service_impl {
    use std::ffi::OsString;
    use std::sync::Arc;
    use std::time::Duration;

    use das_hound_store::{default_database_path, Store};
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;

    use crate::config::Config;
    use crate::error::{AppError, Result};
    use crate::scheduler::{run_scheduler, stop_channel};
    use crate::secrets::KeyringSecretStore;

    const SERVICE_NAME: &str = "DasHound";
    const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

    pub fn run() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(|err| AppError::Message(format!("windows service dispatcher failed: {err}")))
    }

    windows_service::define_windows_service!(ffi_service_main, service_main);

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(err) = run_service() {
            eprintln!("das-hound service error: {}", err.summary());
        }
    }

    fn run_service() -> Result<()> {
        let (stop_tx, stop_rx) = stop_channel();
        let stop_tx_handler = stop_tx.clone();
        let status_handle =
            service_control_handler::register(SERVICE_NAME, move |event| match event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = stop_tx_handler.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            })
            .map_err(|err| {
                AppError::Message(format!("could not register service handler: {err}"))
            })?;

        status_handle
            .set_service_status(ServiceStatus {
                service_type: SERVICE_TYPE,
                current_state: ServiceState::Running,
                controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::default(),
                process_id: None,
            })
            .map_err(|err| AppError::Message(format!("could not set service status: {err}")))?;

        let runtime = tokio::runtime::Runtime::new()?;
        let result = runtime.block_on(async {
            let config = Config::load(None, None)?;
            let store = Arc::new(Store::open(default_database_path())?);
            let secrets = Arc::new(KeyringSecretStore);
            run_scheduler(config, store, secrets, stop_rx).await
        });

        let exit = if result.is_ok() { 0 } else { 1 };
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
        result
    }
}

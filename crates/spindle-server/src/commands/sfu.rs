//! `spindle sfu on|off|status`: the SFU runtime switch.

use std::process::ExitCode;
use std::sync::Arc;

use spindle_server::Config;
use spindle_store::FjallStore;

/// `spindle sfu on|off|status <config>`.
pub(super) const SFU_USAGE: &str = "usage: spindle sfu on|off|status <config>";

pub(super) async fn sfu_command() -> ExitCode {
    let (Some(action), Some(config_path)) = (std::env::args().nth(2), std::env::args().nth(3))
    else {
        eprintln!("{SFU_USAGE}");
        return ExitCode::FAILURE;
    };
    if !matches!(action.as_str(), "on" | "off" | "status") {
        eprintln!("{SFU_USAGE}");
        return ExitCode::FAILURE;
    }
    let config = match Config::load(&config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: {error}");
            return ExitCode::FAILURE;
        }
    };
    let store = match FjallStore::open(&config.storage.path) {
        Ok(store) => store,
        Err(error) => {
            eprintln!(
                "spindle: cannot open storage at {}: {error}",
                config.storage.path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let store = Arc::new(store);
    match action.as_str() {
        "on" => {
            if config.rtc.livekit.is_none() {
                eprintln!(
                    "spindle: the LiveKit SFU program is not configured — set [rtc.livekit] first"
                );
                return ExitCode::FAILURE;
            }
            if let Err(error) = spindle_server::livekit::set_switch(&store, true) {
                eprintln!("spindle: {error}");
                return ExitCode::FAILURE;
            }
            // Regenerate the sidecar config from the operator's settings so
            // the next start boots what the config says, not what it said.
            // Without a supervisor: this command is short-lived, and a
            // child would die with it.
            let _ = spindle_server::livekit::SfuSupervisor::generate_config_for(&config);
            println!("sfu on");
            ExitCode::SUCCESS
        }
        "off" => {
            if let Err(error) = spindle_server::livekit::set_switch(&store, false) {
                eprintln!("spindle: {error}");
                return ExitCode::FAILURE;
            }
            println!("sfu off");
            ExitCode::SUCCESS
        }
        _ => {
            let sfu =
                spindle_server::livekit::SfuSupervisor::new(config.clone(), Arc::clone(&store));
            let status = spindle_server::livekit::status_json(&config, &store, &sfu);
            println!("{status:#}");
            let binary = config
                .rtc
                .livekit
                .as_ref()
                .and_then(|livekit| livekit.binary.clone());
            if let Some(binary) = binary {
                match spindle_server::livekit::sidecar_version(&binary).await {
                    Some(version) => {
                        println!("sidecar: {version}");
                        if !version.contains(spindle_server::livekit::LIVEKIT_SERVER_PIN) {
                            println!(
                                "note: running sidecar differs from pin {}",
                                spindle_server::livekit::LIVEKIT_SERVER_PIN
                            );
                        }
                    }
                    None => println!("sidecar: not queryable at {binary}"),
                }
            }
            ExitCode::SUCCESS
        }
    }
}

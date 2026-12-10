//! Config and store setup that every offline command shares.

use spindle_server::Config;
use spindle_store::FjallStore;

/// Open the store a config names, reporting why if it cannot be opened.
pub(super) fn open_store(config_path: &str) -> Option<FjallStore> {
    open_store_with_config(config_path).map(|(store, _)| store)
}

/// The same, keeping the config the caller will need anyway.
///
/// A command that opens the store almost always needs the configuration too,
/// and re-loading it is cheap -- but re-*opening the store* is not merely
/// wasteful under fjall 3, it fails: the directory is locked by the handle
/// this function just returned.
pub(super) fn open_store_with_config(config_path: &str) -> Option<(FjallStore, Config)> {
    let config = match Config::load(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: {error}");
            return None;
        }
    };
    match FjallStore::open(&config.storage.path) {
        Ok(store) => Some((store, config)),
        Err(error) => {
            eprintln!(
                "spindle: cannot open storage at {}: {error}",
                config.storage.path.display()
            );
            None
        }
    }
}

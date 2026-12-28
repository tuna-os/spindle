//! Offline backup, restore and media audit commands.

use std::process::ExitCode;

use spindle_server::Config;
use spindle_store::FjallStore;

use super::shared::{open_store, open_store_with_config};

/// Write a consistent backup of the configured store.
///
/// Refuses to overwrite an existing file. A backup command that clobbers
/// is one keystroke away from replacing the good copy with a bad one, and
/// the operator finds out when they restore.
fn backup(config_path: &str, file: &str) -> ExitCode {
    let Some(store) = open_store(config_path) else {
        return ExitCode::FAILURE;
    };
    let path = std::path::Path::new(file);
    if path.exists() {
        eprintln!("spindle: {file} already exists — refusing to overwrite a backup");
        return ExitCode::FAILURE;
    }
    // Through a snapshot: every row from one moment, so the backup cannot
    // hold metadata that trails its own log.
    let snapshot = spindle_store::Store::snapshot(&store);
    let view: &dyn spindle_store::ReadView = snapshot.as_deref().unwrap_or(&store);
    // Synced and renamed into place, so "wrote" is true of the disk and a
    // failure leaves no partial file to block the retry (#812).
    match spindle_store::backup::write_backup_file(view, path) {
        Ok(rows) => {
            println!("wrote {rows} rows to {file}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("spindle: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Restore a backup into the configured store.
///
/// Refuses a store that already holds rows. Writing a backup over a
/// populated store is a *merge*, not a restore: anything the target holds
/// and the backup does not survives, so the result matches neither the
/// backup nor what was there before. #20 asks that a failed import never
/// cut over partially, and the surest way to honour that is to require an
/// empty target and let the operator move the old directory aside
/// deliberately.
async fn restore(config_path: &str, file: &str) -> ExitCode {
    let Some((store, config)) = open_store_with_config(config_path) else {
        return ExitCode::FAILURE;
    };
    let store = std::sync::Arc::new(store);
    // "Empty" means no *data*, not no rows: opening a store stamps the schema
    // marker, so a store that has never held anything already has one row.
    // Counting that as content would refuse every restore, including the only
    // one that is supposed to work.
    let marker = spindle_core::keys::store_marker();
    // A probe that stops at the first row of data, not a scan that copies the
    // store into memory to count it (#811).
    let mut found = false;
    let probed = spindle_store::ReadView::visit_prefix(store.as_ref(), &[], &mut |key, _| {
        if key == marker.as_slice() {
            return Ok(());
        }
        found = true;
        // Stops the scan; `found` is the answer.
        Err(spindle_store::StoreError::Backend("probe done".to_owned()))
    });
    if !found && let Err(error) = probed {
        eprintln!("spindle: cannot read the store: {error}");
        return ExitCode::FAILURE;
    }
    if found {
        eprintln!(
            "spindle: the store already holds data — restore into an empty \
             store, so the result is the backup rather than a merge of the two"
        );
        return ExitCode::FAILURE;
    }
    // The file is read twice. The first pass checks it end to end and writes
    // nothing, so a truncated or altered backup is refused while the target
    // is still empty (#811).
    match std::fs::File::open(file) {
        Ok(handle) => {
            let mut reader = std::io::BufReader::new(handle);
            if let Err(error) = spindle_store::backup::verify_backup(&mut reader) {
                eprintln!("spindle: {file} is not a usable backup, nothing was restored: {error}");
                return ExitCode::FAILURE;
            }
        }
        Err(error) => {
            eprintln!("spindle: cannot read {file}: {error}");
            return ExitCode::FAILURE;
        }
    }
    let mut source = match std::fs::File::open(file) {
        Ok(file) => std::io::BufReader::new(file),
        Err(error) => {
            eprintln!("spindle: cannot read {file}: {error}");
            return ExitCode::FAILURE;
        }
    };
    match spindle_store::backup::read_backup(&mut source, store.as_ref()) {
        Ok(rows) => {
            println!("restored {rows} rows from {file}");
            // A backup carries rows; media bytes live outside it. Saying
            // "restored" and stopping would be true about the rows and
            // false about the server, so the restore ends by reporting what
            // the rows still need. It is a report, not a failure: staging a
            // bucket or rsyncing a directory after the rows is a legitimate
            // order to do this in, and the operator is the one who knows.
            // The store this restore is holding, not a fresh open of the
            // same directory: fjall 3 takes an exclusive lock on a data
            // directory, so reopening it here fails with `Locked` -- and
            // `report_media` used to swallow that into silence, turning "you
            // are missing these blobs" into no output at all. The test that
            // caught it is `a_restore_says_which_media_the_rows_it_wrote_still_need`.
            report_media_with(&config, std::sync::Arc::clone(&store)).await;
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("spindle: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `spindle verify-media <config>` — audit the blob backend against the store.
async fn verify_media(config_path: &str) -> ExitCode {
    match audit_media(config_path).await {
        Some(audit) if audit.complete() => {
            println!("media: {} blobs, all present", audit.blobs);
            ExitCode::SUCCESS
        }
        Some(audit) => {
            print_missing(&audit);
            // Unlike the restore path this *is* a failure: nobody runs
            // `verify-media` in the middle of a copy, they run it to be told
            // whether the deployment is whole.
            ExitCode::FAILURE
        }
        None => ExitCode::FAILURE,
    }
}

/// Print the media audit as part of another command, never failing it.
///
/// Takes the store rather than a path, because the caller is mid-command and
/// already holds one -- and fjall 3 will not hand out a second handle to a
/// directory that is already open.
async fn report_media_with(config: &Config, store: std::sync::Arc<FjallStore>) {
    match audit_with(config, store).await {
        Some(audit) if audit.complete() => {
            println!("media: {} blobs, all present", audit.blobs);
        }
        Some(audit) => print_missing(&audit),
        None => {}
    }
}

fn print_missing(audit: &spindle_server::media::MediaAudit) {
    println!(
        "media: {} blobs, {} present, {} MISSING",
        audit.blobs,
        audit.present,
        audit.missing.len()
    );
    // Named, not counted: "some media is gone" is not something anyone can
    // act on, and the media IDs are what an operator searches their other
    // copy for.
    for blob in &audit.missing {
        println!("  {} <- {}", blob.hash, blob.media_ids.join(", "));
    }
}

/// The audit for the store a config names, or `None` once the reason has
/// been reported.
async fn audit_media(config_path: &str) -> Option<spindle_server::media::MediaAudit> {
    let config = match Config::load(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: {error}");
            return None;
        }
    };
    let store = match FjallStore::open(&config.storage.path) {
        Ok(store) => std::sync::Arc::new(store),
        Err(error) => {
            eprintln!("spindle: cannot open storage: {error}");
            return None;
        }
    };
    audit_with(&config, store).await
}

/// The audit itself, over a store the caller already has open.
async fn audit_with(
    config: &Config,
    store: std::sync::Arc<FjallStore>,
) -> Option<spindle_server::media::MediaAudit> {
    let media = spindle_server::media::Media::new(
        store,
        spindle_server::blobs_for(config),
        config.server.name.clone(),
    );
    match media.audit().await {
        Ok(audit) => Some(audit),
        Err(error) => {
            eprintln!("spindle: cannot audit media: {error}");
            None
        }
    }
}

pub(super) const BACKUP_USAGE: &str = "usage: spindle backup <config> <file>";
pub(super) const RESTORE_USAGE: &str = "usage: spindle restore <config> <file>";
pub(super) const VERIFY_MEDIA_USAGE: &str = "usage: spindle verify-media <config>";

/// `spindle backup <config> <file>` -- offline because the store is opened
/// directly: fjall holds a lock, so this runs with the server stopped.
pub(super) fn backup_command() -> ExitCode {
    let (Some(config_path), Some(file)) = (std::env::args().nth(2), std::env::args().nth(3)) else {
        eprintln!("{BACKUP_USAGE}");
        return ExitCode::FAILURE;
    };
    backup(&config_path, &file)
}

/// `spindle restore <config> <file>`. Offline for the same reason, and it is
/// the only way a restore can be sure nothing is writing behind it (#20).
pub(super) async fn restore_command() -> ExitCode {
    let (Some(config_path), Some(file)) = (std::env::args().nth(2), std::env::args().nth(3)) else {
        eprintln!("{RESTORE_USAGE}");
        return ExitCode::FAILURE;
    };
    restore(&config_path, &file).await
}

/// `spindle verify-media <config>` -- the same audit a restore prints,
/// available on its own. Blobs can go missing without a restore in sight: a
/// bucket lifecycle rule, a half-copied directory, a disk that came back
/// smaller. The store still holds every record, so the server looks healthy
/// right up to the moment someone opens the file.
pub(super) async fn verify_media_command() -> ExitCode {
    let Some(config_path) = std::env::args().nth(2) else {
        eprintln!("{VERIFY_MEDIA_USAGE}");
        return ExitCode::FAILURE;
    };
    verify_media(&config_path).await
}

//! Layering guard (#539, #498).
//!
//! The modules below hold domain or infrastructure logic. None of them
//! may name `AppState`, take an axum `State` extractor, or import the
//! HTTP layer (`routes` and the `*_routes` modules). Only the HTTP layer
//! may depend on `AppState`. This keeps their logic testable without a
//! full server. See `docs/architecture-decisions/0008-layering-guard.md`.

use std::fs;
use std::path::Path;

/// Modules that are free of HTTP-layer types today. Add a module here
/// when it is extracted. Never remove one to make a change compile.
/// `position_index` left this list when it moved into `spindle-store`:
/// the crate boundary now bars it from the HTTP layer by construction.
const LAYERED: &[&str] = &[
    "account_data",
    "accounts",
    "appservices",
    "authorize",
    "backup_stream",
    "backups",
    "blobs",
    "blocking",
    "captcha",
    "client_addr",
    "config",
    "delayed",
    "devices",
    "directory",
    "disk_watchdog",
    "errors",
    "filters",
    "media",
    "netguard",
    "passwords",
    "policy",
    "previews",
    "profiles",
    "push",
    "push_rules",
    "pushers",
    "registration_tokens",
    "s3",
    "search_index",
    "secrets",
    "server_acl",
    "shared_secret_registration",
    "signing",
    "state_res",
    "state_res_v1",
    "stream",
    "telemetry",
    "tokens",
    "txn_replay",
    "typing",
    "user_ids",
    "write_watchdog",
];

const FORBIDDEN: &[&str] = &[
    "AppState",
    "extract::State",
    "State<",
    "crate::routes",
    "super::routes",
    "_routes::",
];

#[test]
fn domain_modules_do_not_depend_on_the_http_layer() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut violations = Vec::new();
    for name in LAYERED {
        let file = src.join(format!("{name}.rs"));
        let dir = src.join(name);
        let mut files = Vec::new();
        if file.is_file() {
            files.push(file);
        }
        if dir.is_dir() {
            collect(&dir, &mut files);
        }
        assert!(!files.is_empty(), "layered module `{name}` does not exist");
        for f in files {
            let text = fs::read_to_string(&f).expect("read source");
            for (i, line) in text.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for pat in FORBIDDEN {
                    if line.contains(pat) {
                        violations.push(format!("{}:{}: `{pat}`", f.display(), i + 1));
                    }
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "domain modules reach into the HTTP layer:\n{}",
        violations.join("\n")
    );
}

fn collect(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir").flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

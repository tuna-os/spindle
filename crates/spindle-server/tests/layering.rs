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
    "branding",
    "captcha",
    "client_addr",
    "compress",
    "config",
    "delayed",
    "device_changes",
    "devices",
    "directory",
    "disk_watchdog",
    "errors",
    "federation",
    "filters",
    "import",
    "login_hint",
    "media",
    "metrics",
    "netguard",
    "passwords",
    "policy",
    "previews",
    "profiles",
    "push",
    "push_badge",
    "push_rules",
    "pushers",
    "registration_tokens",
    "s3",
    "search_index",
    "secrets",
    "server_acl",
    "shared_secret_registration",
    "signing",
    "sliding",
    "staggered",
    "state_res",
    "state_res_v1",
    "stream",
    "surface",
    "telemetry",
    "tokens",
    "txn_replay",
    "typing",
    "user_ids",
    "wakes",
    "write_watchdog",
];

/// Modules that still name an HTTP-layer type. The second test fails
/// when one of them no longer does, so it must move to `LAYERED`.
const NOT_YET_LAYERED: &[&str] = &[
    "account",
    "admin",
    "admin_federation",
    "admin_media",
    "admin_tasks",
    "admin_ui",
    "appservice_proxy",
    "auth",
    "dehydrated",
    "delegated",
    "e2ee_federation",
    "email",
    "hub",
    "inbound",
    "livekit",
    "mas",
    "oidc",
    "openid",
    "presence",
    "ratelimit",
    "reauth",
    "receipts",
    "recovery",
    "registration_stages",
    "registration_terms",
    "remote_space",
    "rendezvous",
    "rooms",
    "server_notices",
    "threepid",
    "upstream",
    "web",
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
        let files = module_files(&src, name);
        assert!(!files.is_empty(), "layered module `{name}` does not exist");
        for f in files {
            violations.extend(hits_in(&f));
        }
    }
    assert!(
        violations.is_empty(),
        "domain modules reach into the HTTP layer:\n{}",
        violations.join("\n")
    );
}

/// A module that is not on either list can drift back to the HTTP layer
/// with no test failing. A module that has lost its last hit must move
/// to `LAYERED`, so the ratchet can only turn one way.
#[test]
fn every_module_is_classified_and_not_yet_layered_still_needs_work() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let lib = fs::read_to_string(src.join("lib.rs")).expect("read lib.rs");

    let mut unclassified = Vec::new();
    for name in declared_modules(&lib) {
        let is_http = name == "routes" || name.ends_with("_routes");
        if !is_http && !LAYERED.contains(&name) && !NOT_YET_LAYERED.contains(&name) {
            unclassified.push(name.to_string());
        }
    }
    assert!(
        unclassified.is_empty(),
        "modules missing from LAYERED and NOT_YET_LAYERED:\n{}",
        unclassified.join("\n")
    );

    let mut ready = Vec::new();
    for name in NOT_YET_LAYERED {
        let files = module_files(&src, name);
        assert!(!files.is_empty(), "module `{name}` does not exist");
        if files.iter().all(|f| hits_in(f).is_empty()) {
            ready.push(*name);
        }
    }
    assert!(
        ready.is_empty(),
        "these modules no longer reach into the HTTP layer; move them to LAYERED:\n{}",
        ready.join("\n")
    );
}

/// Module files are a top-level `name.rs` and every `.rs` below `name/`.
/// `hub` is behind a feature flag, but its file is always on disk.
fn module_files(src: &Path, name: &str) -> Vec<std::path::PathBuf> {
    let file = src.join(format!("{name}.rs"));
    let dir = src.join(name);
    let mut files = Vec::new();
    if file.is_file() {
        files.push(file);
    }
    if dir.is_dir() {
        collect(&dir, &mut files);
    }
    files
}

fn hits_in(file: &Path) -> Vec<String> {
    let text = fs::read_to_string(file).expect("read source");
    let mut hits = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for pat in FORBIDDEN {
            if line.contains(pat) {
                hits.push(format!("{}:{}: `{pat}`", file.display(), i + 1));
            }
        }
    }
    hits
}

fn declared_modules(lib: &str) -> Vec<&str> {
    lib.lines()
        .filter_map(|line| {
            let line = line.trim().strip_prefix("pub ").unwrap_or(line.trim());
            let name = line.strip_prefix("mod ")?.strip_suffix(";")?;
            (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                .then_some(name)
        })
        .collect()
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

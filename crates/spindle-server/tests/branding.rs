//! `[branding]`: a real Spindle over TCP. Without it the sign-in page and
//! its policy are the shipped ones; with it the operator's name, logo and
//! stylesheet are on the page and the policy allows inline assets only.

use std::sync::Arc;

use spindle_store::FjallStore;
use tempfile::TempDir;

/// The sign-in page of a server with `extra` in its config: its policy
/// and its HTML.
async fn sign_in_page(extra: &str) -> (String, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let config = spindle_server::Config::parse(&format!(
        "[server]\nname = \"{name}\"\npublic_base_url = \"http://{name}\"\n\
         [auth]\nbuiltin_oidc = true\n{extra}"
    ))
    .unwrap();
    let app = spindle_server::app(config, store).expect("the app builds");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let response = reqwest::get(format!("http://{name}/account/login"))
        .await
        .unwrap();
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_owned();
    (policy, response.text().await.unwrap())
}

#[tokio::test]
async fn an_unbranded_server_keeps_the_default_page() {
    let (policy, page) = sign_in_page("").await;
    assert!(!policy.contains("data:"), "{policy}");
    assert!(!page.contains("<img"), "{page}");
    assert!(page.contains("<svg class=\"mark\""), "{page}");
    assert!(!page.contains("rel=\"icon\""), "{page}");
}

#[tokio::test]
async fn branding_reaches_the_page_and_its_policy() {
    let files = TempDir::new().unwrap();
    let logo = files.path().join("logo.svg");
    let css = files.path().join("brand.css");
    std::fs::write(&logo, "<svg xmlns=\"http://www.w3.org/2000/svg\"/>").unwrap();
    std::fs::write(&css, ":root { --accent: #276f5e; }").unwrap();

    let (policy, page) = sign_in_page(&format!(
        "[branding]\nname = \"A <Name>\"\nlogo_file = {logo:?}\nstylesheet_file = {css:?}\n"
    ))
    .await;

    assert!(policy.starts_with("default-src 'none'"), "{policy}");
    assert!(
        policy.ends_with("; img-src data:; font-src data:"),
        "{policy}"
    );
    assert!(page.contains("A &lt;Name&gt;</header>"), "{page}");
    let image = "<img class=\"mark\" src=\"data:image/svg+xml;base64,";
    assert!(page.contains(image), "{page}");
    assert!(!page.contains("<svg class=\"mark"), "{page}");
    assert!(
        page.contains(":root { --accent: #276f5e; }</style>"),
        "{page}"
    );
}

#[test]
fn a_file_the_server_cannot_use_stops_it() {
    let files = TempDir::new().unwrap();
    let css = files.path().join("brand.css");
    std::fs::write(&css, "</STYLE><script>").unwrap();
    for extra in [
        format!("stylesheet_file = {css:?}"),
        "logo_file = \"/nonexistent/logo.png\"".to_owned(),
        format!("logo_file = {css:?}"),
    ] {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"example.org\"\n[branding]\n{extra}\n"
        ))
        .unwrap();
        assert!(spindle_server::app(config, store).is_err(), "{extra}");
    }
}

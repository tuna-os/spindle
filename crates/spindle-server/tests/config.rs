//! Configuration is validated at load, not at first use.
//!
//! A homeserver that starts and then fails on its first request has already
//! told its operator it was healthy, and taken traffic on that promise.

use spindle_server::{Config, ConfigError};

fn parse(text: &str) -> Result<Config, ConfigError> {
    Config::parse(text)
}

#[test]
fn the_minimal_configuration_is_a_server_name() {
    let config = parse(
        r#"
        [server]
        name = "example.org"
        "#,
    )
    .expect("a server name is enough");
    assert_eq!(config.server.name, "example.org");
    assert_eq!(config.server.bind, "127.0.0.1:8008");
    assert_eq!(config.storage.path.to_str(), Some("./data"));
    assert_eq!(config.media.max_upload_bytes, 50 * 1024 * 1024);
    // Loopback by default: a server that binds every interface the moment it
    // is installed has made an exposure decision on the operator's behalf.
    assert!(config.server.bind.starts_with("127.0.0.1"));
}

#[test]
fn media_upload_limit_preserves_a_migrated_servers_allowance() {
    let config = parse("[server]\nname='example.org'\n[media]\nmax_upload_bytes=104857600\n")
        .expect("100 MiB is the source server's configured allowance");
    assert_eq!(config.media.max_upload_bytes, 100 * 1024 * 1024);
    for limit in [0, usize::MAX] {
        let error = parse(&format!(
            "[server]\nname='example.org'\n[media]\nmax_upload_bytes={limit}\n"
        ))
        .expect_err("zero and an overflowing HTTP sentinel are invalid");
        assert!(matches!(
            error,
            ConfigError::Invalid {
                field: "media.max_upload_bytes",
                ..
            } | ConfigError::Syntax { .. }
        ));
    }
    assert!(parse("[server]\nname='example.org'\n[media]\nmax_upload_bytes=-1\n").is_err());
    assert!(parse("[server]\nname='example.org'\n[media]\nmax_upload_byte=3\n").is_err());
}

#[test]
fn an_unknown_field_is_refused_rather_than_ignored() {
    // A silently ignored key is how an operator ends up believing they
    // configured something they did not.
    let error = parse(
        r#"
        [server]
        name = "example.org"
        listen = "0.0.0.0:8008"
        "#,
    )
    .expect_err("a misspelled key must not be ignored");
    assert!(matches!(error, ConfigError::Syntax { .. }), "{error}");
    assert!(format!("{error}").contains("listen"), "{error}");
}

#[test]
fn a_server_name_that_would_poison_every_identifier_is_refused() {
    // The server name ends up inside every user and room ID this server mints,
    // and those federate. Catching it here is cheaper than in a peer's
    // signature check.
    for name in ["", "example.org/matrix", "example org"] {
        let error = parse(&format!(
            r#"
            [server]
            name = "{name}"
            "#
        ))
        .expect_err("{name:?} must be refused");
        assert!(
            matches!(
                error,
                ConfigError::Invalid {
                    field: "server.name",
                    ..
                }
            ),
            "{error}"
        );
    }
}

/// The mistake worth naming specifically, because the fix is not obvious.
#[test]
fn a_url_as_a_server_name_says_what_to_do_instead() {
    let error = parse(
        r#"
        [server]
        name = "https://example.org"
        "#,
    )
    .expect_err("a URL is not a server name");
    let text = format!("{error}");
    assert!(
        text.contains("public_base_url"),
        "the error should name the field that does what the operator meant: {text}"
    );
}

#[test]
fn a_bind_address_that_cannot_be_bound_is_refused_at_load() {
    let error = parse(
        r#"
        [server]
        name = "example.org"
        bind = "not-an-address"
        "#,
    )
    .expect_err("an unparseable bind must not reach the listener");
    assert!(
        matches!(
            error,
            ConfigError::Invalid {
                field: "server.bind",
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn delegation_is_what_public_base_url_is_for() {
    let config = parse(
        r#"
        [server]
        name = "example.org"
        public_base_url = "https://matrix.example.org"
        "#,
    )
    .expect("delegation is ordinary");
    assert_eq!(config.client_base_url(), "https://matrix.example.org");

    // Without it, the server name is the base URL, which is the non-delegated
    // deployment rather than an error.
    let plain = parse(
        r#"
        [server]
        name = "example.org"
        "#,
    )
    .unwrap();
    assert_eq!(plain.client_base_url(), "https://example.org");
}

#[test]
fn a_missing_file_names_the_path_it_could_not_read() {
    let error = Config::load("/nonexistent/spindle.toml").expect_err("no such file");
    let text = format!("{error}");
    assert!(text.contains("/nonexistent/spindle.toml"), "{text}");
}

/// Rate limiting is on unless a config says otherwise, and saying otherwise is
/// a single explicit key. Defaulting it off would make a server exposed to the
/// internet a brute-force target through inattention rather than intent.
#[test]
fn rate_limiting_defaults_on_and_is_switched_off_explicitly() {
    let default = Config::parse("[server]\nname = \"example.org\"\n").unwrap();
    assert!(default.ratelimit.enabled);

    let off = Config::parse("[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n")
        .unwrap();
    assert!(!off.ratelimit.enabled);

    // The section rejects anything it does not know, so a misspelled key is an
    // error rather than a limit that silently stays on.
    let typo = Config::parse("[server]\nname = \"example.org\"\n\n[ratelimit]\nenable = false\n");
    assert!(typo.is_err(), "a misspelled key was accepted: {typo:?}");
}

/// The federation listener is opt-in and all-or-nothing: a bind with no TLS
/// material is a misconfiguration `main()` refuses at startup, so the parse
/// itself only carries the fields faithfully.
#[test]
fn federation_tls_fields_parse_and_default_off() {
    let default = Config::parse("[server]\nname = \"example.org\"\n").unwrap();
    assert!(default.federation.bind.is_none());
    assert!(default.federation.tls_cert.is_none());

    let configured = Config::parse(
        "[server]\nname = \"example.org\"\n\n[federation]\n\
         bind = \"0.0.0.0:8448\"\n\
         tls_cert = \"/certs/hs1.crt\"\ntls_key = \"/certs/hs1.key\"\n",
    )
    .unwrap();
    assert_eq!(configured.federation.bind.as_deref(), Some("0.0.0.0:8448"));
    assert_eq!(
        configured.federation.tls_cert.as_deref(),
        Some(std::path::Path::new("/certs/hs1.crt"))
    );
    assert_eq!(
        configured.federation.tls_key.as_deref(),
        Some(std::path::Path::new("/certs/hs1.key"))
    );
}

#[test]
fn the_shipped_example_parses() {
    // The example config is the only place an operator learns a setting
    // exists, and nothing held it to the code. This is the half that
    // `deny_unknown_fields` can enforce: an example naming a field the code
    // has since removed or renamed fails here, at `cargo test`, rather than
    // at someone's first boot.
    //
    // The other half -- a field added to the code and never written down --
    // is `scripts/config-drift.py`, because Rust cannot enumerate its own
    // struct fields at runtime without machinery this does not need.
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spindle.example.toml"
    ))
    .expect("spindle.example.toml sits at the repository root");

    let config = parse(&text).expect("the shipped example must parse");
    assert_eq!(
        config.server.name, "example.org",
        "the example should keep an obviously-placeholder server name, so a \
         copied config cannot accidentally federate as something real"
    );
}

/// The Element Call rig's seats (contrib/element-call/) run only on a
/// Docker host in CI, an hour into a nightly job; a config that does not
/// parse would surface there as a homeserver that never answered. Every
/// seat's config is parsed here instead.
#[test]
fn the_element_call_rig_configs_parse() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contrib/element-call");
    let mut seats = 0;
    for entry in std::fs::read_dir(dir).expect("the rig directory exists") {
        let path = entry.unwrap().path();
        if path
            .extension()
            .is_some_and(|extension| extension == "toml")
        {
            let text = std::fs::read_to_string(&path).unwrap();
            parse(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            seats += 1;
        }
    }
    assert!(seats >= 4, "both seats, in both minter variants: {seats}");
}

/// #36 asks for both delayed-event caps to be "rejected loudly". A zero is
/// the case worth naming: it reads like "no limit" and means the opposite,
/// so a server that accepted it would start with the dead-man's switch
/// silently refusing every schedule -- the failure MSC4140 exists to prevent,
/// arrived at through the config file.
/// The same rule for the per-account caps (#268): a zero would refuse every
/// filter upload, every account-data write or every key upload, which is
/// not a limit but an outage, and it must not start the server.
#[test]
fn a_zero_account_cap_is_refused_at_startup() {
    for (field, line) in [
        ("limits.filters_per_user", "filters_per_user = 0"),
        ("limits.account_data_per_user", "account_data_per_user = 0"),
        (
            "limits.one_time_keys_per_device",
            "one_time_keys_per_device = 0",
        ),
    ] {
        let error = parse(&format!(
            "[server]\nname = \"example.org\"\n[limits]\n{line}\n"
        ))
        .expect_err("a zero cap must not start the server");
        let rendered = error.to_string();
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains("refuses every write"), "{rendered}");
    }
    // And the defaults are what the module says they are.
    let config = parse("[server]\nname = \"example.org\"\n").expect("defaults parse");
    assert_eq!(
        config.limits.filters_per_user,
        spindle_server::config::DEFAULT_FILTERS_PER_USER
    );
    assert_eq!(
        config.limits.account_data_per_user,
        spindle_server::config::DEFAULT_ACCOUNT_DATA_PER_USER
    );
    assert_eq!(
        config.limits.one_time_keys_per_device,
        spindle_server::config::DEFAULT_ONE_TIME_KEYS_PER_DEVICE
    );
}

#[test]
fn a_zero_delayed_event_cap_is_refused_at_startup() {
    for (field, line) in [
        ("delayed_events.max_delay_ms", "max_delay_ms = 0"),
        ("delayed_events.max_per_room", "max_per_room = 0"),
    ] {
        let error = parse(&format!(
            "[server]\nname = \"example.org\"\n[delayed_events]\n{line}\n"
        ))
        .expect_err("a zero cap must not start the server");
        let rendered = error.to_string();
        assert!(
            rendered.contains(field),
            "the refusal names the field the operator has to fix: {rendered}"
        );
        assert!(
            rendered.contains("refuses every delayed event"),
            "and says what the zero would actually do: {rendered}"
        );
    }
}

/// The defaults still apply when the section is absent, so an existing
/// config keeps working and does not have to learn about this.
/// A ring budget of zero would refuse every ring (#39): refused at startup
/// like the other zero caps, and ten a minute without the field.
#[test]
fn a_zero_ring_budget_is_refused_and_the_default_is_ten() {
    let error = parse("[server]\nname = \"example.org\"\n[ratelimit]\nrings_per_minute = 0\n")
        .expect_err("a zero budget must not start the server");
    let rendered = error.to_string();
    assert!(
        rendered.contains("ratelimit.rings_per_minute"),
        "{rendered}"
    );
    assert!(rendered.contains("refuses every ring"), "{rendered}");
    let config = parse("[server]\nname = \"example.org\"\n").expect("no section is fine");
    assert_eq!(config.ratelimit.rings_per_minute, 10);
}

/// The write budgets (#741) default to Synapse's numbers, take an
/// operator's own, and refuse a budget that would refuse everything.
#[test]
fn write_budgets_default_to_synapse_and_refuse_an_empty_bucket() {
    let config = parse("[server]\nname = \"example.org\"\n").expect("no section is fine");
    assert_eq!(
        config.ratelimit.messages,
        spindle_server::config::Rate::new(0.2, 10)
    );
    assert_eq!(
        config.ratelimit.joins_remote,
        spindle_server::config::Rate::new(0.01, 10)
    );
    assert_eq!(config.media.max_bytes_per_user, None, "no quota by default");

    let config = parse(
        "[server]\nname = \"example.org\"\n[ratelimit]\n\
         messages = { per_second = 5.0, burst = 100 }\n\
         [media]\nmax_bytes_per_user = 1024\n",
    )
    .expect("an operator's numbers are taken");
    assert_eq!(
        config.ratelimit.messages,
        spindle_server::config::Rate::new(5.0, 100)
    );
    assert_eq!(config.media.max_bytes_per_user, Some(1024));

    for (budget, field) in [
        (
            "invites_per_target = { per_second = 1.0, burst = 0 }",
            "ratelimit.invites_per_target",
        ),
        (
            "room_creation = { per_second = 0.0, burst = 5 }",
            "ratelimit.room_creation",
        ),
        (
            "media_uploads = { per_second = -1.0, burst = 5 }",
            "ratelimit.media_uploads",
        ),
        (
            "joins_local = { per_second = nan, burst = 5 }",
            "ratelimit.joins_local",
        ),
        (
            "joins_remote = { per_second = 1e-300, burst = 5 }",
            "ratelimit.joins_remote",
        ),
    ] {
        let error = parse(&format!(
            "[server]\nname = \"example.org\"\n[ratelimit]\n{budget}\n"
        ))
        .expect_err(budget);
        assert!(error.to_string().contains(field), "{budget}: {error}");
    }
    let error = parse("[server]\nname = \"example.org\"\n[media]\nmax_bytes_per_user = 0\n")
        .expect_err("a zero quota refuses every upload");
    assert!(
        error.to_string().contains("media.max_bytes_per_user"),
        "{error}"
    );
}

/// `[rooms]` (#626): Synapse's defaults without the section, and a
/// threshold that would merge every fork refused at startup.
#[test]
fn rooms_merge_forks_by_default_and_refuse_a_threshold_below_two() {
    let config = parse("[server]\nname = \"example.org\"\n").expect("no section is fine");
    assert!(config.rooms.dummy_events);
    assert_eq!(config.rooms.max_forward_extremities, 10);
    assert_eq!(config.rooms.stale_forward_extremity_secs, 3_600);
    assert_eq!(config.rooms.dummy_event_interval_secs, 300);
    let config = parse(
        "[server]\nname = \"example.org\"\n[rooms]\ndummy_events = false\n\
         max_forward_extremities = 20\nstale_forward_extremity_secs = 60\n\
         dummy_event_interval_secs = 30\n",
    )
    .expect("every field");
    assert!(!config.rooms.dummy_events);
    assert_eq!(config.rooms.max_forward_extremities, 20);
    assert_eq!(config.rooms.stale_forward_extremity_secs, 60);
    assert_eq!(config.rooms.dummy_event_interval_secs, 30);
    let error = parse("[server]\nname = \"example.org\"\n[rooms]\nmax_forward_extremities = 1\n")
        .expect_err("a threshold of one must not start the server");
    assert!(
        error.to_string().contains("rooms.max_forward_extremities"),
        "{error}"
    );
    parse("[server]\nname = \"example.org\"\n[rooms]\nunknown = 1\n")
        .expect_err("an unknown field is a typo, not a default");
}

/// `[federation] peers` names a peer's URL and, optionally, how patient
/// to be with it; a URL that is not one, or a cap shorter than the base
/// it caps, is refused at startup.
#[test]
fn a_configured_peer_parses_and_a_bad_one_is_refused_at_startup() {
    let config = parse(
        "[server]\nname = \"example.org\"\n[federation]\nretry_base_ms = 500\n\
         peers = { \"node\" = { url = \"http://10.20.0.5:8008/\", max_backoff_ms = 3600000 }, \
         \"gateway.venue\" = { url = \"https://gateway.venue:8448\" } }\n",
    )
    .expect("two peers");
    assert_eq!(
        config.federation.peers["node"].max_backoff_ms,
        Some(3_600_000)
    );
    assert_eq!(
        config.federation.peers["gateway.venue"].max_backoff_ms,
        None
    );
    for (line, field) in [
        (
            "peers = { \"node\" = { url = \"not a url\" } }",
            "federation.peers.url",
        ),
        (
            "peers = { \"node\" = { url = \"ftp://10.20.0.5\" } }",
            "federation.peers.url",
        ),
        (
            "peers = { \"node\" = { url = \"http://10.20.0.5:8008/_matrix\" } }",
            "federation.peers.url",
        ),
        (
            "retry_base_ms = 1000\npeers = { \"node\" = { url = \"http://10.20.0.5\", max_backoff_ms = 10 } }",
            "federation.peers.max_backoff_ms",
        ),
    ] {
        let error = parse(&format!(
            "[server]\nname = \"example.org\"\n[federation]\n{line}\n"
        ))
        .expect_err("refused at startup");
        assert!(error.to_string().contains(field), "{line}: {error}");
    }
}

#[test]
fn the_delayed_event_caps_default_without_the_section() {
    let config = parse("[server]\nname = \"example.org\"\n").expect("no section is fine");
    assert_eq!(config.delayed_events.max_delay_ms, 24 * 60 * 60 * 1000);
    assert_eq!(config.delayed_events.max_per_room, 100);
}

/// A transport this server cannot render is refused at startup (#37).
///
/// The reason is the missing feedback path: a focus is advertised to
/// clients and never used here, so a wrong entry fails in somebody's
/// browser, mid-call, as "no transport", with nothing in this server's log
/// to connect it to the config file. Everything checkable is therefore
/// checked at load, where the operator is still watching.
#[test]
fn an_unusable_rtc_transport_is_refused_at_startup() {
    for (foci, expected) in [
        (
            r#"{ type = "janus", livekit_service_url = "https://livekit.example.org/jwt" }"#,
            "only \"livekit\"",
        ),
        (r#"{ type = "livekit" }"#, "needs livekit_service_url"),
        (
            r#"{ type = "livekit", livekit_service_url = "livekit.example.org" }"#,
            "is not an http(s) URL",
        ),
    ] {
        let error = parse(&format!(
            "[server]\nname = \"example.org\"\n[rtc]\nfoci = [{foci}]\n"
        ))
        .expect_err("an unusable transport must not start the server");
        let rendered = error.to_string();
        assert!(
            rendered.contains("rtc.foci"),
            "the refusal names the field to fix: {rendered}"
        );
        assert!(
            rendered.contains(expected),
            "and says what is wrong with it: {rendered}"
        );
    }
}

/// The section is optional and its absence is a working configuration: no
/// backend is what most deployments have, and it must not be a parse error.
#[test]
fn no_rtc_section_means_no_transports() {
    let config = parse("[server]\nname = \"example.org\"\n").expect("no section is fine");
    assert!(config.rtc.foci.is_empty());
}

#[test]
fn traces_are_off_unless_an_exporter_is_named() {
    // docs/telemetry-guidelines.md: no exporter is wired by default, and the
    // only way to wire one is to name it. A misspelling is a refusal, not a
    // silent default to nothing.
    use spindle_server::config::TraceExporter;
    let off = spindle_server::Config::parse("[server]\nname = \"example.org\"\n").unwrap();
    assert_eq!(off.logging.traces, None);

    let on = spindle_server::Config::parse(
        "[server]\nname = \"example.org\"\n[logging]\ntraces = \"otlp\"\n",
    )
    .unwrap();
    assert_eq!(on.logging.traces, Some(TraceExporter::Otlp));

    let error = spindle_server::Config::parse(
        "[server]\nname = \"example.org\"\n[logging]\ntraces = \"jaeger\"\n",
    )
    .unwrap_err();
    assert!(error.to_string().contains("jaeger"), "{error}");
}

/// `[federation] enabled` defaults on; off with a federation listener is a
/// contradiction and is refused at load, naming the field to fix.
#[test]
fn disabled_federation_with_a_federation_listener_is_refused() {
    let config = parse("[server]\nname = \"example.org\"\n").unwrap();
    assert!(config.federation.enabled);

    let config =
        parse("[server]\nname = \"example.org\"\n[federation]\nenabled = false\n").unwrap();
    assert!(!config.federation.enabled);

    let error = parse(
        "[server]\nname = \"example.org\"\n[federation]\nenabled = false\nbind = \"0.0.0.0:8448\"\n",
    )
    .expect_err("a federation listener on a server that does not federate");
    assert!(error.to_string().contains("federation.bind"), "{error}");
}

#[test]
fn the_builtin_issuer_defaults_to_the_client_base_url() {
    let config = parse(
        r#"
        [server]
        name = "example.org"
        public_base_url = "https://matrix.example.org/"
        [auth]
        builtin_oidc = true
        "#,
    )
    .unwrap();
    assert_eq!(config.oidc_issuer_base(), "https://matrix.example.org");
}

#[test]
fn the_builtin_issuer_can_live_on_its_own_host() {
    for issuer in ["https://auth.example.org/", "https://auth.example.org"] {
        let config = parse(&format!(
            "[server]\nname = \"example.org\"\n[auth]\nbuiltin_oidc = true\noidc_issuer = \"{issuer}\"\n"
        ))
        .unwrap();
        assert_eq!(config.oidc_issuer_base(), "https://auth.example.org");
    }
}

/// #609: a reverse proxy may publish the provider under a path; the path
/// is kept in the advertised base and is what the routes are served under.
#[test]
fn the_builtin_issuer_can_live_under_a_path() {
    for issuer in ["https://example.org/auth/", "https://example.org/auth"] {
        let config = parse(&format!(
            "[server]\nname = \"example.org\"\n[auth]\nbuiltin_oidc = true\noidc_issuer = \"{issuer}\"\n"
        ))
        .unwrap();
        assert_eq!(config.oidc_issuer_base(), "https://example.org/auth");
        assert_eq!(config.oidc_issuer_path(), "/auth");
    }
    let config = parse(
        "[server]\nname = \"example.org\"\npublic_base_url = \"https://example.org/matrix\"\n\
         [auth]\nbuiltin_oidc = true\n",
    )
    .unwrap();
    assert_eq!(
        config.oidc_issuer_path(),
        "",
        "no configured issuer, no path: the routes stay where they were"
    );
}

#[test]
fn a_builtin_issuer_must_be_a_servable_url_of_an_enabled_provider() {
    for (auth, why) in [
        (
            "oidc_issuer = \"https://auth.example.org/\"\n",
            "without builtin_oidc",
        ),
        (
            "builtin_oidc = true\noidc_issuer = \"auth.example.org\"\n",
            "not a URL",
        ),
        (
            "builtin_oidc = true\noidc_issuer = \"https://example.org/account/\"\n",
            "a path that is one of the provider's own routes",
        ),
        (
            "builtin_oidc = true\noidc_issuer = \"https://example.org/_matrix/\"\n",
            "a path inside the Matrix API",
        ),
        (
            "builtin_oidc = true\noidc_issuer = \"https://example.org/a/../b\"\n",
            "a dot segment",
        ),
        (
            "builtin_oidc = true\noidc_issuer = \"https://example.org/?x=1\"\n",
            "a query",
        ),
        (
            "builtin_oidc = true\noidc_issuer = \"https://user@example.org/\"\n",
            "credentials",
        ),
    ] {
        let error =
            parse(&format!("[server]\nname = \"example.org\"\n[auth]\n{auth}")).expect_err(why);
        assert!(
            format!("{error}").contains("auth.oidc_issuer"),
            "{why}: {error}"
        );
    }
}

const BUILTIN: &str = "[server]\nname = \"example.org\"\n[auth]\nbuiltin_oidc = true\n";

#[test]
fn email_defaults_its_port_by_tls_mode() {
    for (tls, port) in [("starttls", 587), ("tls", 465), ("none", 25)] {
        let config = parse(&format!(
            "{BUILTIN}[email]\nfrom = \"Example <noreply@example.org>\"\n\
             smtp_host = \"smtp.example.org\"\ntls = \"{tls}\"\n"
        ))
        .unwrap();
        assert_eq!(config.email.unwrap().port(), port, "{tls}");
    }
}

#[test]
fn email_settings_that_cannot_work_are_refused() {
    for (email, field) in [
        (
            "from = \"not-an-address\"\nsmtp_host = \"smtp.example.org\"\n",
            "email.from",
        ),
        (
            "from = \"a@example.org\"\nsmtp_host = \"smtp.example.org:587\"\n",
            "email.smtp_host",
        ),
        (
            "from = \"a@example.org\"\nsmtp_host = \"smtp.example.org\"\nusername = \"u\"\n",
            "email.username",
        ),
        (
            "from = \"a@example.org\"\nsmtp_host = \"smtp.example.org\"\nusername = \"u\"\n\
             password = \"p\"\npassword_file = \"/run/secrets/smtp\"\n",
            "email.password",
        ),
        (
            "from = \"a@example.org\"\nsmtp_host = \"localhost\"\ntls = \"none\"\n\
             username = \"u\"\npassword = \"p\"\n",
            "email.tls",
        ),
    ] {
        let error = parse(&format!("{BUILTIN}[email]\n{email}")).expect_err(field);
        assert!(format!("{error}").contains(field), "{field}: {error}");
    }
    // Mail is the built-in provider's; without it there is nothing to send.
    let error = parse(
        "[server]\nname = \"example.org\"\n[email]\nfrom = \"a@example.org\"\nsmtp_host = \"h\"\n",
    )
    .expect_err("email without the provider");
    assert!(format!("{error}").contains("builtin_oidc"), "{error}");
}

#[test]
fn the_smtp_password_never_prints() {
    let config = parse(&format!(
        "{BUILTIN}[email]\nfrom = \"a@example.org\"\nsmtp_host = \"smtp.example.org\"\n\
         username = \"u\"\npassword = \"hunter2-smtp\"\n"
    ))
    .unwrap();
    assert!(!format!("{config:?}").contains("hunter2-smtp"));
    assert_eq!(
        config.email.unwrap().resolve_password().unwrap(),
        "hunter2-smtp"
    );
}

#[test]
fn the_smtp_password_can_come_from_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("smtp");
    std::fs::write(&path, "from-a-file\n").unwrap();
    let config = parse(&format!(
        "{BUILTIN}[email]\nfrom = \"a@example.org\"\nsmtp_host = \"smtp.example.org\"\n\
         username = \"u\"\npassword_file = \"{}\"\n",
        path.display()
    ))
    .unwrap();
    assert_eq!(
        config.email.unwrap().resolve_password().unwrap(),
        "from-a-file"
    );
}

fn upstream(issuer: &str, extra: &str) -> Result<Config, ConfigError> {
    parse(&format!(
        "[server]\nname = \"example.org\"\n[auth]\nbuiltin_oidc = true\n\
         [[auth.upstream_oidc]]\nid = \"sso\"\nissuer = \"{issuer}\"\nclient_id = \"c\"\n\
         client_secret = \"s\"\n{extra}"
    ))
}

/// #610 review: an upstream's discovery, keys and token answer decide who
/// signs in, so they travel over TLS — plain http only on loopback, or
/// when the operator says so for a test rig.
#[test]
fn an_upstream_issuer_is_https_unless_loopback_or_explicitly_insecure() {
    assert!(upstream("https://sso.example.org", "").is_ok());
    for loopback in [
        "http://127.0.0.1:8080",
        "http://localhost:8080/realm",
        "http://[::1]:9000",
    ] {
        assert!(upstream(loopback, "").is_ok(), "{loopback}");
    }
    let error = upstream("http://sso.example.org", "").expect_err("plain http off loopback");
    assert!(error.to_string().contains("insecure_http"), "{error}");
    assert!(upstream("http://sso.example.org", "insecure_http = true\n").is_ok());
}

/// #610 review: `email_verified` speaks for the `email` claim only, so
/// there is no setting that reads an address from another claim.
#[test]
fn an_upstream_email_claim_cannot_be_redirected() {
    assert!(upstream("https://sso.example.org", "email_claim = \"mail\"\n").is_err());
}

#[test]
fn storage_durability_defaults_to_group_and_takes_the_three_modes() {
    use spindle_server::config::DurabilityMode;
    let config = parse("[server]\nname='example.org'\n").unwrap();
    assert_eq!(config.storage.durability, DurabilityMode::Group);
    assert_eq!(config.storage.relaxed_sync_interval_ms, 1000);
    for (text, mode) in [
        ("strict", DurabilityMode::Strict),
        ("group", DurabilityMode::Group),
        ("relaxed", DurabilityMode::Relaxed),
    ] {
        let config = parse(&format!(
            "[server]\nname='example.org'\n[storage]\ndurability='{text}'\nrelaxed_sync_interval_ms=250\n"
        ))
        .unwrap();
        assert_eq!(config.storage.durability, mode);
        assert_eq!(config.storage.relaxed_sync_interval_ms, 250);
    }
    parse("[server]\nname='example.org'\n[storage]\ndurability='fast'\n")
        .expect_err("an unknown mode is refused, not defaulted");
    let error = parse("[server]\nname='example.org'\n[storage]\nrelaxed_sync_interval_ms=0\n")
        .expect_err("a zero interval is refused");
    assert!(matches!(
        error,
        ConfigError::Invalid {
            field: "storage.relaxed_sync_interval_ms",
            ..
        }
    ));
}

#[test]
fn storage_disk_guard_levels_default_and_validate() {
    let config = parse("[server]\nname='example.org'\n").unwrap();
    assert_eq!(config.storage.disk_warn_free_bytes, 5 * 1024 * 1024 * 1024);
    assert_eq!(
        config.storage.disk_refuse_free_bytes,
        2 * 1024 * 1024 * 1024
    );
    // A floor at the warning level parses, and either level at zero is
    // that level off -- including a floor with no warning above it.
    parse("[server]\nname='example.org'\n[storage]\ndisk_warn_free_bytes=10\ndisk_refuse_free_bytes=10\n")
        .unwrap();
    parse("[server]\nname='example.org'\n[storage]\ndisk_warn_free_bytes=0\ndisk_refuse_free_bytes=10\n")
        .unwrap();
    let error = parse(
        "[server]\nname='example.org'\n[storage]\ndisk_warn_free_bytes=10\ndisk_refuse_free_bytes=11\n",
    )
    .expect_err("a refusal floor above the warning level is refused");
    assert!(matches!(
        error,
        ConfigError::Invalid {
            field: "storage.disk_refuse_free_bytes",
            ..
        }
    ));
}

/// #1272: without passwords the upstream provider is the only way in, so a
/// configuration that has neither would lock everybody out.
#[test]
fn password_login_off_needs_the_builtin_provider_and_an_upstream() {
    let upstream = "[[auth.upstream_oidc]]\nid = \"sso\"\nissuer = \"https://sso.example.org\"\n\
                    client_id = \"c\"\nclient_secret = \"s\"\n";
    let auth = |body: &str| {
        parse(&format!(
            "[server]\nname = \"example.org\"\n[auth]\npassword_login = false\n{body}"
        ))
    };
    let delegated = "[auth.delegated]\nissuer = \"https://mas.example.org\"\n\
                     introspection_endpoint = \"https://mas.example.org/introspect\"\n\
                     client_id = \"c\"\nclient_secret = \"s\"\n";
    for (body, missing) in [
        ("", "auth.builtin_oidc = true"),
        (upstream, "auth.builtin_oidc = true"),
        (delegated, "auth.builtin_oidc = true"),
        ("builtin_oidc = true\n", "[[auth.upstream_oidc]]"),
    ] {
        match auth(body) {
            Err(ConfigError::Invalid { field, message }) => {
                assert_eq!(field, "auth.password_login", "{body}: {message}");
                assert!(message.contains(missing), "{body}: {message}");
            }
            other => panic!("{body}: {other:?}"),
        }
    }
    let config = auth(&format!("builtin_oidc = true\n{upstream}")).unwrap();
    assert!(!config.auth.password_login);
}

#[test]
fn password_login_is_on_by_default() {
    for text in ["[server]\nname = \"example.org\"\n", BUILTIN] {
        assert!(parse(text).unwrap().auth.password_login, "{text}");
    }
    assert!(spindle_server::config::AuthConfig::default().password_login);
}

#[test]
fn the_block_cache_is_sized_automatically_unless_the_operator_says() {
    let config = parse("[server]\nname='example.org'\n").unwrap();
    assert_eq!(config.storage.block_cache_bytes, 0);
    assert_eq!(
        config.storage.cache_bytes(),
        spindle_store::cache_size::automatic()
    );
    assert!(config.storage.cache_bytes() >= spindle_store::cache_size::MIN_CACHE_BYTES);

    let config =
        parse("[server]\nname='example.org'\n[storage]\nblock_cache_bytes=268435456\n").unwrap();
    assert_eq!(config.storage.cache_bytes(), 268_435_456);

    // "256", meant as mebibytes.
    let error =
        parse("[server]\nname='example.org'\n[storage]\nblock_cache_bytes=256\n").unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Invalid {
            field: "storage.block_cache_bytes",
            ..
        }
    ));
}

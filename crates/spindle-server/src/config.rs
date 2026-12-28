//! Typed configuration, read from TOML.
//!
//! Every field is validated at load rather than at first use. A homeserver that
//! starts and then fails on its first request has already told its operator it
//! was healthy, and taken traffic on that promise.

use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The whole server configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub media: MediaConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub ratelimit: RateLimitConfig,
    #[serde(default)]
    pub previews: PreviewConfig,
    #[serde(default)]
    pub federation: FederationConfig,
    #[serde(default)]
    pub appservices: AppservicesConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub delayed_events: DelayedEventsConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub turn: TurnConfig,
    #[serde(default)]
    pub rtc: RtcConfig,
    #[serde(default)]
    pub push: PushConfig,
    #[serde(default)]
    pub presence: PresenceConfig,
    #[serde(default)]
    pub registration: RegistrationConfig,
    #[serde(default)]
    pub rooms: RoomsConfig,
    /// History retention (#817). Off unless `enabled`.
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub search: SearchConfig,
    /// Absent means this server sends no notices and the admin endpoint
    /// says so.
    #[serde(default)]
    pub server_notices: Option<ServerNoticesConfig>,
    /// Outgoing mail for the built-in provider (#608). Absent, nothing
    /// is ever mailed: no addresses on accounts, no forgotten-password
    /// link.
    #[serde(default)]
    pub email: Option<EmailConfig>,
    /// An operator's name, logo and stylesheet on the built-in pages.
    /// Absent, they look as shipped.
    #[serde(default)]
    pub branding: Option<BrandingConfig>,
}

/// `[branding]`: see [`crate::branding`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandingConfig {
    /// The header on each page, in place of `server.name`.
    #[serde(default)]
    pub name: Option<String>,
    /// A PNG, JPEG, WebP or SVG shown beside the name, and the favicon.
    #[serde(default)]
    pub logo_file: Option<PathBuf>,
    /// CSS added after the built-in stylesheet.
    #[serde(default)]
    pub stylesheet_file: Option<PathBuf>,
}

/// `/search` (#830).
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchConfig {
    /// Keep a word index of `content.body` in the store and use it to
    /// narrow `/search`. Results are the same either way. Off by default;
    /// a room is searched through the index once `spindle reindex-search`
    /// has built it, or from its first event on while this is on.
    #[serde(default)]
    pub index: bool,
}

/// How to reach the SMTP relay.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum EmailTls {
    /// Plain connection upgraded with `STARTTLS`, which is required; port
    /// 587 by default.
    #[default]
    Starttls,
    /// TLS from the first byte ("SMTPS"); port 465 by default.
    Tls,
    /// No TLS at all; port 25 by default. Only for a relay on the same
    /// host or a private network, and refused with credentials.
    None,
}

/// `[email]`: the SMTP relay the built-in provider's mail goes through.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    /// The `From:` of every message, e.g. `Example <noreply@example.org>`.
    pub from: String,
    pub smtp_host: String,
    /// Defaults by `tls`: 587, 465 or 25.
    #[serde(default)]
    pub smtp_port: Option<u16>,
    #[serde(default)]
    pub tls: EmailTls,
    #[serde(default)]
    pub username: Option<String>,
    /// The relay password, inline. Prefer `password_file`.
    #[serde(default)]
    pub password: Option<String>,
    /// A file holding the relay password (trailing newline ignored), so the
    /// secret can be mounted rather than written into the config.
    #[serde(default)]
    pub password_file: Option<PathBuf>,
}

impl std::fmt::Debug for EmailConfig {
    /// Everything but the password, which is never printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EmailConfig")
            .field("from", &self.from)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("password_file", &self.password_file)
            .finish()
    }
}

impl EmailConfig {
    /// The port to connect to: as configured, or the one `tls` implies.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.smtp_port.unwrap_or(match self.tls {
            EmailTls::Starttls => 587,
            EmailTls::Tls => 465,
            EmailTls::None => 25,
        })
    }

    /// The relay password, from wherever it was configured.
    ///
    /// # Errors
    ///
    /// When `password_file` cannot be read — naming the file, never the
    /// contents.
    pub fn resolve_password(&self) -> Result<String, String> {
        if let Some(path) = &self.password_file {
            return std::fs::read_to_string(path)
                .map(|text| text.trim_end_matches(['\r', '\n']).to_owned())
                .map_err(|error| format!("email.password_file {}: {error}", path.display()));
        }
        Ok(self.password.clone().unwrap_or_default())
    }

    fn validate(&self, builtin_oidc: bool) -> Result<(), ConfigError> {
        let invalid = |field: &'static str, message: &str| {
            Err(ConfigError::Invalid {
                field,
                message: message.to_owned(),
            })
        };
        if !builtin_oidc {
            return invalid(
                "email",
                "is used by the built-in provider's pages and needs auth.builtin_oidc = true",
            );
        }
        let (Some((name, domain)), false) = (
            self.from
                .rsplit_once('<')
                .map_or(self.from.as_str(), |(_, rest)| rest.trim_end_matches('>'))
                .split_once('@'),
            self.from.contains(['\r', '\n']),
        ) else {
            return invalid(
                "email.from",
                "must be an address, e.g. \"Example <noreply@example.org>\"",
            );
        };
        if name.trim().is_empty() || domain.trim().is_empty() {
            return invalid(
                "email.from",
                "must be an address, e.g. \"Example <noreply@example.org>\"",
            );
        }
        if self.smtp_host.trim().is_empty() || self.smtp_host.contains(['/', ' ', ':']) {
            return invalid(
                "email.smtp_host",
                "must be a host name (the port is smtp_port)",
            );
        }
        if self.smtp_port == Some(0) {
            return invalid("email.smtp_port", "must not be zero");
        }
        if self.password.is_some() && self.password_file.is_some() {
            return invalid("email.password", "set password or password_file, not both");
        }
        let has_password = self.password.is_some() || self.password_file.is_some();
        if self.username.is_some() != has_password {
            return invalid("email.username", "username and a password go together");
        }
        if self.tls == EmailTls::None && self.username.is_some() {
            return invalid(
                "email.tls",
                "\"none\" would send the relay password in clear; use starttls or tls",
            );
        }
        Ok(())
    }
}

fn default_terms_version() -> String {
    "1".to_owned()
}

fn default_terms_name() -> String {
    "Terms of Service".to_owned()
}

impl RegistrationConfig {
    /// Whether registration needs a token, once `Config::parse` has
    /// resolved an unset `require_token` against the bind address. A
    /// config that never went through `Config::parse` (one built field
    /// by field) and left it unset means no token: the resolution, not
    /// this read, is what closes a public bind.
    #[must_use]
    pub fn requires_token(&self) -> bool {
        self.require_token.unwrap_or(false)
    }

    /// Whether registration is open to anyone who can reach the server: no
    /// token is required.
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.requires_token()
    }
}

/// Which service checks the CAPTCHA token. All three take the same request
/// and give the same answer, so the choice only sets the default URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptchaProvider {
    Recaptcha,
    Hcaptcha,
    Turnstile,
}

impl CaptchaProvider {
    /// The provider's public verification endpoint.
    #[must_use]
    pub const fn verify_url(self) -> &'static str {
        match self {
            Self::Recaptcha => "https://www.google.com/recaptcha/api/siteverify",
            Self::Hcaptcha => "https://api.hcaptcha.com/siteverify",
            Self::Turnstile => "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        }
    }
}

/// `[registration.captcha]`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptchaConfig {
    pub provider: CaptchaProvider,
    /// The public key a client shows the widget with.
    pub site_key: String,
    /// The secret key, inline. Prefer `secret_key_file`.
    #[serde(default)]
    pub secret_key: Option<String>,
    /// A file holding the secret key (trailing newline ignored).
    #[serde(default)]
    pub secret_key_file: Option<PathBuf>,
    /// Verify against this URL instead of the provider's. For tests and
    /// for a proxy in front of the provider.
    #[serde(default)]
    pub verify_url: Option<String>,
    /// CIDR ranges `verify_url` may sit in although they are not routable,
    /// e.g. `["127.0.0.0/8"]` for a test stub. Same judgement as
    /// `[push] allow_internal`.
    #[serde(default)]
    pub allow_internal: Vec<String>,
}

impl std::fmt::Debug for CaptchaConfig {
    /// Everything but the secret key, which is never printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CaptchaConfig")
            .field("provider", &self.provider)
            .field("site_key", &self.site_key)
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "<redacted>"),
            )
            .field("secret_key_file", &self.secret_key_file)
            .field("verify_url", &self.verify_url)
            .field("allow_internal", &self.allow_internal)
            .finish()
    }
}

impl CaptchaConfig {
    /// The secret key, from wherever it was configured.
    ///
    /// # Errors
    ///
    /// When `secret_key_file` cannot be read. The message names the file,
    /// never its contents.
    pub fn resolve_secret(&self) -> Result<String, String> {
        if let Some(path) = &self.secret_key_file {
            return std::fs::read_to_string(path)
                .map(|text| text.trim_end_matches(['\r', '\n']).to_owned())
                .map_err(|error| {
                    format!(
                        "registration.captcha.secret_key_file {}: {}",
                        path.display(),
                        error.kind()
                    )
                });
        }
        Ok(self.secret_key.clone().unwrap_or_default())
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |field: &'static str, message: &str| {
            Err(ConfigError::Invalid {
                field,
                message: message.to_owned(),
            })
        };
        if self.site_key.trim().is_empty() {
            return invalid("registration.captcha.site_key", "must not be empty");
        }
        if self.secret_key.is_some() == self.secret_key_file.is_some() {
            return invalid(
                "registration.captcha.secret_key",
                "set exactly one of secret_key and secret_key_file",
            );
        }
        if let Some(url) = &self.verify_url
            && !(url.starts_with("https://") || url.starts_with("http://"))
        {
            return invalid(
                "registration.captcha.verify_url",
                "must be an http or https URL",
            );
        }
        Ok(())
    }
}

/// Who may register.
///
/// Registration is open unless a token is required: an operator who
/// wants a closed server hands out tokens from the admin API
/// (`/registration_tokens`), each good for so many uses until a time.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationConfig {
    /// Require an `m.login.registration_token` stage at registration.
    ///
    /// What the operator wrote. `Config::parse` resolves an unset value
    /// against `[server] bind`: a bind that is not loopback requires a
    /// token, so the quick-start configuration on a public address is
    /// not an open server (#829). An operator who sets the value gets it
    /// as written, including `false` on a public bind.
    #[serde(default)]
    pub require_token: Option<bool>,
    /// Hold each new account until an administrator approves it (MSC3866).
    /// The account exists once its registration stages finish, but it gets
    /// no session and cannot log in until approved through the admin API
    /// (`/registrations/pending`).
    #[serde(default)]
    pub require_approval: bool,
    /// Policy document a new account must accept (`m.login.terms`). Absent,
    /// registration asks for no acceptance. An `http` or `https` URL.
    #[serde(default)]
    pub terms_url: Option<String>,
    /// The policy's version. Change it when the policy changes.
    #[serde(default = "default_terms_version")]
    pub terms_version: String,
    /// The policy's name as a client shows it.
    #[serde(default = "default_terms_name")]
    pub terms_name: String,
    /// A CAPTCHA every new account solves (`m.login.recaptcha`, the legacy
    /// registration flow). Absent, registration asks for none.
    #[serde(default)]
    pub captcha: Option<CaptchaConfig>,
    /// Enable Synapse's shared-secret admin registration compatibility API.
    ///
    /// Absent by default: this secret can create administrator accounts, so
    /// deployments that do not need the compatibility endpoint should not
    /// have one. Element Call's upstream browser rig uses this API to create
    /// its short-lived fixtures.
    #[serde(default)]
    pub shared_secret: Option<String>,
}

/// The account this server speaks through when an admin sends a notice
/// (`POST /send_server_notice`), and the room it opens with each user.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerNoticesConfig {
    /// The localpart of the notices account, created on first use.
    #[serde(default = "default_notices_localpart")]
    pub localpart: String,
    /// The account's display name, as members of the notices room see it.
    #[serde(default = "default_notices_name")]
    pub display_name: String,
    /// The name each notices room is created with.
    #[serde(default = "default_notices_name")]
    pub room_name: String,
}

fn default_notices_localpart() -> String {
    "server".to_owned()
}

fn default_notices_name() -> String {
    "Server Notices".to_owned()
}

/// Push notification delivery.
///
/// A pusher is a URL a client handed this server, to be fetched every time
/// one of that client's rooms has something to say -- which makes it the
/// same request-forgery vector as a URL preview, with the difference that a
/// preview is fetched once and a pusher for as long as it is registered.
/// The gateway address is therefore vetted the way a preview's is: refused
/// by resolved address when it points inward, unless its range is listed
/// here, and refused at registration when it is a literal address that
/// would be.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushConfig {
    /// Deliver to registered pushers at all. Off keeps registrations and
    /// sends nothing, which is what the server did before delivery existed.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// CIDR ranges a push gateway may sit in although they are not
    /// routable, e.g. `["127.0.0.0/8"]` for a test rig whose gateway is a
    /// loopback stub. Same judgement, same shape as `[previews]
    /// allow_private` and `[federation] allow_internal`.
    #[serde(default)]
    pub allow_internal: Vec<String>,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_internal: Vec::new(),
        }
    }
}

/// Presence (#745): whether this server tracks who is online, tells
/// clients in `/sync`, and trades `m.presence` with its peers.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceConfig {
    /// On by default, as Synapse's `presence.enabled` is: clients render
    /// an online indicator and expect it to move. Off is for a server
    /// whose federation traffic matters more than that indicator --
    /// presence is the largest EDU volume on the network. Off, `PUT
    /// /presence` is still answered (the spec gives a client no way to
    /// learn presence is off, so refusing would only break it) but
    /// nothing is stored, `/sync` carries no `presence` section, and no
    /// `m.presence` EDU is sent or applied.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for PresenceConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// The caps on MSC4140 delayed events (#36).
///
/// Both exist because a delayed event is storage this server holds on a
/// client's say-so, and #36 names the uncapped version as a
/// memory-amplification vector: a client can schedule delays as fast as it
/// can send requests and never refresh them. The defaults are generous
/// against any real client -- Matrix RTC keeps one pending departure per
/// call -- and finite against one that has gone wrong or is trying to.
#[derive(Clone, Debug, serde::Deserialize)]
pub struct DelayedEventsConfig {
    /// The longest delay this server will accept, in milliseconds.
    ///
    /// A day: far past any call heartbeat, and still bounded.
    #[serde(default = "default_max_delay_ms")]
    pub max_delay_ms: u64,
    /// The most delays one sender may have pending in one room.
    ///
    /// Per sender *and* per room, because that is the unit a client works
    /// in: a legitimate Matrix RTC client sits at one.
    #[serde(default = "default_max_per_room")]
    pub max_per_room: usize,
    /// The most delays one user may have pending across every room:
    /// MSC4140's `max_scheduled`, which the server must enforce and
    /// advertises in `/capabilities`.
    #[serde(default = "default_max_per_user")]
    pub max_per_user: usize,
}

impl Default for DelayedEventsConfig {
    fn default() -> Self {
        Self {
            max_delay_ms: default_max_delay_ms(),
            max_per_room: default_max_per_room(),
            max_per_user: default_max_per_user(),
        }
    }
}

const fn default_max_delay_ms() -> u64 {
    crate::delayed::DEFAULT_MAX_DELAY_MS
}

const fn default_max_per_room() -> usize {
    crate::delayed::DEFAULT_MAX_PER_ROOM
}

const fn default_max_per_user() -> usize {
    crate::delayed::DEFAULT_MAX_PER_USER
}

/// `[retention]`: truncating old history (#817, MSC1763).
///
/// With `enabled`, a background job truncates each room's log below the
/// newest event older than the room's maximum lifetime
/// ([`crate::rooms::retention`]). A room sets its own with an
/// `m.room.retention` event. These limits clamp it.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    /// Run the job at all. Off by default: truncation deletes history.
    #[serde(default)]
    pub enabled: bool,
    /// How long, in days, any room keeps events. It is the default for a
    /// room without an `m.room.retention` event and the most a room may
    /// ask for. Absent, rooms without a policy keep everything.
    #[serde(default)]
    pub max_lifetime_days: Option<u32>,
    /// The fewest days any room keeps events: a room's maximum lifetime is
    /// raised to this when it is lower.
    #[serde(default)]
    pub min_lifetime_days: Option<u32>,
    /// Minutes between two runs of the job.
    #[serde(default = "default_retention_interval_minutes")]
    pub interval_minutes: u64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_lifetime_days: None,
            min_lifetime_days: None,
            interval_minutes: default_retention_interval_minutes(),
        }
    }
}

const fn default_retention_interval_minutes() -> u64 {
    60
}

/// `[rooms]`: keeping rooms' forward extremities merged (#626).
///
/// A fork that no event cites again makes every append to its room
/// re-resolve the room's state. Synapse merges such forks by sending an
/// `org.matrix.dummy_event` from a local member, and these settings decide
/// when Spindle does the same (`rooms::extremities`).
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomsConfig {
    /// Send dummy events to merge forks at all.
    #[serde(default = "default_true")]
    pub dummy_events: bool,
    /// MSC4267: forget a room on a local user's behalf when they leave,
    /// are kicked, or are banned from it. Off by default, so a leave
    /// leaves the room in the user's history until they call `/forget`.
    #[serde(default)]
    pub forget_on_leave: bool,
    /// Merge a room with more forward extremities than this. Synapse's
    /// `dummy_events_threshold`, and the same default.
    #[serde(default = "default_max_forward_extremities")]
    pub max_forward_extremities: usize,
    /// Merge a room that an append left forked once its oldest forward
    /// extremity is this many seconds old. A young fork usually merges by
    /// itself, and an old one in a busy room never will.
    #[serde(default = "default_stale_forward_extremity_secs")]
    pub stale_forward_extremity_secs: u64,
    /// The fewest seconds between two dummy events in one room.
    #[serde(default = "default_dummy_event_interval_secs")]
    pub dummy_event_interval_secs: u64,
}

impl Default for RoomsConfig {
    fn default() -> Self {
        Self {
            dummy_events: true,
            forget_on_leave: false,
            max_forward_extremities: default_max_forward_extremities(),
            stale_forward_extremity_secs: default_stale_forward_extremity_secs(),
            dummy_event_interval_secs: default_dummy_event_interval_secs(),
        }
    }
}

const fn default_max_forward_extremities() -> usize {
    10
}

const fn default_stale_forward_extremity_secs() -> u64 {
    3_600
}

const fn default_dummy_event_interval_secs() -> u64 {
    300
}

/// Caps on what one account may make this server keep (#268).
///
/// Each of these is a store that grows on a client's say-so and had no
/// ceiling: filters are minted with a fresh id on every upload, account
/// data is keyed by a type the client invents, and one-time keys are
/// whatever a device chooses to upload. None is expensive to hold, and
/// every one is an unbounded write anybody with an account can make.
///
/// The defaults are far above any real client -- Element keeps a handful of
/// filters, a few dozen account-data entries per room, and tops one-time
/// keys up to fifty -- and finite against one that has gone wrong or is
/// trying to. A hit cap answers `M_LIMIT_EXCEEDED`, and a replacement of
/// something already stored never counts against it.
///
/// The two `password_hashes_` fields are the exception: they bound the
/// whole process, not one account, because the memory a password hash
/// takes is the process's (#571).
#[derive(Clone, Debug, serde::Deserialize)]
pub struct LimitsConfig {
    /// Stored `/sync` filters per user.
    #[serde(default = "default_filters_per_user")]
    pub filters_per_user: usize,
    /// Account-data entries per user, global and per-room together.
    #[serde(default = "default_account_data_per_user")]
    pub account_data_per_user: usize,
    /// One-time keys held for one device.
    #[serde(default = "default_one_time_keys_per_device")]
    pub one_time_keys_per_device: usize,
    /// To-device messages queued for one device. A peer chooses when a
    /// device syncs, and a device that never syncs never drains its queue,
    /// so the queue itself is bounded: past the cap the oldest goes.
    #[serde(default = "default_to_device_per_device")]
    pub to_device_per_device: usize,
    /// Devices kept for one remote user, from the list their server
    /// answers `/user/devices` with. The list is the peer's to write, so
    /// what this server keeps of it is bounded here.
    #[serde(default = "default_devices_per_remote_user")]
    pub devices_per_remote_user: usize,
    #[serde(default = "default_pushers_per_user")]
    pub pushers_per_user: usize,
    /// Argon2 computations (login, registration, password change) the
    /// process runs at once, each in a workspace kept for reuse: the
    /// process holds at most this many times 19 MiB for them.
    #[serde(default = "default_password_hashes_at_once")]
    pub password_hashes_at_once: usize,
    /// Callers that may wait for a free workspace; the next one is
    /// refused with 429 `M_LIMIT_EXCEEDED`. Zero refuses whenever every
    /// workspace is in use.
    #[serde(default = "default_password_hashes_waiting")]
    pub password_hashes_waiting: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            filters_per_user: default_filters_per_user(),
            account_data_per_user: default_account_data_per_user(),
            one_time_keys_per_device: default_one_time_keys_per_device(),
            to_device_per_device: default_to_device_per_device(),
            devices_per_remote_user: default_devices_per_remote_user(),
            pushers_per_user: default_pushers_per_user(),
            password_hashes_at_once: default_password_hashes_at_once(),
            password_hashes_waiting: default_password_hashes_waiting(),
        }
    }
}

/// Element mints one filter per client session and reuses it.
pub const DEFAULT_FILTERS_PER_USER: usize = 1_000;
/// Enough for a few dozen entries in each of several hundred rooms.
pub const DEFAULT_ACCOUNT_DATA_PER_USER: usize = 20_000;
/// Element tops up to fifty; the spec suggests clients keep "around" that.
pub const DEFAULT_ONE_TIME_KEYS_PER_DEVICE: usize = 1_000;

const fn default_filters_per_user() -> usize {
    DEFAULT_FILTERS_PER_USER
}

const fn default_account_data_per_user() -> usize {
    DEFAULT_ACCOUNT_DATA_PER_USER
}

const fn default_one_time_keys_per_device() -> usize {
    DEFAULT_ONE_TIME_KEYS_PER_DEVICE
}

/// Queued to-device messages held for one device. Session keys arrive in
/// bursts when a device comes back, and a few hundred is a long absence;
/// a thousand is past any backlog a syncing device would thank us for.
pub const DEFAULT_TO_DEVICE_PER_DEVICE: usize = 1_000;

const fn default_to_device_per_device() -> usize {
    DEFAULT_TO_DEVICE_PER_DEVICE
}

/// Devices kept for one remote user. A person with a hundred devices is
/// an outlier; a peer answering with more than a thousand is not listing
/// a person's devices any more.
pub const DEFAULT_DEVICES_PER_REMOTE_USER: usize = 1_000;

const fn default_devices_per_remote_user() -> usize {
    DEFAULT_DEVICES_PER_REMOTE_USER
}

/// Pushers one account may register. A client registers one per device;
/// a hundred is a household of devices, not a quota anyone meets.
pub const DEFAULT_PUSHERS_PER_USER: usize = 100;

const fn default_pushers_per_user() -> usize {
    DEFAULT_PUSHERS_PER_USER
}

/// Two at once keeps a login answered while another is hashed, at twice
/// the memory of one; more cores do not make a single login faster.
pub const DEFAULT_PASSWORD_HASHES_AT_ONCE: usize = 2;
/// About a second of default-cost hashes at two at once: a queue a person
/// logging in will not notice, and a bound a flood of logins meets fast.
pub const DEFAULT_PASSWORD_HASHES_WAITING: usize = 32;

const fn default_password_hashes_at_once() -> usize {
    DEFAULT_PASSWORD_HASHES_AT_ONCE
}

const fn default_password_hashes_waiting() -> usize {
    DEFAULT_PASSWORD_HASHES_WAITING
}

/// The operational scrape surface (#166).
///
/// Off unless `bind` is set, and bound to loopback in every example,
/// because the exposition names peers this server talks to and the
/// volumes it carries. It is an operator's surface, not a public one —
/// so it gets its own listener rather than a path on the one the
/// internet reaches.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MetricsConfig {
    /// `address:port` to serve `/metrics` on. Absent means no listener,
    /// which is the default.
    pub bind: Option<String>,
}

/// TURN relays for calls that cannot connect peer-to-peer.
///
/// Empty by default, and an empty configuration is not a failure: a server
/// with no relay answers `/voip/turnServer` with an empty object, which is
/// what the spec says to do and what a client is prepared for. Most calls
/// never need a relay; the ones behind symmetric NAT do, and they fail
/// silently without one — so this is the setting an operator finds out
/// about *after* the complaint, which is why it is written down here.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnConfig {
    /// The relay URIs handed to clients, e.g.
    /// `turn:turn.example.org:3478?transport=udp`.
    ///
    /// Nothing else here matters if this is empty: credentials for no relay
    /// are credentials for nothing, so an empty list short-circuits the
    /// endpoint.
    #[serde(default)]
    pub uris: Vec<String>,
    /// coturn's `static-auth-secret`, for time-limited credentials.
    ///
    /// The mechanism is the TURN REST API: the username is an expiry stamp
    /// and the caller's Matrix ID, and the password is an HMAC of it under
    /// this secret. The relay recomputes the same HMAC and needs no account
    /// database and no contact with this server -- which is the whole reason
    /// the scheme exists, and why it is preferred over
    /// [`Self::username`]/[`Self::password`].
    pub shared_secret: Option<String>,
    /// A fixed username, for a relay that does not do the REST scheme.
    ///
    /// Every client is handed the same credential, so it cannot be revoked
    /// for one caller and it does not expire. Present because some relays
    /// offer nothing else, not because it is a good idea.
    pub username: Option<String>,
    /// The password paired with [`Self::username`].
    pub password: Option<String>,
    /// How long an issued credential is valid, in seconds.
    ///
    /// Also what the response reports as `ttl`, which is a client's cue to
    /// come back for a fresh one. A day is coturn's own default.
    #[serde(default = "default_turn_ttl")]
    pub ttl_seconds: u64,
}

fn default_turn_ttl() -> u64 {
    86_400
}

/// The `MatrixRTC` transports this deployment offers (#37, MSC4143).
///
/// A "focus" is the media backend a call runs through -- today always a
/// `LiveKit` SFU, reached via the JWT service that mints its tokens. The
/// server does not talk to it and does not carry media: it only tells
/// clients where it is, on two surfaces, because a client needs the answer
/// both before and after it authenticates.
///
/// Empty is a working configuration and answers an empty list rather than a
/// 404: a server that offers no transport is a server clients can still ask,
/// and the honest answer is "none", not "no such endpoint". A client that
/// gets the empty list falls back to peer-to-peer or reports that the
/// deployment has no call backend, which is what has actually happened.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RtcConfig {
    /// The transports handed to clients, **in the operator's order**.
    ///
    /// MSC4143 has clients read this list as a priority ordering, so it is
    /// carried through exactly as written and never re-sorted: the operator
    /// knows which of their backends is nearest or cheapest and this server
    /// does not.
    #[serde(default)]
    pub foci: Vec<RtcFocus>,
    /// The built-in `LiveKit` JWT service (#38). Off unless set.
    ///
    /// When set, this server mints `LiveKit` access tokens for its own users
    /// itself, and advertises itself as a `livekit` transport ahead of
    /// [`Self::foci`] -- ahead because a deployment that configured its
    /// own minter did so to use it, and the operator's list stays the
    /// operator's order after it.
    pub livekit: Option<LivekitConfig>,
}

/// The built-in `LiveKit` JWT service: what it needs to mint a token the
/// SFU will honour.
///
/// The same three values `lk-jwt-service` takes as `LIVEKIT_URL`,
/// `LIVEKIT_KEY` and `LIVEKIT_SECRET`, because it is the same job. The
/// secret is `LiveKit`'s, shared with the SFU and with nothing else here:
/// it is deliberately not derived from the server's signing key, so the two
/// can rotate apart and a leak of one is not a leak of the other.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LivekitConfig {
    /// The SFU's own address, `wss://livekit.example.org`, as handed to
    /// clients in the token response. The one place the SFU's URL goes:
    /// `livekit_service_url` in the transport list is *this server*.
    ///
    /// Both models serve the same address: the supervised sidecar listens
    /// where the operator put it (usually loopback, behind the same
    /// reverse proxy), and a remote SFU lives wherever it is hosted.
    pub url: String,
    /// `LiveKit`'s API key, the `iss` of every token minted.
    pub key: String,
    /// `LiveKit`'s API secret, the HMAC key every token is signed with.
    ///
    /// Set this or [`Self::secret_file`], not both. After loading it holds
    /// the secret either way, so the minter and the supervised sidecar's
    /// generated config read one value.
    #[serde(default)]
    pub secret: String,
    /// A file holding the API secret (trailing newline ignored), so the
    /// secret can be mounted rather than written into the config, as
    /// `lk-jwt-service` reads `LIVEKIT_SECRET_FROM_FILE`. Read once, at
    /// startup.
    #[serde(default)]
    pub secret_file: Option<PathBuf>,
    /// The supervised-sidecar model: the operator-supplied path to the
    /// `livekit-server` binary this server starts, watches and restarts.
    ///
    /// Absent, the SFU is separately hosted (the remote model) and this
    /// server never starts a process: it only mints tokens for the address
    /// in [`Self::url`]. Present, this server supervises that binary as a
    /// child and mints for it identically. The switch and the minter do
    /// not care which model is on; only supervision does.
    #[serde(default)]
    pub binary: Option<String>,
    /// Where the generated sidecar configuration is written.
    ///
    /// Absent, `<storage.path>/livekit.yaml`. This is ever the only file
    /// the server writes for the SFU, and it is a generated one: operator
    /// files — the server config, the binary — are never rewritten. Point
    /// it elsewhere only to put the generated file under your own eye.
    #[serde(default)]
    pub sidecar_config_path: Option<String>,
    /// How long a minted token admits its holder, in seconds.
    ///
    /// A token cannot be revoked once minted -- it is stateless, and the
    /// SFU never asks this server again -- so this window is the whole of
    /// what bounds a user who leaves the room after minting one. Fifteen
    /// minutes by default: long enough to join and to ride out a reconnect,
    /// short enough that a leaked or outlived token is not an afternoon's
    /// access. `lk-jwt-service` issues an hour; set that here if a client
    /// needs it, knowing what the hour buys.
    #[serde(default = "default_livekit_ttl")]
    pub token_ttl_seconds: u64,
    /// Other servers whose users may publish on this SFU, by server name.
    ///
    /// This server's own users always may. A user of any other server is
    /// verified over federation (their server's `openid/userinfo`) and,
    /// unless their server is listed here, minted a token that joins and
    /// subscribes but does not publish: they can see and hear a call on
    /// this SFU while their own media goes through their own server's. That
    /// is `lk-jwt-service`'s split (`LIVEKIT_FULL_ACCESS_HOMESERVERS`),
    /// minus its `*`: publishing costs this SFU's bandwidth, so every server
    /// granted it is named.
    #[serde(default)]
    pub full_access_servers: Vec<String>,
}

impl LivekitConfig {
    /// Which SFU model this configuration asks for: the supervised local
    /// sidecar when [`Self::binary`] names one, the remote separately-hosted
    /// SFU otherwise. The minter and the on/off switch behave identically
    /// for both; only supervision consults this.
    #[must_use]
    pub fn model(&self) -> &'static str {
        if self.binary.is_some() {
            "local"
        } else {
            "remote"
        }
    }

    /// Take the secret from [`Self::secret_file`] when that is the key set,
    /// so that everything after loading reads [`Self::secret`]. Exactly one
    /// of the two keys is set; an error names the file, never a secret.
    fn read_secret_file(&mut self) -> Result<(), ConfigError> {
        match (&self.secret_file, self.secret.is_empty()) {
            (None, false) => Ok(()),
            (Some(_), false) | (None, true) => Err(ConfigError::Invalid {
                field: "rtc.livekit",
                message: "set exactly one of secret and secret_file: LiveKit's API \
                          secret, inline or in a file"
                    .to_owned(),
            }),
            (Some(path), true) => {
                let text = std::fs::read_to_string(path).map_err(|error| ConfigError::Invalid {
                    field: "rtc.livekit.secret_file",
                    message: format!("{}: {error}", path.display()),
                })?;
                let secret = text.trim_end_matches(['\r', '\n']);
                if secret.is_empty() {
                    return Err(ConfigError::Invalid {
                        field: "rtc.livekit.secret_file",
                        message: format!(
                            "{} is empty, and a token signed with an empty secret \
                             admits nobody",
                            path.display()
                        ),
                    });
                }
                secret.clone_into(&mut self.secret);
                Ok(())
            }
        }
    }
}

fn default_livekit_ttl() -> u64 {
    900
}

/// How the placeholder `LiveKit` secret in the shipped example files
/// begins (`deploy/compose/spindle-rtc.toml`, `deploy/compose/livekit.yaml`).
/// A prefix and not the whole string, so a placeholder that somebody
/// started to edit is refused too.
const PLACEHOLDER_SECRET_PREFIX: &str = "CHANGE_ME";

/// One transport description, as MSC4143 renders it to clients.
///
/// `type` is the discriminator and the rest of the object is that type's
/// own. Only `livekit` (MSC4195) exists today, so it is the only shape
/// modelled; an unrecognised type is refused at startup rather than passed
/// through, because a transport this server cannot render correctly is one
/// clients would read as malformed with nothing here to say why.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RtcFocus {
    /// The transport type. `livekit` is the only one implemented.
    #[serde(rename = "type")]
    pub kind: String,
    /// The `LiveKit` JWT service, e.g. `https://livekit.example.org/jwt`.
    ///
    /// Not the SFU's own address: clients ask this service for a token and
    /// it tells them where the SFU is. Pointing this at the SFU is the
    /// configuration mistake worth naming, because both are URLs and only
    /// one works.
    pub livekit_service_url: Option<String>,
}

/// How callers prove who they are.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthConfig {
    /// Whether local passwords sign anyone in (#1272). `false` leaves the
    /// built-in provider issuing Matrix tokens with the upstream providers
    /// as the only way to authenticate: no password, recovery code, reset
    /// link or registration makes a session or changes a credential.
    /// Needs `builtin_oidc` and at least one `[[auth.upstream_oidc]]`.
    /// Stored password hashes stay, so `true` brings password login back.
    #[serde(default = "default_password_login")]
    pub password_login: bool,
    /// MSC3861 delegation: when set, an OIDC provider (typically the
    /// Matrix Authentication Service) owns identity, and this server
    /// validates its access tokens by introspection. Local password
    /// login and registration turn off — one identity provider is the
    /// point, and two is how accounts drift apart.
    #[serde(default)]
    pub delegated: Option<DelegatedAuthConfig>,
    /// The built-in OIDC provider (#159): this server issues its own
    /// authorization codes and sessions over the accounts it already
    /// holds, so Element X's OIDC-native login works from one binary
    /// with nothing else deployed. It also serves the account management
    /// pages (#607) and, with `[email]`, address confirmation and password
    /// reset (#608); upstream identity providers (#610) are still what
    /// `[auth.delegated]` and a real MAS are for.
    #[serde(default)]
    pub builtin_oidc: bool,
    /// The built-in provider's issuer, when it should differ from the
    /// client base URL (#609) — e.g. `https://auth.example.org/` to keep
    /// the issuer a retired MAS used, so clients that stored it keep
    /// working. It may carry a path (`https://example.org/auth/`) for a
    /// reverse proxy that publishes the provider under one: the provider's
    /// routes answer with that path in front and without it (for a proxy
    /// that strips it), and every page link and redirect carries it.
    /// Absent, the issuer is the client base URL, as before.
    #[serde(default)]
    pub oidc_issuer: Option<String>,
    /// Upstream OIDC identity providers (#610): sign-in delegated to
    /// Authelia, Keycloak, Kanidm and the like, with each upstream
    /// identity linked to one account here, as MAS's `upstream_oauth2`
    /// does. The built-in provider's authorization and account pages offer
    /// them as buttons, and the client API offers them as `m.login.sso`.
    /// Never beside `[auth.delegated]`, whose provider owns sign-in.
    #[serde(default)]
    pub upstream_oidc: Vec<UpstreamOidcConfig>,
}

const fn default_password_login() -> bool {
    true
}

/// Written out because an absent `[auth]` table must leave password login
/// on, which a derived `false` would not.
impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            password_login: default_password_login(),
            delegated: None,
            builtin_oidc: false,
            oidc_issuer: None,
            upstream_oidc: Vec::new(),
        }
    }
}

/// One upstream identity provider.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamOidcConfig {
    /// A stable name: part of the callback URL registered at the provider
    /// (`{issuer}/upstream/callback/{id}`) and of every account link, so it
    /// must not change. A MAS provider's ULID keeps MAS's callback URL.
    pub id: String,
    /// The button's label; the `id` when absent.
    #[serde(default)]
    pub name: Option<String>,
    /// The provider's issuer; its discovery document is read from
    /// `{issuer}/.well-known/openid-configuration` on first use.
    pub issuer: String,
    pub client_id: String,
    /// The client secret inline. Prefer `client_secret_file`.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// A file holding the client secret (trailing newline ignored).
    #[serde(default)]
    pub client_secret_file: Option<PathBuf>,
    /// How the secret is presented at the token endpoint.
    #[serde(default)]
    pub token_endpoint_auth_method: UpstreamClientAuth,
    /// Must include `openid`.
    #[serde(default = "default_upstream_scopes")]
    pub scopes: Vec<String>,
    /// The claim a new account's localpart is taken from.
    #[serde(default = "default_localpart_claim")]
    pub localpart_claim: String,
    /// The claim a new account's display name is taken from.
    #[serde(default = "default_displayname_claim")]
    pub displayname_claim: String,
    /// Link a first sign-in to the existing account whose confirmed address
    /// is the provider's verified one — the standard `email` claim, with
    /// `email_verified: true`, which is the only claim that flag vouches
    /// for. Off by default: it hands the account
    /// to whoever controls that address at the provider, which is only as
    /// safe as the provider's own address verification.
    #[serde(default)]
    pub link_existing_by_email: bool,
    /// Read the claims from the userinfo endpoint too, for a provider
    /// (Authelia, by default) that puts only `sub` in its ID token.
    #[serde(default)]
    pub fetch_userinfo: bool,
    /// Allow a plain-http `issuer` on a host other than loopback. Off: the
    /// discovery document, the keys and the token answer would otherwise
    /// cross the network unauthenticated, and whoever sits in between
    /// could sign anyone in. A test rig's provider on another container may
    /// need it.
    #[serde(default)]
    pub insecure_http: bool,
}

impl std::fmt::Debug for UpstreamOidcConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UpstreamOidcConfig")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "…"))
            .field("client_secret_file", &self.client_secret_file)
            .finish_non_exhaustive()
    }
}

impl UpstreamOidcConfig {
    /// The client secret, from wherever it was configured; empty for a
    /// public client.
    ///
    /// # Errors
    ///
    /// When `client_secret_file` cannot be read — naming the file, never
    /// the contents.
    pub fn resolve_secret(&self) -> Result<String, String> {
        if let Some(path) = &self.client_secret_file {
            return std::fs::read_to_string(path)
                .map(|text| text.trim_end_matches(['\r', '\n']).to_owned())
                .map_err(|error| {
                    format!(
                        "auth.upstream_oidc {:?} client_secret_file {}: {error}",
                        self.id,
                        path.display()
                    )
                });
        }
        Ok(self.client_secret.clone().unwrap_or_default())
    }
}

/// RFC 6749 §2.3 client authentication at the upstream token endpoint.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamClientAuth {
    /// HTTP Basic, the method every provider must support.
    #[default]
    ClientSecretBasic,
    /// The secret in the form body.
    ClientSecretPost,
    /// A public client: PKCE alone.
    None,
}

fn default_upstream_scopes() -> Vec<String> {
    ["openid", "profile", "email"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn default_localpart_claim() -> String {
    "preferred_username".to_owned()
}

fn default_displayname_claim() -> String {
    "name".to_owned()
}

/// The delegated provider, named explicitly rather than discovered at
/// startup: a server that cannot start because an idP was briefly
/// unreachable is an outage nobody asked for. The metadata document is
/// still fetched (and cached) lazily for `/auth_metadata`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedAuthConfig {
    /// The OIDC issuer, e.g. `https://mas.example.org/`.
    pub issuer: String,
    /// The OAuth 2.0 token introspection endpoint. MAS serves it at
    /// `{issuer}/oauth2/introspect`.
    pub introspection_endpoint: String,
    /// Client credentials this server presents when introspecting, for a
    /// provider that has a client registered for it.
    ///
    /// Both absent, introspection presents `homeserver_secret` as a bearer
    /// token instead. That is how Synapse's `matrix_authentication_service`
    /// section introspects, so a MAS configured for Synapse that way (no
    /// client of its own for the homeserver, as Element Server Suite
    /// deploys it) answers this server unchanged.
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    /// The token the provider presents when calling *us* — MAS's
    /// `matrix.secret`, guarding the `/_synapse/mas/*` provisioning
    /// surface. Absent or empty, that surface answers 404 and the
    /// provider cannot manage accounts here.
    #[serde(default)]
    pub homeserver_secret: Option<String>,
    /// How many seconds one introspection verdict is trusted before the
    /// provider is asked again. This bounds only a revocation the provider
    /// makes without telling this server: a logout, device deletion or
    /// deactivation served here, or reported through `/_synapse/mas/*`,
    /// ends the token at once. A verdict is never trusted past the token's
    /// own `expires_in`. The default is Synapse's fixed two minutes; 0
    /// asks the provider on every request.
    #[serde(default = "default_introspection_cache_ttl_secs")]
    pub introspection_cache_ttl_secs: u64,
}

const fn default_introspection_cache_ttl_secs() -> u64 {
    120
}

impl DelegatedAuthConfig {
    /// The secret the provider presents when it calls this server, if
    /// there is one.
    ///
    /// An empty secret is one that anybody knows, and a request with no
    /// credential presents it. It counts as no secret, as an empty
    /// `registration.shared_secret` does.
    #[must_use]
    pub fn provider_secret(&self) -> Option<&str> {
        self.homeserver_secret
            .as_deref()
            .filter(|secret| !secret.is_empty())
    }

    /// Introspection has to present something. Half a client pair is a
    /// typo that would otherwise surface as every token being refused.
    fn validate(&self) -> Result<(), ConfigError> {
        match (&self.client_id, &self.client_secret) {
            (Some(_), Some(_)) => Ok(()),
            (None, None) if self.provider_secret().is_some() => Ok(()),
            (None, None) => Err(ConfigError::Invalid {
                field: "auth.delegated",
                message: "introspection needs client_id and client_secret, or \
                          homeserver_secret (MAS's matrix.secret) to present instead"
                    .to_owned(),
            }),
            _ => Err(ConfigError::Invalid {
                field: "auth.delegated.client_id",
                message: "client_id and client_secret go together".to_owned(),
            }),
        }
    }
}

/// Which appservice registration files to load at startup.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AppservicesConfig {
    /// Paths to YAML registration files, spec shape. Every file must load
    /// and validate or the server refuses to start — a bridge silently not
    /// registered looks exactly like a bridge receiving nothing.
    #[serde(default)]
    pub registrations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// The name in every user and room ID this server mints. Permanent: it is
    /// baked into identifiers that federate, so it cannot be changed later
    /// without orphaning every room the server participates in.
    pub name: String,
    #[serde(default = "default_bind")]
    pub bind: String,
    /// What `.well-known` tells clients to connect to, when that differs from
    /// `name` — the ordinary case, since the delegation exists precisely so the
    /// server name need not be the hostname.
    #[serde(default)]
    pub public_base_url: Option<String>,
    /// Reverse proxies whose `X-Forwarded-For` header is believed, as
    /// addresses or CIDR networks. Behind a proxy on the same host this is
    /// `["127.0.0.1", "::1"]`. Empty means the header is never read, which
    /// is right when clients connect directly and wrong behind a proxy:
    /// every client then shares the proxy's address and its limits.
    #[serde(default)]
    pub trusted_proxies: Vec<crate::client_addr::TrustedProxy>,
    /// Who to contact about this server (spec v1.10), served at
    /// `/.well-known/matrix/support`. Absent means the endpoint answers
    /// 404, which is what the spec says an unconfigured server does.
    #[serde(default)]
    pub support: Option<SupportConfig>,
}

/// `/.well-known/matrix/support`: the people and the page behind a server.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportConfig {
    #[serde(default)]
    pub contacts: Vec<SupportContact>,
    #[serde(default)]
    pub support_page: Option<String>,
}

/// One support contact: a role, and a Matrix ID or an email or both.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportContact {
    #[serde(default)]
    pub matrix_id: Option<String>,
    #[serde(default)]
    pub email_address: Option<String>,
    /// `m.role.admin`, `m.role.security`, or a namespaced role of your own.
    pub role: String,
}

/// Whether the rate limiter is in force.
///
/// On by default, because a server exposed to the internet without it is a
/// brute-force target (#66). Off is for the two contexts where the limiter is
/// measuring the harness rather than the server: Complement, which registers
/// users far faster than any human, and the API benchmark, whose whole job is
/// to issue requests as fast as the server will take them. Both would
/// otherwise report our own rate limit as the server's latency.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How many `MatrixRTC` rings (MSC4075 `m.rtc.notification`) one
    /// account may send per minute, across all its rooms.
    ///
    /// A ring is the one event a sender can make every phone in a room
    /// sound at once, at high priority and past do-not-disturb, which is
    /// why it has a budget of its own rather than sharing whatever ordinary
    /// sends get (#39). Ten a minute is a person redialling; a script
    /// making a room ring continuously is what the budget is for. Off when
    /// `enabled` is off, like every other rate here.
    #[serde(default = "default_rings_per_minute")]
    pub rings_per_minute: u32,
    /// Room events one account may send (#741): `PUT /send`, `PUT /state`
    /// and `PUT /redact`, ring or not. Synapse's `rc_message`, and its
    /// default, so a client tuned against Synapse backs off here the same.
    #[serde(default = "default_messages")]
    pub messages: Rate,
    /// Joins and knocks on a room this server is already in.
    #[serde(default = "default_joins_local")]
    pub joins_local: Rate,
    /// Joins and knocks that go over federation: each is a `make_join`
    /// and `send_join` handshake and a copy of the room's state to check,
    /// so it is the most expensive request an account can make and has
    /// the tightest budget (Synapse's `rc_joins.remote`).
    #[serde(default = "default_joins_remote")]
    pub joins_remote: Rate,
    /// Invites one account may send, whoever they are to.
    #[serde(default = "default_invites_per_issuer")]
    pub invites_per_issuer: Rate,
    /// Invites one user here may receive, whoever sends them and from
    /// whichever server: the budget that stops a set of accounts taking
    /// turns to spam one person, which the per-issuer budget cannot see.
    #[serde(default = "default_invites_per_target")]
    pub invites_per_target: Rate,
    /// `POST /createRoom`: a room is a durable log and a set of state
    /// events nobody can delete.
    #[serde(default = "default_room_creation")]
    pub room_creation: Rate,
    /// New media IDs one account may mint: `POST /upload` and
    /// `POST /media/v1/create`. Filling a reserved ID is the second half
    /// of a create and is not counted again.
    #[serde(default = "default_media_uploads")]
    pub media_uploads: Rate,
    /// `GET /preview_url` (#833): each new URL costs the server up to two
    /// outbound fetches and a stored row. A cached answer is not exempt:
    /// the budget bounds how fast one account can ask, which is the only
    /// thing it can see before the fetch.
    #[serde(default = "default_url_previews")]
    pub url_previews: Rate,
    /// Authenticated downloads and thumbnails of another server's media
    /// that this server has not cached yet (#833). Each spends one request
    /// from the asking account's budget before the fetch; media already
    /// cached is free to read.
    #[serde(default = "default_remote_media")]
    pub remote_media: Rate,
    /// Reports one account may file: `POST …/report` for a room, a user
    /// or an event. Each is a durable row and a piece of operator work,
    /// so the rate is a person's, not a client's.
    #[serde(default = "default_reports")]
    pub reports: Rate,
    /// Requests from one source address that start a federation key
    /// fetch (#943). A name that fails cheaply (NXDOMAIN, connection
    /// refused) takes a negative-cache entry, and the key routes take no
    /// credentials, so without this one address can fill that cache. A
    /// request answered from the key cache or the negative cache is free;
    /// only a fetch that goes out spends one. Over the budget the caller
    /// gets 429 with `retry_after_ms`.
    #[serde(default = "default_key_fetches")]
    pub key_fetches: Rate,
}

/// A per-user write budget: `burst` requests at once, refilled at
/// `per_second`.
///
/// Burst and rate rather than "N per window", because these are the
/// ordinary writes of an ordinary account: a person pasting five messages
/// is a burst, a script is a sustained rate, and a budget has to tell the
/// two apart. It is also Synapse's shape (`per_second`, `burst_count`), so
/// an operator's existing numbers carry over.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    pub per_second: f64,
    pub burst: u32,
}

impl Rate {
    #[must_use]
    pub const fn new(per_second: f64, burst: u32) -> Self {
        Self { per_second, burst }
    }

    /// Time to earn back one request. Saturates rather than panics for a
    /// rate too small to represent; config validation refuses those, so
    /// this only matters to a `Rate` built in code.
    #[must_use]
    pub fn interval(&self) -> std::time::Duration {
        std::time::Duration::try_from_secs_f64(1.0 / self.per_second)
            .unwrap_or(std::time::Duration::MAX)
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rings_per_minute: default_rings_per_minute(),
            messages: default_messages(),
            joins_local: default_joins_local(),
            joins_remote: default_joins_remote(),
            invites_per_issuer: default_invites_per_issuer(),
            invites_per_target: default_invites_per_target(),
            room_creation: default_room_creation(),
            media_uploads: default_media_uploads(),
            url_previews: default_url_previews(),
            remote_media: default_remote_media(),
            reports: default_reports(),
            key_fetches: default_key_fetches(),
        }
    }
}

const fn default_rings_per_minute() -> u32 {
    10
}

// Synapse 1.164's defaults, every one: `rc_message`, `rc_joins.local`,
// `rc_joins.remote`, `rc_invites.per_issuer`, `rc_invites.per_user`,
// `rc_room_creation`, `rc_media_create`. Inventing different numbers would
// make a migration from Synapse a silent change in what clients may do.
const fn default_messages() -> Rate {
    Rate::new(0.2, 10)
}

const fn default_joins_local() -> Rate {
    Rate::new(0.1, 10)
}

const fn default_joins_remote() -> Rate {
    Rate::new(0.01, 10)
}

const fn default_invites_per_issuer() -> Rate {
    Rate::new(0.3, 10)
}

const fn default_invites_per_target() -> Rate {
    Rate::new(0.003, 5)
}

const fn default_room_creation() -> Rate {
    Rate::new(0.016, 10)
}

const fn default_media_uploads() -> Rate {
    Rate::new(10.0, 50)
}

// No Synapse default to follow: Synapse has no per-user preview limit. A page
// with a few links in view is a burst; a script walking URLs is a rate.
const fn default_url_previews() -> Rate {
    Rate::new(0.5, 20)
}

// A client opening a room with many remote avatars and images is a burst.
const fn default_remote_media() -> Rate {
    Rate::new(2.0, 100)
}

// A person reports a handful of things and stops; a script reporting in
// a loop is making operator work, not using the feature.
const fn default_reports() -> Rate {
    Rate::new(0.1, 10)
}

// A peer meets a handful of new servers a minute at most; a script naming
// made-up servers is what the budget is for.
const fn default_key_fetches() -> Rate {
    Rate::new(0.5, 30)
}

const fn default_true() -> bool {
    true
}

/// Federation transport.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationConfig {
    /// Federate at all. Off makes this server an island: every outbound
    /// federation request (transactions, key fetches, joins, queries,
    /// media) is refused in-process before a name is resolved or a socket
    /// is opened, the outbox is not drained, the federation listener does
    /// not start, and `/_matrix/federation/*` and `/_matrix/key/*` answer
    /// `404 M_UNRECOGNIZED`.
    ///
    /// For a dark copy of a live server -- a migration rehearsal that runs
    /// with the production `server_name` and signing key -- which must
    /// never speak for that server to the rest of the federation.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Fetch peer keys and send requests over plain http instead of https.
    ///
    /// For test rigs whose "servers" are loopback stubs. A production
    /// deployment with this on has disabled federation authentication in
    /// all but name: anyone on the network path can answer the key fetch.
    #[serde(default)]
    pub insecure_http: bool,
    /// CIDR ranges a federation fetch may reach even though they are not
    /// routable, e.g. `["127.0.0.0/8"]` for a test rig whose peers are
    /// loopback stubs.
    ///
    /// Every key fetch and every outbound transaction connects to a host a
    /// stranger named -- an `X-Matrix` origin, a room's membership -- so a
    /// server name that resolves inward (loopback, RFC 1918, link-local,
    /// the metadata service) is refused by resolved address, always, unless
    /// its range is listed here (#288). Same judgement, same shape as
    /// `[previews] allow_private`.
    #[serde(default)]
    pub allow_internal: Vec<String>,
    /// Base retry delay for outbound delivery, milliseconds. Doubles per
    /// consecutive failure per destination, capped at 64×; once a
    /// destination has failed for 600× this (ten minutes at the default),
    /// each wait is as long as the outage so far, up to a day, and the
    /// destination is caught up rather than sent its backlog. A peer with a
    /// `max_backoff_ms` of its own below keeps doubling to that cap
    /// instead. Tests shrink it; operators should not need to touch it.
    #[serde(default = "default_retry_base_ms")]
    pub retry_base_ms: u64,
    /// Peers reached by configuration rather than by resolving their name,
    /// keyed by server name.
    ///
    /// A federation peer is normally found by its name: the name is the
    /// host, and delegation is not resolved. A peer whose name is not a
    /// hostname at all -- a mesh homeserver named by its node key, a
    /// venue gateway on a LAN with no DNS -- is listed here with the URL
    /// its requests go to (docs/mesh-federation.md). The URL's host is
    /// vetted like any other: a literal inside address needs
    /// `allow_internal`.
    #[serde(default)]
    pub peers: std::collections::BTreeMap<String, PeerConfig>,
    /// Where the federation TLS listener binds, e.g. `0.0.0.0:8448`. Unset
    /// means no federation listener: a deployment behind a reverse proxy
    /// terminates TLS there and serves federation on the main bind.
    #[serde(default)]
    pub bind: Option<String>,
    /// PEM certificate chain for the federation listener. Required with
    /// `bind`: federation peers speak https to port 8448 and a listener
    /// that cannot prove its name is unreachable in practice.
    #[serde(default)]
    pub tls_cert: Option<std::path::PathBuf>,
    /// PEM private key for `tls_cert`.
    #[serde(default)]
    pub tls_key: Option<std::path::PathBuf>,
    /// Fill recorded federation gaps in the background (SPEC §6.5): the
    /// history between this server's old head and an event it accepted
    /// across a gap is fetched with `/backfill`, verified and stored so
    /// `/messages` and `/context` serve it. Off leaves the gaps recorded, and
    /// leaves PDUs refused for missing dependencies unretried.
    #[serde(default = "default_true")]
    pub gap_backfill: bool,
    /// Events asked for per `/backfill` request, and so the most one chunk
    /// stores. One `/state_ids` round trip is made per chunk.
    #[serde(default = "default_gap_backfill_chunk")]
    pub gap_backfill_chunk: usize,
    /// Pause between two backfill chunks, milliseconds. What keeps a
    /// 10k-event gap filling over minutes instead of competing with
    /// request handling for the store and the peer's patience.
    #[serde(default = "default_gap_backfill_interval_ms")]
    pub gap_backfill_interval_ms: u64,
    /// How often an idle backfill loop looks for gaps, milliseconds. A
    /// client paging into a gap wakes it at once.
    #[serde(default = "default_gap_backfill_idle_ms")]
    pub gap_backfill_idle_ms: u64,
    /// Base delay before a gap whose last chunk failed is tried again,
    /// milliseconds. Doubles per consecutive failure, up to an hour.
    #[serde(default = "default_gap_backfill_retry_ms")]
    pub gap_backfill_retry_ms: u64,
    /// Events one gap may backfill before it is left truncated. Bounds
    /// what a gap whose history never meets ours can make this server
    /// fetch and store.
    #[serde(default = "default_gap_backfill_max_events")]
    pub gap_backfill_max_events: usize,
    /// Gap acceptances one room may make per window
    /// (`gap_acceptance_window_secs`). A gap acceptance can fetch up to
    /// 20k state and auth events, so this caps what one room's PDUs can
    /// make this server fetch.
    #[serde(default = "default_gap_acceptances_per_room")]
    pub gap_acceptances_per_room: usize,
    /// Gap acceptances one origin may trigger per window, across rooms.
    #[serde(default = "default_gap_acceptances_per_origin")]
    pub gap_acceptances_per_origin: usize,
    /// The window both gap acceptance caps count over, seconds.
    #[serde(default = "default_gap_acceptance_window_secs")]
    pub gap_acceptance_window_secs: u64,
    /// How long a dependency that failed verification is not fetched
    /// again, seconds (#725). In that time a pushed PDU that names it is
    /// refused at once, without the recovery and gap acceptance that
    /// failed for it last time, and a peer's body for it that failed is
    /// not fetched from that peer again. A sender does not send a
    /// PDU again after a 200, so this server keeps the refused PDU and
    /// judges it again after this expires. `0`
    /// turns it off; at most a day.
    #[serde(default = "default_dependency_failure_ttl_secs")]
    pub dependency_failure_ttl_secs: u64,
    /// Notary servers asked for a peer's keys when the peer itself cannot
    /// answer: it is down, gone, or no longer publishes the key an old
    /// event was signed with. Each entry is a server name, or a table
    /// `{ server_name = "...", verify_keys = { "ed25519:id" = "base64" } }`
    /// pinning the keys the notary must sign its answers with.
    ///
    /// Unset means `["matrix.org"]`, Synapse's default -- except with
    /// `insecure_http`, where it means none: a test rig has no business
    /// asking a public notary, and could only ask it over plain http.
    /// `[]` turns the fallback off.
    ///
    /// **Trust:** a notary is trusted to say what keys another server had.
    /// Every document it returns must still carry that server's own
    /// signature made with a key inside the document, so a notary alone
    /// cannot mint a key for a server -- but a notary colluding with
    /// whoever holds a server's (old or stolen) key can make events signed
    /// with it verify here after the server itself stopped publishing it.
    /// Without `verify_keys`, the notary's own keys are fetched from it
    /// directly over TLS, as Synapse does when its warning is suppressed.
    #[serde(default)]
    pub trusted_key_servers: Option<Vec<TrustedKeyServer>>,
    /// MSC3995 hub mode (`[federation.hub]`, #22, SPEC section 12).
    ///
    /// Parsed by every build so one config file serves both, but only a
    /// build with the `hub-mode` cargo feature can act on it: anywhere else
    /// `enabled = true` is a startup error rather than a silent no-op.
    #[serde(default)]
    pub hub: HubConfig,
    /// Server names this server federates with, as `*`/`?` globs like a
    /// room's `m.room.server_acl`. Empty means every server not in `deny`.
    /// Set, it is a closed federation: any other server is refused in both
    /// directions -- inbound after its signature verifies, outbound before
    /// a name is resolved. Changes need a restart.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Server names refused in every room, in both directions, whatever
    /// `allow` says. Same globs as `allow`. Changes need a restart.
    #[serde(default)]
    pub deny: Vec<String>,
}

/// `[federation.hub]`: Spindle's MSC3995 hub mode, between Spindle peers.
///
/// Off by default. With it off -- or in a build without the `hub-mode`
/// feature -- the server mounts no hub route, sends no hub EDU, and treats
/// an `org.spindle.msc3995.hub` event as the ordinary state event it is to every other
/// server.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubConfig {
    /// Speak hub mode: advertise it, sequence submissions for rooms this
    /// server hubs, and submit this server's events to a room's hub.
    #[serde(default)]
    pub enabled: bool,
    /// How long a submission to a remote hub may take before this server
    /// stops waiting and sends the event the ordinary way, milliseconds.
    #[serde(default = "default_hub_submit_timeout_ms")]
    pub submit_timeout_ms: u64,
    /// Submissions per event before falling back to an ordinary send, when
    /// the hub keeps answering that this server's view of the head is stale.
    #[serde(default = "default_hub_submit_attempts")]
    pub submit_attempts: u32,
    /// How long a peer's answer to the capability probe is believed,
    /// milliseconds. A probe that fails to get an answer is not cached.
    #[serde(default = "default_hub_capability_ttl_ms")]
    pub capability_ttl_ms: u64,
    /// How long a room's hub must have been unreachable before this server,
    /// if it is the room's first listed backup, claims the next epoch
    /// (SPEC section 13.2), milliseconds.
    #[serde(default = "default_hub_failover_after_ms")]
    pub failover_after_ms: u64,
    /// As hub: sign a checkpoint -- position, chain value and state root --
    /// every this many entries (SPEC section 13.3).
    #[serde(default = "default_hub_checkpoint_interval")]
    pub checkpoint_interval: u64,
}

const fn default_hub_failover_after_ms() -> u64 {
    60_000
}

const fn default_hub_checkpoint_interval() -> u64 {
    1_000
}

const fn default_hub_submit_timeout_ms() -> u64 {
    5_000
}

const fn default_hub_submit_attempts() -> u32 {
    3
}

const fn default_hub_capability_ttl_ms() -> u64 {
    300_000
}

impl HubConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        // A build without the feature cannot honour the switch, and an
        // operator who turned it on expects hub behaviour: refuse to start
        // rather than run as an ordinary server that looks configured.
        #[cfg(not(feature = "hub-mode"))]
        if self.enabled {
            return Err(ConfigError::Invalid {
                field: "federation.hub.enabled",
                message: "this build has no MSC3995 hub mode; rebuild with the `hub-mode` \
                          cargo feature or remove [federation.hub]"
                    .to_owned(),
            });
        }
        if self.submit_attempts == 0 {
            return Err(ConfigError::Invalid {
                field: "federation.hub.submit_attempts",
                message: "must be at least 1".to_owned(),
            });
        }
        if self.checkpoint_interval == 0 {
            return Err(ConfigError::Invalid {
                field: "federation.hub.checkpoint_interval",
                message: "must be at least 1".to_owned(),
            });
        }
        Ok(())
    }
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            submit_timeout_ms: default_hub_submit_timeout_ms(),
            submit_attempts: default_hub_submit_attempts(),
            capability_ttl_ms: default_hub_capability_ttl_ms(),
            failover_after_ms: default_hub_failover_after_ms(),
            checkpoint_interval: default_hub_checkpoint_interval(),
        }
    }
}

/// One notary in `[federation] trusted_key_servers`: a bare server name,
/// or a name with the keys its answers must be signed with.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum TrustedKeyServer {
    Name(String),
    Pinned {
        server_name: String,
        /// Key ID (`ed25519:...`) to unpadded base64 public key. At least
        /// one of the notary's signatures must be by one of these.
        #[serde(default)]
        verify_keys: Option<std::collections::BTreeMap<String, String>>,
    },
}

impl TrustedKeyServer {
    /// The notary's server name.
    #[must_use]
    pub fn server_name(&self) -> &str {
        match self {
            Self::Name(name)
            | Self::Pinned {
                server_name: name, ..
            } => name,
        }
    }

    /// The pinned keys, if any were configured.
    #[must_use]
    pub fn verify_keys(&self) -> Option<&std::collections::BTreeMap<String, String>> {
        match self {
            Self::Name(_) => None,
            Self::Pinned { verify_keys, .. } => verify_keys.as_ref(),
        }
    }
}

/// The notary used when `trusted_key_servers` is not set: Synapse's.
pub const DEFAULT_TRUSTED_KEY_SERVER: &str = "matrix.org";

impl FederationConfig {
    /// The notaries in effect: the configured list, or the default one
    /// (none on an `insecure_http` test rig).
    #[must_use]
    pub fn trusted_key_servers(&self) -> Vec<TrustedKeyServer> {
        match &self.trusted_key_servers {
            Some(servers) => servers.clone(),
            None if self.insecure_http => Vec::new(),
            None => vec![TrustedKeyServer::Name(
                DEFAULT_TRUSTED_KEY_SERVER.to_owned(),
            )],
        }
    }
}

fn default_retry_base_ms() -> u64 {
    1000
}

const fn default_gap_backfill_chunk() -> usize {
    100
}

const fn default_gap_backfill_interval_ms() -> u64 {
    1000
}

const fn default_gap_backfill_idle_ms() -> u64 {
    30_000
}

const fn default_gap_backfill_retry_ms() -> u64 {
    30_000
}

const fn default_gap_backfill_max_events() -> usize {
    100_000
}

const fn default_gap_acceptances_per_room() -> usize {
    10
}

const fn default_gap_acceptances_per_origin() -> usize {
    30
}

const fn default_gap_acceptance_window_secs() -> u64 {
    600
}

const fn default_dependency_failure_ttl_secs() -> u64 {
    300
}

impl Default for FederationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            insecure_http: false,
            allow_internal: Vec::new(),
            retry_base_ms: default_retry_base_ms(),
            peers: std::collections::BTreeMap::new(),
            bind: None,
            tls_cert: None,
            tls_key: None,
            gap_backfill: true,
            gap_backfill_chunk: default_gap_backfill_chunk(),
            gap_backfill_interval_ms: default_gap_backfill_interval_ms(),
            gap_backfill_idle_ms: default_gap_backfill_idle_ms(),
            gap_backfill_retry_ms: default_gap_backfill_retry_ms(),
            gap_backfill_max_events: default_gap_backfill_max_events(),
            gap_acceptances_per_room: default_gap_acceptances_per_room(),
            gap_acceptances_per_origin: default_gap_acceptances_per_origin(),
            gap_acceptance_window_secs: default_gap_acceptance_window_secs(),
            dependency_failure_ttl_secs: default_dependency_failure_ttl_secs(),
            trusted_key_servers: None,
            hub: HubConfig::default(),
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }
}

/// One entry of `[federation] peers`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Where requests to this peer go: scheme, host and port, no path,
    /// e.g. `http://10.20.0.5:8008`. `http` is allowed here without
    /// `insecure_http`, since the operator is naming one host they run
    /// rather than turning authentication off for every peer.
    pub url: String,
    /// The longest this server waits between delivery attempts while the
    /// peer is unreachable, milliseconds. Unset means the ordinary
    /// schedule: at most 64× `retry_base_ms`, about a minute, for the first
    /// ten minutes of an outage, then as long as the outage so far, up to
    /// a day, with the peer's queue cut to each room's newest events. A
    /// peer that is expected to be dark for hours -- a phone, a gateway on
    /// a venue uplink -- is given hours here, so that its queue waits at
    /// the cost of one connection attempt per period. Nothing queued for
    /// such a peer is dropped; its rows leave the outbox only when it
    /// acknowledges them.
    #[serde(default)]
    pub max_backoff_ms: Option<u64>,
}

/// URL preview fetching.
///
/// The preview endpoint makes the server fetch attacker-chosen URLs, which
/// is the textbook server-side request forgery vector: "preview this" must
/// never become a way to read the metadata service, the loopback admin
/// port, or anything else on the inside of the network the server sits in.
/// Private, loopback, link-local and otherwise non-global ranges are
/// therefore refused *by resolved address*, always. `allow_private` opens
/// named CIDR ranges back up — it exists for tests, which serve their
/// fixtures on 127.0.0.1, and for the rare deployment that genuinely wants
/// previews of an internal wiki and says so explicitly, range by range.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// CIDR ranges exempted from the private-address refusal, e.g.
    /// `["127.0.0.0/8"]`.
    #[serde(default)]
    pub allow_private: Vec<String>,
}

impl Default for PreviewConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_private: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default = "default_data_dir")]
    pub path: PathBuf,
    /// When present, media blobs live in this bucket instead of on disk.
    /// The metadata store stays local either way — it is the index, and an
    /// index a network hop away would put a round trip in front of every
    /// media request before a byte moves.
    #[serde(default)]
    pub s3: Option<S3Config>,
    /// How many rooms the server loads at once in the background after it
    /// starts, so the first requests after a restart do not each pay for a
    /// cold load (#614). `0` turns the warm-up off. Kept low on purpose:
    /// the warm-up competes for the same cores as the traffic it is
    /// warming for, and two is enough to keep one giant room from holding
    /// up every other.
    #[serde(default = "default_warm_concurrency")]
    pub warm_concurrency: usize,
    /// How many rooms may be open in memory at once. Past it, the rooms
    /// untouched for longest are dropped and load again from the store when
    /// something asks for them. A room in use, mid-load or mid-resync is
    /// never dropped, so the count can run over while those are busy. `0`
    /// means no limit.
    #[serde(default = "default_max_resident_rooms")]
    pub max_resident_rooms: usize,
    /// How many of a room's newest entries its log keeps in memory
    /// (#816). Older entries are read back from the store on demand, so
    /// this bounds a room's resident index without bounding what the
    /// room can answer. The count is in entries, not bytes: an entry is
    /// an index row and its parents, a roughly uniform size, where a
    /// byte budget would make the window's depth depend on how large
    /// each room's events happen to be. `0` keeps the whole log
    /// resident, the behaviour before the window existed.
    #[serde(default = "default_log_tail_window")]
    pub log_tail_window: usize,
    /// The most bytes of store blocks kept in memory. A store of several
    /// gigabytes has index blocks of megabytes each, and one that is not
    /// in this cache is read and checksummed again for every row looked
    /// up through it. `0`, the default, sizes it from the memory this
    /// process may use: see [`spindle_store::cache_size::automatic`].
    #[serde(default)]
    pub block_cache_bytes: u64,
    /// How hard a commit is made durable before it is acknowledged.
    /// `group` (the default) shares one fsync between concurrent commits.
    /// See [`DurabilityMode`] for what each mode does to security writes.
    #[serde(default)]
    pub durability: DurabilityMode,
    /// Under `relaxed`, how often the journal is fsynced in the background,
    /// in milliseconds. A crash loses at most about this much. Ignored in
    /// the other modes. Must be above zero.
    #[serde(default = "default_relaxed_sync_interval_ms")]
    pub relaxed_sync_interval_ms: u64,
    /// How long the store may refuse writes before the server exits
    /// non-zero, in seconds (#892). After a full disk the engine refuses
    /// every write until it is reopened, so a restart is the only way
    /// back; this lets the supervisor do it. `0` never exits.
    #[serde(default = "default_exit_on_write_refused_secs")]
    pub exit_on_write_refused_secs: u64,
    /// Free bytes on the disk holding `[storage] path` below which the
    /// store's disk-pressure guard warns (#891). The server logs the
    /// pressure as it changes; writes continue. `0` turns the warning
    /// off. The guard is the early line in front of the full disk of
    /// #21's drill: it acts while there is still room to act in.
    #[serde(default = "default_disk_warn_free_bytes")]
    pub disk_warn_free_bytes: u64,
    /// Free bytes on the disk holding `[storage] path` below which the
    /// store refuses a write before it reaches the journal (#891), with
    /// an error that names the space it found. Reads are never refused,
    /// and writes resume on their own once space is freed: unlike the
    /// engine's refusal after a failed write, nothing here latches, so
    /// no restart is owed. `0` turns the refusal off. Must not exceed
    /// `disk_warn_free_bytes` unless that is `0`: a floor above the
    /// warning would refuse writes the operator was never warned about.
    #[serde(default = "default_disk_refuse_free_bytes")]
    pub disk_refuse_free_bytes: u64,
    /// Where `POST /_spindle/admin/v1/backup` writes backups (#813). Unset
    /// turns the endpoint off: it answers with an error and writes nothing.
    /// The endpoint takes no path from the request, so an admin token cannot
    /// make the server write anywhere else.
    #[serde(default)]
    pub backup_dir: Option<PathBuf>,
}

/// `[storage] durability`: SPEC §8.3's three modes.
///
/// Security writes (tokens, accounts, devices, one-time keys, the signing
/// key) ask the store for `group` at least. `strict` raises them to
/// `strict`. `relaxed` leaves them at `group`: only room commits relax.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum DurabilityMode {
    /// fsync data and metadata before every acknowledgement.
    Strict,
    /// One fsync shared by concurrent commits, before they are acknowledged.
    #[default]
    Group,
    /// Room commits wait for the OS page cache only; a timer fsyncs them.
    Relaxed,
}

impl From<DurabilityMode> for spindle_store::Durability {
    fn from(mode: DurabilityMode) -> Self {
        match mode {
            DurabilityMode::Strict => Self::Strict,
            DurabilityMode::Group => Self::Group,
            DurabilityMode::Relaxed => Self::Relaxed,
        }
    }
}

/// The smallest cache an operator may ask for: below it the likely mistake
/// is a number of mebibytes where bytes were meant.
const MIN_BLOCK_CACHE_BYTES: u64 = 1024 * 1024;

impl StorageConfig {
    /// The block cache the server opens its store with: what the operator
    /// chose, or the automatic size.
    #[must_use]
    pub fn cache_bytes(&self) -> u64 {
        match self.block_cache_bytes {
            0 => spindle_store::cache_size::automatic(),
            chosen => chosen,
        }
    }
}

fn default_relaxed_sync_interval_ms() -> u64 {
    1000
}

fn default_exit_on_write_refused_secs() -> u64 {
    60
}

fn default_disk_warn_free_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}

fn default_disk_refuse_free_bytes() -> u64 {
    2 * 1024 * 1024 * 1024
}

fn default_max_resident_rooms() -> usize {
    4096
}

fn default_log_tail_window() -> usize {
    spindle_core::DEFAULT_INDEX_WINDOW
}

fn default_warm_concurrency() -> usize {
    2
}

/// Media upload limits, advertised to clients and enforced on both upload paths.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaConfig {
    /// Largest accepted upload, in bytes. Set this to the source server's cap
    /// when migrating so existing clients retain their upload allowance.
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: usize,
    /// Total bytes one account's uploads may hold (#741). Absent, which is
    /// the default, there is no quota: the per-upload cap and the upload
    /// rate bound how fast an account can fill the disk, not how far.
    ///
    /// Counted from the media records themselves, so it covers what was
    /// uploaded before the quota was set, and deleting media gives the
    /// bytes back. Appservice users and server admins are exempt, as from
    /// the write rates: a bridge mirrors other networks' media by design.
    #[serde(default)]
    pub max_bytes_per_user: Option<u64>,
    /// Most pixels (width times height) a source image may declare and still
    /// be thumbnailed. A small, highly compressible file can declare a huge
    /// canvas, and decoding it costs memory and CPU out of proportion to its
    /// size, so the header is read first and an image over this is refused
    /// with 413 `M_TOO_LARGE` before any pixel is decoded.
    #[serde(default = "default_max_thumbnail_pixels")]
    pub max_thumbnail_pixels: u64,
    /// Days to keep media cached from other servers (#828). Absent, which
    /// is the default, the cache is kept until an admin purges it with
    /// `POST /_synapse/admin/v1/purge_media_cache`. Quarantined items and
    /// this server's own uploads are never removed by it. A removed item
    /// is fetched again if a client asks for it.
    #[serde(default)]
    pub remote_retention_days: Option<u32>,
    /// Total bytes the URL preview cache may hold (#833): the stored
    /// previews and the images re-hosted for them. Past it the oldest
    /// previews are removed, rows and image bytes together. Separate from
    /// `max_bytes_per_user`: a preview is the server's own copy, not an
    /// account's upload, so it is never charged to the asking account.
    #[serde(default = "default_preview_cache_max_bytes")]
    pub preview_cache_max_bytes: u64,
    /// Total bytes of other servers' media this server may cache (#833).
    /// Past it the oldest cached items are removed, record and bytes. It
    /// does not touch this server's own uploads. Age-based purging, where
    /// configured, runs beside this and does not replace it.
    #[serde(default = "default_remote_cache_max_bytes")]
    pub remote_cache_max_bytes: u64,
}

fn default_max_thumbnail_pixels() -> u64 {
    crate::media::DEFAULT_MAX_THUMBNAIL_PIXELS
}

/// Room for one preview's largest image and its row.
const MIN_PREVIEW_CACHE_BYTES: u64 = 16 * 1024 * 1024;

const fn default_preview_cache_max_bytes() -> u64 {
    256 * 1024 * 1024
}

const fn default_remote_cache_max_bytes() -> u64 {
    2 * 1024 * 1024 * 1024
}

fn default_max_upload_bytes() -> usize {
    crate::media::MAX_UPLOAD
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            max_upload_bytes: default_max_upload_bytes(),
            max_bytes_per_user: None,
            max_thumbnail_pixels: default_max_thumbnail_pixels(),
            remote_retention_days: None,
            preview_cache_max_bytes: default_preview_cache_max_bytes(),
            remote_cache_max_bytes: default_remote_cache_max_bytes(),
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: default_data_dir(),
            s3: None,
            warm_concurrency: default_warm_concurrency(),
            max_resident_rooms: default_max_resident_rooms(),
            log_tail_window: default_log_tail_window(),
            block_cache_bytes: 0,
            durability: DurabilityMode::default(),
            relaxed_sync_interval_ms: default_relaxed_sync_interval_ms(),
            exit_on_write_refused_secs: default_exit_on_write_refused_secs(),
            disk_warn_free_bytes: default_disk_warn_free_bytes(),
            disk_refuse_free_bytes: default_disk_refuse_free_bytes(),
            backup_dir: None,
        }
    }
}

/// An S3-compatible object store for media blobs.
///
/// `endpoint` is explicit rather than derived from a region, because the
/// point of speaking the S3 protocol is that `MinIO`, Garage and friends
/// speak it too, and only AWS's endpoints are derivable.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    #[serde(default = "default_region")]
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

fn default_region() -> String {
    "us-east-1".to_owned()
}

/// The log filter when `[logging] filter` is absent (#726): `info`, except
/// for the vendored ruma-state-res.
///
/// That crate logs two `INFO` lines for every event it authorizes, and more
/// for every resolution, with no room in them. At plain `info` they were all
/// a lightly used server logged, and they buried the warnings an operator
/// acts on. At `warn` its real faults, such as a missing auth event, still
/// show. An operator who wants the lines back names the target, e.g.
/// `info,ruma_state_res=info`.
pub const DEFAULT_LOG_FILTER: &str = "info,ruma_state_res=warn";

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// `tracing-subscriber` filter directive, e.g. `spindle=debug,warn`.
    /// Absent means [`DEFAULT_LOG_FILTER`].
    #[serde(default)]
    pub filter: Option<String>,
    /// Where spans go, beside the log. Absent means nowhere, which is the
    /// default and the only shape `docs/telemetry-guidelines.md` allows
    /// without an operator's say-so: no exporter is wired unless named.
    #[serde(default)]
    pub traces: Option<TraceExporter>,
}

impl LoggingConfig {
    /// The filter directive the log is built with.
    #[must_use]
    pub fn filter_directive(&self) -> &str {
        self.filter.as_deref().unwrap_or(DEFAULT_LOG_FILTER)
    }
}

/// A span exporter an operator may switch on.
///
/// One variant, and an enum rather than a bool so the next exporter is a
/// variant and not a second flag. The destination is deliberately not a
/// setting here: OTLP's own `OTEL_EXPORTER_OTLP_ENDPOINT` (and its
/// `_HEADERS`, `_TIMEOUT` siblings) are read by the SDK, so a collector
/// address never lives in this file and the same config runs against any
/// backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceExporter {
    /// OpenTelemetry protocol over HTTP with protobuf bodies, to the
    /// endpoint the standard environment names (`http://localhost:4318`
    /// when it names none).
    Otlp,
}

fn default_bind() -> String {
    "127.0.0.1:8008".to_owned()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}

/// Whether a `bind` value names a loopback address. `bind` is validated
/// as `address:port`, so a parse failure is not reachable; if one ever
/// happened, the address counts as not loopback, which is the safe side
/// of both questions this answers (it requires a token, and it warns).
fn bind_is_loopback(bind: &str) -> bool {
    bind.parse::<std::net::SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback())
}

impl Config {
    /// Whether anyone who can reach the listener may create an account:
    /// registration needs no token and the bind address is not loopback.
    /// The server warns at start-up when this holds. After the resolution
    /// in `parse`, only an operator who set `require_token = false` on a
    /// public bind can hold it: the warning is for a choice, not a default.
    #[must_use]
    pub fn open_registration_exposed(&self) -> bool {
        self.registration.is_open() && !bind_is_loopback(&self.server.bind)
    }

    /// Fill in `[registration] require_token` when the operator left it
    /// out (#829, decision (a)): a bind that is not loopback requires a
    /// token. Without this, the three-line quick-start configuration on
    /// a public address is an open server, and the start-up warning was
    /// the only thing between it and the network.
    fn resolve_require_token(&mut self) {
        if self.registration.require_token.is_none() {
            self.registration.require_token = Some(!bind_is_loopback(&self.server.bind));
        }
    }

    /// Parse and validate configuration from TOML text.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the document does not parse, a field is
    /// unusable, or a secret file it names (`rtc.livekit.secret_file`)
    /// cannot be read.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut config: Self = toml::from_str(text).map_err(|error| ConfigError::Syntax {
            message: error.to_string(),
        })?;
        config.resolve_require_token();
        if let Some(livekit) = &mut config.rtc.livekit {
            livekit.read_secret_file()?;
        }
        config.validate()?;
        config.validate_media()?;
        config.federation.hub.validate()?;
        if let Some(delegated) = &config.auth.delegated {
            delegated.validate()?;
        }
        Ok(config)
    }

    /// Read and validate configuration from a file.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the file cannot be read, does not parse, or
    /// has an unusable field.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|error| ConfigError::Unreadable {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
        Self::parse(&text)
    }

    /// The MSC4140 caps: each must be positive, for the reason given where
    /// they are checked.
    fn validate_delayed_events(&self) -> Result<(), ConfigError> {
        if self.delayed_events.max_delay_ms == 0 {
            return Err(ConfigError::Invalid {
                field: "delayed_events.max_delay_ms",
                message: "must be greater than zero; a zero cap refuses every delayed event"
                    .to_owned(),
            });
        }
        if self.delayed_events.max_per_room == 0 {
            return Err(ConfigError::Invalid {
                field: "delayed_events.max_per_room",
                message: "must be greater than zero; a zero cap refuses every delayed event"
                    .to_owned(),
            });
        }
        if self.delayed_events.max_per_user == 0 {
            return Err(ConfigError::Invalid {
                field: "delayed_events.max_per_user",
                message: "must be greater than zero; a zero cap refuses every delayed event"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// `[federation]`: no listener on a server told not to federate, each
    /// peer URL is a scheme, host and port, and a patience cap is never
    /// shorter than the base it caps.
    fn validate_peers(&self) -> Result<(), ConfigError> {
        // A federation listener with `enabled = false` is a contradiction;
        // refusing it is safer than guessing which was meant.
        if !self.federation.enabled && self.federation.bind.is_some() {
            return Err(ConfigError::Invalid {
                field: "federation.bind",
                message: "must be unset while federation.enabled = false".to_owned(),
            });
        }
        for notary in self.federation.trusted_key_servers() {
            let name = notary.server_name();
            if ruma::OwnedServerName::try_from(name).is_err() || name == self.server.name {
                return Err(ConfigError::Invalid {
                    field: "federation.trusted_key_servers",
                    message: format!("{name:?} is not another server's name"),
                });
            }
            for (key_id, key) in notary.verify_keys().into_iter().flatten() {
                let version_ok = key_id.strip_prefix("ed25519:").is_some_and(|version| {
                    !version.is_empty()
                        && version
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                });
                let key_ok = ruma::serde::Base64::<ruma::serde::base64::Standard>::parse(key)
                    .is_ok_and(|key| key.as_bytes().len() == 32);
                if !version_ok || !key_ok {
                    return Err(ConfigError::Invalid {
                        field: "federation.trusted_key_servers.verify_keys",
                        message: format!("{name}: {key_id} is not an ed25519 key ID and key"),
                    });
                }
            }
            if notary
                .verify_keys()
                .is_some_and(std::collections::BTreeMap::is_empty)
            {
                return Err(ConfigError::Invalid {
                    field: "federation.trusted_key_servers.verify_keys",
                    message: format!("{name}: an empty pin would trust no key; omit it instead"),
                });
            }
        }
        for (name, peer) in &self.federation.peers {
            let url = reqwest::Url::parse(&peer.url).map_err(|error| ConfigError::Invalid {
                field: "federation.peers.url",
                message: format!("peer {name}: {error}"),
            })?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                return Err(ConfigError::Invalid {
                    field: "federation.peers.url",
                    message: format!("peer {name}: must be an http or https URL with a host"),
                });
            }
            if url.path() != "/" || url.query().is_some() {
                return Err(ConfigError::Invalid {
                    field: "federation.peers.url",
                    message: format!("peer {name}: scheme, host and port only, no path"),
                });
            }
            if let Some(cap) = peer.max_backoff_ms
                && cap < self.federation.retry_base_ms
            {
                return Err(ConfigError::Invalid {
                    field: "federation.peers.max_backoff_ms",
                    message: format!(
                        "peer {name}: must be at least retry_base_ms ({}); a shorter cap \
                         retries faster than the base",
                        self.federation.retry_base_ms
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_storage(&self) -> Result<(), ConfigError> {
        if (1..MIN_BLOCK_CACHE_BYTES).contains(&self.storage.block_cache_bytes) {
            return Err(ConfigError::Invalid {
                field: "storage.block_cache_bytes",
                message: format!(
                    "must be 0 (sized automatically) or at least {MIN_BLOCK_CACHE_BYTES}; \
                     the value is in bytes"
                ),
            });
        }
        if self.storage.relaxed_sync_interval_ms == 0 {
            return Err(ConfigError::Invalid {
                field: "storage.relaxed_sync_interval_ms",
                message: "must be greater than zero; a zero interval would never wait".to_owned(),
            });
        }
        if self.storage.disk_warn_free_bytes != 0
            && self.storage.disk_refuse_free_bytes > self.storage.disk_warn_free_bytes
        {
            return Err(ConfigError::Invalid {
                field: "storage.disk_refuse_free_bytes",
                message: "must not exceed storage.disk_warn_free_bytes; a refusal floor above \
                          the warning level refuses writes the operator was never warned about"
                    .to_owned(),
            });
        }
        Ok(())
    }

    fn validate_rooms(&self) -> Result<(), ConfigError> {
        // One extremity is a room with no fork; a threshold below two would
        // send a dummy event into a room after every fork, however young.
        if self.rooms.max_forward_extremities < 2 {
            return Err(ConfigError::Invalid {
                field: "rooms.max_forward_extremities",
                message: "must be at least 2".to_owned(),
            });
        }
        Ok(())
    }

    fn validate_media(&self) -> Result<(), ConfigError> {
        if self.media.max_upload_bytes == 0 || self.media.max_upload_bytes == usize::MAX {
            return Err(ConfigError::Invalid {
                field: "media.max_upload_bytes",
                message: "must be greater than zero and leave room for the HTTP rejection sentinel"
                    .to_owned(),
            });
        }
        if self.media.max_thumbnail_pixels == 0 {
            return Err(ConfigError::Invalid {
                field: "media.max_thumbnail_pixels",
                message: "must be greater than zero".to_owned(),
            });
        }
        // Zero is not "no quota" -- that is leaving it out -- but a quota
        // that refuses every upload, which nobody means.
        if self.media.max_bytes_per_user == Some(0) {
            return Err(ConfigError::Invalid {
                field: "media.max_bytes_per_user",
                message: "must be greater than zero; omit it for no quota".to_owned(),
            });
        }
        if self.media.remote_retention_days == Some(0) {
            return Err(ConfigError::Invalid {
                field: "media.remote_retention_days",
                message: "must be greater than zero; omit it to keep the cache".to_owned(),
            });
        }
        if let Some(captcha) = &self.registration.captcha {
            captcha.validate()?;
        }
        if let Some(url) = &self.registration.terms_url
            && !(url.starts_with("https://") || url.starts_with("http://"))
        {
            return Err(ConfigError::Invalid {
                field: "registration.terms_url",
                message: "must be an http or https URL".to_owned(),
            });
        }
        // One preview can hold a re-hosted image of up to 10 MiB beside its
        // row. A cap below that would evict the preview being served.
        if self.media.preview_cache_max_bytes < MIN_PREVIEW_CACHE_BYTES {
            return Err(ConfigError::Invalid {
                field: "media.preview_cache_max_bytes",
                message: format!("must be at least {MIN_PREVIEW_CACHE_BYTES} (16 MiB)"),
            });
        }
        // A zero cap would evict everything at once, so remote media would
        // never be served from the cache it fills.
        if self.media.remote_cache_max_bytes == 0 {
            return Err(ConfigError::Invalid {
                field: "media.remote_cache_max_bytes",
                message: "must be greater than zero".to_owned(),
            });
        }
        Ok(())
    }

    fn validate_ratelimit(&self) -> Result<(), ConfigError> {
        // A ring budget of zero is not "unlimited" either: it refuses every
        // ring, and a call nobody can be summoned to is a feature silently
        // off.
        if self.ratelimit.rings_per_minute == 0 {
            return Err(ConfigError::Invalid {
                field: "ratelimit.rings_per_minute",
                message: "must be greater than zero; a zero budget refuses every ring".to_owned(),
            });
        }
        let limits = &self.ratelimit;
        for (field, rate) in [
            ("ratelimit.messages", limits.messages),
            ("ratelimit.joins_local", limits.joins_local),
            ("ratelimit.joins_remote", limits.joins_remote),
            ("ratelimit.invites_per_issuer", limits.invites_per_issuer),
            ("ratelimit.invites_per_target", limits.invites_per_target),
            ("ratelimit.room_creation", limits.room_creation),
            ("ratelimit.media_uploads", limits.media_uploads),
            ("ratelimit.url_previews", limits.url_previews),
            ("ratelimit.remote_media", limits.remote_media),
            ("ratelimit.reports", limits.reports),
            ("ratelimit.key_fetches", limits.key_fetches),
        ] {
            // Same reasoning as the ring: zero burst or zero rate refuses
            // every request forever, and NaN or a rate whose refill
            // interval cannot be represented is a typo, not a policy.
            // "Unlimited" is `enabled = false`.
            let refill = 1.0 / rate.per_second;
            if rate.burst == 0
                || !rate.per_second.is_finite()
                || rate.per_second <= 0.0
                || std::time::Duration::try_from_secs_f64(refill).is_err()
            {
                return Err(ConfigError::Invalid {
                    field,
                    message: "burst must be at least 1 and per_second a positive number".to_owned(),
                });
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), ConfigError> {
        // Both caps are the reason #36 asks for them: a zero here does not
        // mean "unlimited", it means every schedule is refused and the
        // dead-man's switch silently stops working. An operator who typed
        // it meant something else, so say so rather than starting.
        self.validate_delayed_events()?;
        self.validate_rooms()?;
        self.validate_storage()?;
        self.validate_peers()?;
        self.validate_ratelimit()?;
        for (field, value) in [
            ("limits.filters_per_user", self.limits.filters_per_user),
            (
                "limits.account_data_per_user",
                self.limits.account_data_per_user,
            ),
            ("limits.pushers_per_user", self.limits.pushers_per_user),
            (
                "limits.one_time_keys_per_device",
                self.limits.one_time_keys_per_device,
            ),
            // Zero workspaces would refuse every login. Zero waiting is a
            // real choice -- refuse rather than queue -- so it is allowed.
            (
                "limits.password_hashes_at_once",
                self.limits.password_hashes_at_once,
            ),
        ] {
            if value == 0 {
                return Err(ConfigError::Invalid {
                    field,
                    message: "must be greater than zero; a zero cap refuses every write".to_owned(),
                });
            }
        }
        let name = &self.server.name;
        if name.is_empty() {
            return Err(ConfigError::Invalid {
                field: "server.name",
                message: "must not be empty".to_owned(),
            });
        }
        // The URL case is checked first, before the general character rules it
        // would also trip. Both reject it; only this one tells the operator
        // which field does what they meant.
        if name.starts_with("http://") || name.starts_with("https://") {
            return Err(ConfigError::Invalid {
                field: "server.name",
                message: "is a hostname, not a URL; set server.public_base_url for delegation"
                    .to_owned(),
            });
        }
        // A server name ends up inside every user and room ID this server
        // mints, and those federate. Rejecting the obvious mistakes here is
        // cheaper than discovering them in a peer's signature check.
        if name.contains('/') || name.contains(' ') {
            return Err(ConfigError::Invalid {
                field: "server.name",
                message: format!("{name:?} is not a valid server name"),
            });
        }
        if self.server.bind.parse::<std::net::SocketAddr>().is_err() {
            return Err(ConfigError::Invalid {
                field: "server.bind",
                message: format!("{:?} is not an address:port", self.server.bind),
            });
        }
        self.validate_builtin_oidc()?;
        self.validate_upstream_oidc()?;
        self.validate_password_login()?;
        if let Some(email) = &self.email {
            email.validate(self.auth.builtin_oidc)?;
        }
        // Two credential schemes would mean the server picks one silently,
        // and an operator who configured both has already told us they are
        // unsure which their relay speaks. Refusing is the only answer that
        // does not leave calls failing for a reason nothing reports.
        if self.turn.shared_secret.is_some() && self.turn.username.is_some() {
            return Err(ConfigError::Invalid {
                field: "turn.shared_secret",
                message: "cannot be combined with turn.username — a relay takes \
                          time-limited credentials or a static pair, not both"
                    .to_owned(),
            });
        }
        // Relays configured with no way to authenticate to them would be
        // handed to clients that then cannot use them, and the call would
        // fail at connection time with nothing in this server's log.
        if !self.turn.uris.is_empty()
            && self.turn.shared_secret.is_none()
            && self.turn.username.is_none()
        {
            return Err(ConfigError::Invalid {
                field: "turn.uris",
                message: "relays are configured but no credentials are — set \
                          turn.shared_secret, or turn.username and turn.password"
                    .to_owned(),
            });
        }
        if self.turn.username.is_some() != self.turn.password.is_some() {
            return Err(ConfigError::Invalid {
                field: "turn.password",
                message: "turn.username and turn.password go together".to_owned(),
            });
        }
        self.validate_rtc()?;
        Ok(())
    }

    /// The `MatrixRTC` transports, checked before the server takes traffic
    /// on them (#37).
    ///
    /// Its own function because `validate` is long enough already, and
    /// because this is the one group of settings with no feedback path of
    /// its own: see the comment inside.
    fn validate_rtc(&self) -> Result<(), ConfigError> {
        // A focus is advertised to clients and never used by this server, so
        // nothing here fails on our side: a wrong entry fails in a client,
        // during a call, as "no transport" with nothing in this server's log
        // to connect it to a typo in the config. That is the same absent
        // feedback path the TURN credential has, and the same reason to
        // check what can be checked at startup.
        for focus in &self.rtc.foci {
            if focus.kind != "livekit" {
                return Err(ConfigError::Invalid {
                    field: "rtc.foci",
                    message: format!(
                        "{:?} is not a transport type this server can render; \
                         only \"livekit\" (MSC4195) is implemented",
                        focus.kind
                    ),
                });
            }
            let Some(url) = focus.livekit_service_url.as_deref() else {
                return Err(ConfigError::Invalid {
                    field: "rtc.foci",
                    message: "a livekit transport needs livekit_service_url — \
                              the JWT service that mints its tokens"
                        .to_owned(),
                });
            };
            if !url.starts_with("https://") && !url.starts_with("http://") {
                return Err(ConfigError::Invalid {
                    field: "rtc.foci",
                    message: format!("{url:?} is not an http(s) URL"),
                });
            }
        }
        if let Some(livekit) = &self.rtc.livekit {
            // The SFU is reached over a websocket, and a client handed an
            // https URL here would try to open one against it and fail
            // during a call, on its own machine -- the same silent failure
            // path a wrong focus has.
            if !livekit.url.starts_with("wss://") && !livekit.url.starts_with("ws://") {
                return Err(ConfigError::Invalid {
                    field: "rtc.livekit.url",
                    message: format!(
                        "{:?} is not a ws(s) URL — this is the SFU's own address",
                        livekit.url
                    ),
                });
            }
            if livekit.key.is_empty() || livekit.secret.is_empty() {
                return Err(ConfigError::Invalid {
                    field: "rtc.livekit",
                    message: "key and secret are LiveKit's API key and secret, and \
                              a token signed with an empty one admits nobody"
                        .to_owned(),
                });
            }
            // The example files carry a placeholder so that Spindle's copy
            // and the SFU's agree before anybody edits them. It is public:
            // an SFU and a minter that both keep it honour tokens and
            // webhooks that anybody can sign, and calls still work, so
            // nothing else would tell the operator. A secret read from
            // `secret_file` is here by now too, and is held to the same.
            if livekit.secret.starts_with(PLACEHOLDER_SECRET_PREFIX) {
                return Err(ConfigError::Invalid {
                    field: "rtc.livekit",
                    message: "secret is still the placeholder from the example \
                              files, which anybody can read: put a random secret \
                              here and in the SFU's config (openssl rand -hex 32)"
                        .to_owned(),
                });
            }
            if livekit.token_ttl_seconds == 0 {
                return Err(ConfigError::Invalid {
                    field: "rtc.livekit.token_ttl_seconds",
                    message: "must be > 0: a zero would mint tokens already expired \
                              rather than mean \"unlimited\""
                        .to_owned(),
                });
            }
            if livekit.binary.as_deref().is_some_and(str::is_empty) {
                return Err(ConfigError::Invalid {
                    field: "rtc.livekit.binary",
                    message: "names the livekit-server binary to supervise, and an \
                              empty path supervises nothing — leave it unset for \
                              the remote model"
                        .to_owned(),
                });
            }
            if livekit
                .sidecar_config_path
                .as_deref()
                .is_some_and(str::is_empty)
            {
                return Err(ConfigError::Invalid {
                    field: "rtc.livekit.sidecar_config_path",
                    message: "must be a path when set — leave it unset for \
                              <storage.path>/livekit.yaml"
                        .to_owned(),
                });
            }
            if let Some(name) = livekit
                .full_access_servers
                .iter()
                .find(|name| ruma::ServerName::parse(name.as_str()).is_err())
            {
                return Err(ConfigError::Invalid {
                    field: "rtc.livekit.full_access_servers",
                    message: format!(
                        "{name:?} is not a server name — list servers by name; \
                         there is no wildcard"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Upstream providers: never beside delegation, each with an id that
    /// is safe in a URL and unique, an http(s) issuer, `openid` among its
    /// scopes, and a secret configured exactly when its client method
    /// presents one.
    fn validate_upstream_oidc(&self) -> Result<(), ConfigError> {
        let invalid = |message: String| ConfigError::Invalid {
            field: "auth.upstream_oidc",
            message,
        };
        if !self.auth.upstream_oidc.is_empty() && self.auth.delegated.is_some() {
            return Err(invalid(
                "cannot be combined with auth.delegated — the delegated provider owns sign-in"
                    .to_owned(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for provider in &self.auth.upstream_oidc {
            let id = &provider.id;
            if id.is_empty()
                || id.len() > 64
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c))
            {
                return Err(invalid(format!(
                    "id {id:?} must be 1-64 characters of letters, digits and - . _ ~ \
                     (it is part of the callback URL)"
                )));
            }
            if !seen.insert(id.as_str()) {
                return Err(invalid(format!("id {id:?} is used twice")));
            }
            let Some(rest) = provider
                .issuer
                .strip_prefix("https://")
                .or_else(|| provider.issuer.strip_prefix("http://"))
            else {
                return Err(invalid(format!(
                    "{id:?}: issuer {:?} is not an http(s) URL",
                    provider.issuer
                )));
            };
            if provider.issuer.starts_with("http://") && !provider.insecure_http {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
                let host = authority
                    .strip_prefix('[')
                    .and_then(|bracketed| bracketed.split_once(']'))
                    .map_or_else(
                        || {
                            authority
                                .rsplit_once(':')
                                .map_or(authority, |(host, _)| host)
                        },
                        |(host, _)| host,
                    );
                let loopback = host.eq_ignore_ascii_case("localhost")
                    || host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback());
                if !loopback {
                    return Err(invalid(format!(
                        "{id:?}: issuer {:?} is plain http on a host that is not loopback; \
                         use https, or set insecure_http = true for a test rig",
                        provider.issuer
                    )));
                }
            }
            if provider.client_id.is_empty() {
                return Err(invalid(format!("{id:?}: client_id is empty")));
            }
            if !provider.scopes.iter().any(|scope| scope == "openid") {
                return Err(invalid(format!(
                    "{id:?}: scopes must include \"openid\" — without it there is no ID token"
                )));
            }
            let secrets = usize::from(provider.client_secret.is_some())
                + usize::from(provider.client_secret_file.is_some());
            let wants_secret = provider.token_endpoint_auth_method != UpstreamClientAuth::None;
            if secrets > 1 || (secrets == 1) != wants_secret {
                return Err(invalid(format!(
                    "{id:?}: set exactly one of client_secret and client_secret_file, or \
                     neither with token_endpoint_auth_method = \"none\""
                )));
            }
        }
        Ok(())
    }

    /// `auth.password_login = false` only where another way in exists: a
    /// server without one would start and lock everybody out.
    fn validate_password_login(&self) -> Result<(), ConfigError> {
        if self.auth.password_login {
            return Ok(());
        }
        let missing = if !self.auth.builtin_oidc {
            "auth.builtin_oidc = true (auth.delegated turns local passwords off by itself)"
        } else if self.auth.upstream_oidc.is_empty() {
            "at least one [[auth.upstream_oidc]] provider"
        } else {
            return Ok(());
        };
        Err(ConfigError::Invalid {
            field: "auth.password_login",
            message: format!("false needs {missing}, or nobody could sign in"),
        })
    }

    /// The built-in provider's settings: never beside delegation, and
    /// `auth.oidc_issuer` meaningful only with the provider and an http(s)
    /// URL with no query, fragment or credentials, whose path (if any) is
    /// one the server can tell apart from its own routes.
    fn validate_builtin_oidc(&self) -> Result<(), ConfigError> {
        // One identity authority is the point of both modes; a server
        // with two would mint accounts nobody can say who owns.
        if self.auth.builtin_oidc && self.auth.delegated.is_some() {
            return Err(ConfigError::Invalid {
                field: "auth.builtin_oidc",
                message: "cannot be combined with auth.delegated — pick one identity authority"
                    .to_owned(),
            });
        }
        let Some(issuer) = self.auth.oidc_issuer.as_deref() else {
            return Ok(());
        };
        if !self.auth.builtin_oidc {
            return Err(ConfigError::Invalid {
                field: "auth.oidc_issuer",
                message: "names the built-in provider's issuer and needs \
                          auth.builtin_oidc = true (a delegated provider's issuer is \
                          auth.delegated.issuer)"
                    .to_owned(),
            });
        }
        let rest = issuer
            .strip_prefix("https://")
            .or_else(|| issuer.strip_prefix("http://"));
        let Some(rest) = rest else {
            return Err(ConfigError::Invalid {
                field: "auth.oidc_issuer",
                message: format!("{issuer:?} is not an http(s) URL"),
            });
        };
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if host.is_empty()
            || host.contains(['?', '#', '@', ' ', '\\'])
            || host.chars().any(char::is_control)
        {
            return Err(ConfigError::Invalid {
                field: "auth.oidc_issuer",
                message: format!(
                    "{issuer:?} must be an http(s) URL such as \"https://auth.example.org/\" — \
                     a query, fragment or credentials here would advertise URLs nothing serves"
                ),
            });
        }
        let path = path.trim_end_matches('/');
        if !path.is_empty() {
            let segments: Vec<&str> = path[1..].split('/').collect();
            let plain = segments.iter().all(|segment| {
                !segment.is_empty()
                    && *segment != "."
                    && *segment != ".."
                    && segment
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c))
            });
            // The path is stripped from a request before routing; a first
            // segment that is itself a route (or a `_matrix`-style prefix)
            // would make a real request look like a prefixed one.
            let first = segments.first().copied().unwrap_or_default();
            let collides = first.starts_with(['_', '.'])
                || ["account", "oauth2", "upstream", "health", "ready"].contains(&first);
            if !plain || collides {
                return Err(ConfigError::Invalid {
                    field: "auth.oidc_issuer",
                    message: format!(
                        "{issuer:?} has a path the provider cannot be served under: use plain \
                         segments (letters, digits, - . _ ~) whose first is not one of the \
                         server's own routes, e.g. \"https://example.org/auth/\""
                    ),
                });
            }
        }
        Ok(())
    }

    /// The path of `auth.oidc_issuer`, without a trailing slash: `/auth`
    /// for `https://example.org/auth/`, empty for an issuer at the root of
    /// its host or none configured. Only the configured issuer counts: the
    /// client base URL's path was never served as the provider's, and an
    /// issuer that does not name one keeps the routes exactly where they were.
    #[must_use]
    pub fn oidc_issuer_path(&self) -> String {
        let Some(issuer) = self.auth.oidc_issuer.as_deref() else {
            return String::new();
        };
        let rest = issuer
            .strip_prefix("https://")
            .or_else(|| issuer.strip_prefix("http://"))
            .unwrap_or(issuer);
        rest.find('/').map_or_else(String::new, |at| {
            rest[at..].trim_end_matches('/').to_owned()
        })
    }

    /// The built-in provider's issuer without its trailing slash: the
    /// base every advertised endpoint URL is built on. `auth.oidc_issuer`
    /// when set, the client base URL otherwise.
    #[must_use]
    pub fn oidc_issuer_base(&self) -> String {
        self.auth
            .oidc_issuer
            .clone()
            .unwrap_or_else(|| self.client_base_url())
            .trim_end_matches('/')
            .to_owned()
    }

    /// What clients should be told to connect to.
    #[must_use]
    pub fn client_base_url(&self) -> String {
        self.server
            .public_base_url
            .clone()
            .unwrap_or_else(|| format!("https://{}", self.server.name))
    }
}

/// Why a configuration could not be used.
#[derive(Debug)]
pub enum ConfigError {
    Unreadable {
        path: PathBuf,
        message: String,
    },
    Syntax {
        message: String,
    },
    Invalid {
        field: &'static str,
        message: String,
    },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable { path, message } => {
                write!(formatter, "cannot read {}: {message}", path.display())
            }
            Self::Syntax { message } => write!(formatter, "invalid configuration: {message}"),
            Self::Invalid { field, message } => write!(formatter, "{field} {message}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod open_registration_tests {
    use super::Config;

    fn exposed(extra: &str) -> bool {
        Config::parse(&format!("[server]\nname = \"x.org\"\n{extra}"))
            .unwrap()
            .open_registration_exposed()
    }

    #[test]
    fn open_registration_is_exposed_only_off_loopback_without_a_token() {
        assert!(!exposed("bind = \"127.0.0.1:8008\"\n"));
        assert!(!exposed("bind = \"[::1]:8008\"\n"));
        // Left unset on a public bind, a token is required by default
        // (#829), so nothing is exposed.
        assert!(!exposed("bind = \"0.0.0.0:8008\"\n"));
        assert!(!exposed("bind = \"[::]:8008\"\n"));
        // An operator who opens registration on a public bind on purpose
        // is exposed by their own setting, and the start-up warning is
        // for them.
        assert!(exposed(
            "bind = \"0.0.0.0:8008\"\n[registration]\nrequire_token = false\n"
        ));
        assert!(!exposed(
            "bind = \"0.0.0.0:8008\"\n[registration]\nrequire_token = true\n"
        ));
    }

    #[test]
    fn an_unset_require_token_follows_the_bind() {
        let open = |extra: &str| {
            Config::parse(&format!("[server]\nname = \"x.org\"\n{extra}"))
                .unwrap()
                .registration
                .is_open()
        };
        // The default bind is loopback, and a loopback bind left unset
        // stays open: the first account is made on a local server.
        assert!(open(""));
        assert!(open("bind = \"[::1]:8008\"\n"));
        assert!(!open("bind = \"0.0.0.0:8008\"\n"));
        assert!(!open("bind = \"[::]:8008\"\n"));
        assert!(!open("bind = \"192.0.2.1:8008\"\n"));
        // What the operator writes is what they get, on either bind.
        assert!(open(
            "bind = \"0.0.0.0:8008\"\n[registration]\nrequire_token = false\n"
        ));
        assert!(!open(
            "bind = \"127.0.0.1:8008\"\n[registration]\nrequire_token = true\n"
        ));
    }
}

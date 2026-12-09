# Operating the v0.1 line

Run one Spindle process against each store. The supported release line is
v0.1.x. Use its newest patch release. Maintainers write security fixes on main
and release them in the next v0.1.x patch. There are no v0.0 backports.
A format migration can need an offline maintenance window; see [lifecycle.md](lifecycle.md).

Use [spindle.example.toml](../spindle.example.toml) as the complete setting
reference.

Choose the permanent server name before you register accounts.
Keep the client listener on loopback behind a TLS reverse proxy. Set
`[server] trusted_proxies` to the proxy address. If you do not, the limit for the source
address covers all clients. Use
federation HTTPS. Disable exceptions for outbound access to private addresses.

Expose only the intended listeners. Protect the configuration and signature
key.

Container deployments must bind the server to `0.0.0.0:8008` inside the
container and mount the store at `/var/lib/spindle` with UID 1000 write access.
Pin an image tag or digest; there is no `latest` image.
Ready-made Compose, systemd, Helm and proxy files are in [deploy.md](deploy.md).

The v0.1 deployment envelope needs these controls:

- Set `[registration] require_token = true`. Before you expose the server, register a local account
  on loopback, stop the server, run `spindle promote-admin spindle.toml <localpart>`,
  enable token-required registration and restart. Mint registration tokens
  through `POST /_spindle/admin/v1/registration_tokens/new`. Grant tokens only to accounts the operator
  can support. See [dashboard.md](dashboard.md) for the admin routes.
- To ask new accounts to accept a policy, set `[registration] terms_url`. The server adds
  the `m.login.terms` stage to registration. At start-up it warns when registration allows anyone to sign up and
  the bind address is not loopback.
- Left unset, `require_token` follows the bind: a bind that is not
  loopback needs a token, and a loopback bind does not. Set it in
  the file to hold the choice across upgrades. An operator who sets
  `false` on a public bind opens registration, and the server warns
  at start-up. A CAPTCHA only slows bots. A token lets you choose
  who joins.
- To hold new accounts for review, set `[registration] require_approval = true`. An account gets
  no session until an admin approves it at `/_spindle/admin/v1/registrations/pending`.
- To ask new accounts to solve a CAPTCHA, set `[registration.captcha]`. The provider is
  `recaptcha`, `hcaptcha` or `turnstile`. The server adds the `m.login.recaptcha` stage after
  the policy stage. It posts the client's token to the provider with a short timeout. If the
  provider does not answer, the registration fails. Keep the secret key in `secret_key_file`.
  The server never logs it.
- The built-in OIDC provider has no sign-up page, so these stages apply to the client
  registration API only.
- Leave `[ratelimit] enabled = true`. Limit the number of ingress connections,
  requests per source, request body size and timeouts in the reverse proxy.
  Allow uploads up to the configured size. Do not
  blindly apply a short timeout to long polls for Matrix sync.
  The per-account write budgets (sends, joins, invites, room creation,
  uploads) default to Synapse's numbers. A bot that is not an appservice
  will reach them. Give it a registration with `rate_limited: false`,
  make it an admin, or raise the budget in `[ratelimit]`. Setting
  `[media] max_bytes_per_user` bounds what each account's uploads may hold.
- Set a process/container memory ceiling and a finite storage quota for
  the database and media. Size them from the intended workload and measured
  usage. Monitor memory, free disk, health, federation backlog and errors.
  A quota prevents runaway growth, but a full disk causes an outage.
  The disk-full drill in CI checks write refusals. It does not prove continued availability.
- Take stopped-server database backups and separate media backups. Keep
  both plus configuration and signature keys off the host. Rehearse restore
  into a fresh directory and run `verify-media` before you resume traffic.
  Back up before migration; rollback restores the original backup using
  the old binary. An old binary refuses an upgraded directory.
- Only `spindle maintain <config>` frees the disk that the state trie no
  longer uses. It runs the collection of `spindle gc` and compacts the
  store in one run, with the server stopped. Run it on a schedule;
  `deploy/systemd/` holds a timer for it. No online collector exists.
  See [lifecycle.md](lifecycle.md).

[rate-limits.md](rate-limits.md) distinguishes caps on requests and work from
account-driven history growth. These deployment controls complement the
server's caps; they are required for the release envelope, not implemented
by the example configuration. Keep the federation listener under the same
resource controls as the client listener.

If a client fails to load images or members, see [the fault guide](troubleshooting.md).

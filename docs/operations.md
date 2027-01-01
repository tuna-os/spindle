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
  `[storage] block_cache_bytes` is the largest single part of that memory
  that you can set. By default it is an eighth of the memory ceiling,
  between 32 MiB and 512 MiB. A store of several gigabytes needs a few
  hundred MiB: below that, each row read from disk re-reads the store's
  index.
  The server runs with eight async worker threads, or one for each core
  where there are more. Set the environment variable
  `TOKIO_WORKER_THREADS` for another number.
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

## Check a proof against a hub

This section applies only to a build with the `hub-mode` feature and
`[federation.hub] enabled = true`.

A server in a hub room keeps a proof when a hub breaks its promises. List the
proofs of a room as an admin:

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://matrix.example.org/_spindle/admin/v1/rooms/$ROOM_ID/hub_proofs"
```

Percent-encode the room ID. The answer has these fields:

| Field | Contents |
|---|---|
| `proofs` | The proofs that this server holds, or an empty list. |
| `hub` | The hub that this server trusts now, or `null`. |
| `reason` | Why this server trusts no hub, or `null`. |

There are two kinds of proof:

- `org.spindle.msc3995.equivocation` is against the server in `hub`. It
  signed two statements that cannot both be true. This server stops
  following that hub, and sends in the room go out in the ordinary way.
- `org.spindle.msc3995.truncation` is against the server that sent `claim`.
  That server tried to become the next hub and dropped an entry that the
  server in `hub` had attested. It is not evidence against the server in
  `hub`.

The server does not publish a proof to the room or send it to other servers.

To check an equivocation proof by hand:

1. Get the public key of the hub from
   `https://<hub>/_matrix/key/v2/server`. Use the key whose ID is in
   `signatures` of the two objects in `attestations`. If the hub has
   changed its key, look in `old_verify_keys`.
2. For each of the two objects, remove `signatures`, write the rest as
   [canonical JSON](https://spec.matrix.org/latest/appendices/#canonical-json)
   and verify the Ed25519 signature over those bytes.
3. Make sure that `room_id`, `hub` and `epoch` are the same in both objects.
4. If `reason` is `conflicting_entries`, make sure that `li` is the same in
   both objects and that `event_id`, `chain` or `state_root` is different.
5. If `reason` is `broken_chain`, make sure that `li` of the second object is
   one more than `li` of the first. Then calculate the chain step of
   [SPEC section 5.3](../SPEC/core-design.md) from `chain` of the first object and
   `event_id` of the second. The result must be different from `chain` of
   the second object.

To check a truncation proof, verify `attestation` with the key of `hub`, and
verify `claim` as an ordinary event with the key of its sender's server. Then
compare `org.spindle.prev_epoch_final` in the claim with the attestation. The
claim names a lower `li`, or a different entry at the same `li`, or no entry.

An equivocation proof can have an innocent cause. A hub that was restored
from an old backup can sign new entries at positions that it signed before.
Ask the operator of the hub.

To use hub mode in the room again, move the hub to a different server. A
handoff from the hub to itself does not clear the proof. Use one of these:

- **A handoff.** A user on the new hub's server, with the power to do it,
  sends an `org.spindle.msc3995.hub` state event. The old hub must be up,
  because it co-signs the event. The user can be on the server that holds
  the proof.
- **A failover claim.** If the old hub is down, the first server in its
  `org.spindle.backups` list can claim the next epoch. A proof does not start
  a claim. A backup that holds the proof does not send through the hub, so it
  does not notice that the hub is down and does not claim by itself.

Read the route again after the change. `hub` names the new hub. If it is
`null`, `reason` tells why.

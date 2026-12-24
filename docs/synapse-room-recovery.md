# Recover the Synapse rooms that the cutover left out

`spindle import-synapse` imports a room only if a local user is joined to
it. Rooms that all local users left stay behind in the Synapse database.
`spindle recover-synapse-rooms plan` reads those rooms from the frozen
source and records the evidence that a recovery needs.
`spindle recover-synapse-rooms apply` installs the archived rooms of that
plan in a Spindle store that does not have them.

`apply` does not merge a room with one that the target already has, and it
does not restore an invite.

## Run a plan

The build must have the `synapse-import` feature. The release builds have
it. The server can run during a plan, because the command takes no Spindle
configuration and opens no Spindle store.

```sh
spindle recover-synapse-rooms plan source.json --rooms rooms.txt --output bundle.json
```

`source.json` names the restored source:

```json
{
  "format_version": 1,
  "server_name": "example.org",
  "postgres": "host=127.0.0.1 user=reader dbname=synapse",
  "system_identifier": "7300000000000000000",
  "max_stream_ordering": 123456
}
```

Get the last two values from the restored database when you freeze it:

```sql
SELECT system_identifier FROM pg_control_system();
SELECT max(stream_ordering) FROM events;
```

The plan stops if one of them is different. A physical restore has the
same system identifier as the live database. The stream ordering shows
that the database is the frozen one.

`rooms.txt` has one room ID on each line. Blank lines and lines that start
with `#` are ignored.

Two environment variables are optional:

- `SPINDLE_SYNAPSE_PASSWORD` is the database password.
- `SPINDLE_SYNAPSE_SIGNING_KEY_FILE` is the Synapse signing key file. The
  plan uses only the public half, to check the signatures of this server.
  Without it, those signatures can show as `unverifiable`.

The exit status is 0 if no room needs review, 2 if the bundle is complete
but a room needs review, and 1 if there is no bundle.

## What the bundle has

The bundle is one JSON file with mode 0600. The command does not replace
an existing file. For each room, the bundle has the version, the create
event, the class, the event counts and digests, the rejected events with
the reasons, and each local membership row with its forgotten flag.

| Class | Meaning | What the plan does |
|---|---|---|
| `archived` | All local users are out, and one or more left in the timeline | Replays the room and records its state heads |
| `pending_invite` | Only outliers, with an open local invite | Keeps the events word for word |
| `custody_only` | Only outliers, with no open invite | Keeps the events word for word |
| `needs_review` | A local user is still joined, no local user left in the timeline, or the replay or a check failed | Records the reason |

A room that has a timeline can also have events that the replay does not
show. For an `archived` or `needs_review` room, the plan keeps these local
membership events word for word:

- each one that is not in the timeline, for example an invite from another
  server, or the refusal of that invite
- an open invite or knock, also when it is in the timeline.

The forgotten flag of a user follows the rule in Synapse: a room is
forgotten only if all the membership rows of the user have the flag.

An archived room goes through the same replay and checks as in the full
import, into a temporary store. Synapse deletes the current state of a room
when the last local user leaves. The plan then compares the replay with the
state of the forward extremities from the state groups.

Each local user who left has an archive head: the position of the
departure and a digest of the state at that point. Two users who left at
different times have different heads. A user who got a new invite after the departure
keeps the head of that departure. The new invite, or its refusal, stays in
the bundle as separate evidence.

The plan does not make a timeline, a leave position or an invite for a room
that has only outliers.

## Apply a bundle

Make a backup first (`spindle backup`). An applied room cannot be removed.
Then stop the server and run:

```sh
spindle recover-synapse-rooms apply spindle.toml bundle.json \
  --source source.json --checkpoint report.json
```

`apply` opens the store that `spindle.toml` names. One process at a time can
hold a store, so the command refuses to run beside a server.

The run has two passes. The first pass checks every room and writes nothing
to the target. If the source or the bundle does not match, the run stops
there. The second pass installs the rooms one at a time.

If the second pass is interrupted, a room can be unfinished. **Do not start
the server.** Its users would see a part of the room, as members. Run the
same command again, and it continues. It also writes the rows of an event
that the interruption cut off, such as a membership in the history of a user.

If a server ran in the meantime, the run continues only if nobody changed the
unfinished room. The room becomes a `conflict` if it has an event, an invite,
a knock, a membership or a forgotten mark that the source does not have, or if
an administrator blocked, purged or deleted it. No command finishes or removes
such a room. It stays in the store as it is, and new events in it are
delivered as in any other room. To recover the room in full, restore the
backup and apply the bundle again.

### Where the history comes from

The bundle has evidence and digests, and not the history of an archived
room. `apply` reads the restored source again. The alternative was to put
the history in the bundle. That would make a second private copy of every
message, as large as the rooms, and `apply` would still need the state
groups of the source to replay it.

So `apply` needs the source, and `--source` names it. It can be a different
restore from the one that was planned. A restore of a `pg_dump` archive into
a new cluster has a new system identifier, so write a manifest for it with
its own value. `apply` recognises the source in this way:

- The database has the identifier and the largest stream ordering that its
  own manifest names.
- The server name and the largest stream ordering are those of the bundle.
- For each room that is not yet applied, the event counts and digests are
  those of the bundle.
- Each room to install is planned again, and all of its evidence is the
  same: members, rejections, custody events, log order and archive heads.

The room is then replayed into the target through the importer. The target
allocates its own stream positions. No row is copied from a temporary store.
At the end, `apply` reads each archive head back from the target and compares
it with the bundle.

### What happens to each room

| Outcome | Meaning |
|---|---|
| `installed` | This run completed the room |
| `already_applied` | An earlier run completed it. A later change on the target stays |
| `needs_coalescing` | The target already has the room. It is unchanged |
| `conflict` | The room is not installed, for the reason in the report |
| `not_archived` | The bundle has another class for the room |
| `pending` | The run stopped before this room was complete |

These are the reasons for a `conflict`:

- The target has an invite, a knock, a membership or a forgotten mark for
  the room, from any user.
- The target has other rows of the room, such as a block or a purge.
- The target has an event of the room under another room.
- A local user would be joined, invited or knocking after the recovery, for
  example because the timeline has an invite after the departure.
- An earlier recovery of the room used other evidence.
- The room is unfinished, and somebody changed, blocked, purged or deleted it
  after the interruption.

The exit status is 0 if every archived room is in the target, 2 if the run is
complete but an archived room was not installed, and 1 if the run stopped.

### What it writes

`apply` writes only the rows of a room, and the forgotten marks that Synapse
had. The replay of each room is checked against the list `ROOM_KEYSPACES`
in `import/synapse/recover.rs` before the target is written. The command
does not create or change accounts, devices, keys, backups, account data,
pushers, receipts or directory entries. The report lists the local users of
each room that have no account or a deactivated account.

Each room also has one journal row in the store. It has the digest of the
evidence and the stream positions of the history. The end of that range moves
with each event, in the same write, so it never covers a later event. A
repeated run uses the row to continue or to do nothing. The server uses it
too: push notifications and application services pass over these positions,
because the history is not new. A client that was up to date gets the departure in the `leave` section
of its next sync, and reads the history with `/messages`.

`report.json` has mode 0600. The command replaces an earlier report, but not
any other file. The report is for you to read. `apply` does not use it to
decide what to do.

## Privacy

The bundle and the report name rooms and users. The bundle also names events,
and it contains the JSON of custody events. Keep both files private. The
output of the commands has only counts and fixed text.

The temporary store is in a directory with mode 0700 beside the output
of `plan`, or beside the report of `apply`. Its name starts with
`.spindle-recovery-`. The command removes it at the end.
If the process is killed, remove the directory yourself. The disk needs
space for the largest selected room.

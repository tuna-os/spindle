# Recover the Synapse rooms that the cutover left out

`spindle import-synapse` imports a room only if a local user is joined to
it. Rooms that all local users left stay behind in the Synapse database.
`spindle recover-synapse-rooms plan` reads those rooms from the frozen
source and records the evidence that a recovery needs.

`plan` is the only step that exists. No command applies a bundle to a
Spindle store yet.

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

## Privacy

The bundle names rooms, users and events, and it contains the JSON of
custody events. Keep it private. The output of the command has only counts
and fixed text.

The temporary store is in a directory with mode 0700 beside the output. Its
name starts with `.spindle-recovery-`. The command removes it at the end.
If the process is killed, remove the directory yourself. The disk needs
space for the largest selected room.

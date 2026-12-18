# ADR 0009: Delta catch-up import

**Status:** Accepted. In code: the notification fence, head seeding in the final run only, forced re-import of the mutable phases (a catch-up also removes devices, pushers, aliases and room publications that the source dropped, and repoints an alias that the source moved to another room), the late-redaction failure, the changed-room failure, resume, and equivalence tests for users, devices, cross-signing, backups, account data (with push rules), pushers, the directory and media (a catch-up also deletes media that the source deleted or quarantined). The tests need `SPINDLE_SYNAPSE_TEST_POSTGRES` and skip without it. The backups test covers added and changed sessions, not sessions the source deleted. The equivalence test for receipts, deletion convergence for backups, and the PostgreSQL fixture in CI, stay on issue #1022.

## Evidence

A migration runs the importer more than once. An early run copies the
live source. The final run works from the frozen source. A full run of
a large source is long. A catch-up run must bring a store that already
holds an earlier import up to date, and must not replay what did not
change.

The importer today has these properties:

- A room is append-only in the source. The importer checkpoints a room
  as done and a later run skips it. A room whose events changed after
  that has no path to catch up.
- The phases `users`, `devices`, `cross_signing`, `backups`,
  `account_data`, `pushers`, `receipts`, `directory` and `media` each
  call `reset` on their report domains. Each one rewrites its whole
  domain, not a delta. The phase list in `full.rs` is the evidence.
- A supplementary import (`allow_nonempty`) returns no notification
  fence from `notifications::begin`. It never claims the fence of the
  base import.
- The room import seeds the head of a room from the source state
  (`seeded_from_source`). It does this when the replay gives no source head.
  A source that still moves gives a different head on each read.
- The importer collects redactions in the plan of a room and applies
  them at the end of the room (`finish_synapse_room`). A redaction that
  arrives later has no event to attach to in the report of the first
  run.

## Decision

### Mutable domains

A catch-up re-imports these domains in full, in the same way that a
full run does:

| Domain | Why it is mutable |
|---|---|
| `users` (profiles, deactivation, admin flag, erasure) | Synapse updates the rows in place. |
| `devices` | Synapse updates display names and last-seen data in place. |
| `cross_signing` | A user can replace a key. The old row goes away. |
| `backups` | A client adds sessions to a backup version in place. |
| `account_data` and push rules | Clients write each type as a replacement. |
| `pushers` | A client adds, changes or removes a pusher. |
| `receipts` | A receipt moves forward for each user and room. |
| `directory` (aliases, published rooms, blocked rooms) | An admin changes each one by update or delete. |
| `media` | A user uploads media, and an admin quarantines or deletes it. |

The evidence for each entry is the `reset` call of its phase and the
table that the phase reads. Each of those tables lets Synapse change a
row without a new row, so a diff by row identity is not complete.
Room events are not on this list. The log of a room is append-only,
so a catch-up reads only the events that the target does not hold.

A test must show that each listed phase gives the same end state.
The test compares a catch-up with a full run on the same final
source. A domain that cannot show that stays on the list.

### Head seeding

Seed heads in the final run only. A catch-up run writes events up to
the point that the source gives, and it never seeds a head from source
state. The final run, from the frozen source, seeds the heads. A
catch-up that meets a room which needs a seeded head records the room
as `needs_final` in the report and leaves its head alone.

### Notification fence for a non-empty store

Add a catch-up mode with its own fence. The first catch-up reads the
fence of the base import. It fails if the fence is missing or does not
match the scope of the checkpoint. Notifications before the fence
stand. The catch-up then proves that no earlier notification moved. The
stream position at the fence must equal the position that the base
import recorded. A catch-up that cannot show this fails loudly and
creates no new fence.

### Late redactions

A late redaction fails the catch-up. This is the interim rule from
#613 and it stays. The catch-up compares the redactions of the source
with the redactions that the checkpoint recorded for each room. Take
a redaction in the source for an event that the target already holds.
If the checkpoint did not record it, the run stops with an error. The
error names the room, the event and the redaction.

This ADR does not allow a late redaction on an imported event. A
redaction rewrites a signed event. The proof that it is safe needs a
decision on how the target keeps the original body for audit. That
decision is separate work. Until then the operator sees the failure
and decides.

### Interaction with the replay cache

A room under catch-up has a changed stamp by definition, so its cache
file (ADR 0007) is gone. A catch-up reads no part of the file of a room
whose stamp differs. It also writes no cache file for a room that it
does not replay in full.

A room that the catch-up finds unchanged keeps its checkpoint entry and
its file is already deleted. It needs no cache.

### Resume

A catch-up checkpoint records the position that the catch-up reached
in each phase and each room. A stop leaves the target in a state that a
resume completes. Each write of a catch-up is idempotent: a second
write of the same event or row gives the same state. The test for the
invariant stops a catch-up at each checkpoint write, resumes it, and
compares the end state with an uninterrupted catch-up. A catch-up that
cannot prove this fails and writes no state.

## Options that this decision rejects

A catch-up must not seed heads. A moving source gives a head that the
final run then has to undo.

A catch-up must not create a new fence in a non-empty store. A new
fence would hide notifications that clients already received from the
base import.

A catch-up cannot apply a late redaction in silence. A silent rewrite
of an imported event is a state error that nobody sees.

## What this design does not do

This design does not allow a late redaction on an imported event. The
proof for it is separate work. That work must keep the original body
for audit.

This design does not change a full run. It does not allow a catch-up
on a store that has live writes from Spindle clients. The target must
stay a rehearsal target until the final run.

# ADR 0007: Persist the replay cache across import runs

**Status:** The operator chose this design. No code does this yet.

## Evidence

The state-group cache (#966) and the replay cache (#967) already cut
the work inside one run. The replay cache holds resolver answers,
keyed state reads, and prints of source state for one room. It lives
in memory only, so the end of a run throws it away.

A migration replays the same rooms in more than one run. An early run
proves the import against the live source. A final run repeats the
replay after the freeze. One room was hard: one pass of it took
about 2.6 hours. The final run pays that cost again for each such
room.

The checkpoint already persists the report of a run in a file. A later
run reads it and skips the rooms that are done. A cache file can ride
the same flow.

Trust is the hard part. The resolver reads the set of rejected events
for a room from the source. The prints in the cache do not cover that
set. A changed source can hold the same events with other rejections.
A stale answer thus gives a silent state error, not a slowdown.

## Decision

Write one cache file for each room that a run replays. Put the files
in a directory beside the checkpoint file. A later run for the same
room reads the file before the first pass.

The file holds the three maps of the replay cache: the resolutions,
the keyed reads, and the prints of source state. The file uses the
JSON form of the checkpoint. The run writes it at the end of the
replay of the room. The write is atomic: a temporary file, a sync,
then a rename.

Each file carries a stamp of the source snapshot. A later run builds
the same stamp from its own snapshot. The run uses the file only if
each field of the stamp is equal. A difference discards the whole
file, and the room replays with an empty cache.

The stamp has these fields:

- The system identifier of the source database, from
  `pg_control_system()`.
- The server name of the source.
- The room ID and the room version.
- A print of the set of rejected events for the room.
- The count of events for the room in the snapshot, and the largest
  `stream_ordering` among them.
- The version of the cache format.

A file that does not parse discards in the same way. A cache file
never fails an import. Each fault falls back to the empty cache that
a run has today.

The stamp is a gate, not a proof. Each entry in the file keeps the
print of its inputs. A hit still needs a match of that print. The
stamp covers the inputs that the prints cannot see, such as the set
of rejected events.

Delete the file of a room after the room imports cleanly. The
checkpoint then records the room as done. A kept file helps only a
replay of the same room, and the disk does not grow without a bound.

## Options that this decision rejects

A file cannot use the exported snapshot ID as its stamp. The ID
dies with its transaction, and a later run cannot build it again.

Rows in the target store cannot hold the cache. A rehearsal target
can be thrown away, and the import keeps its own files beside the
store. The checkpoint and the spool for replay already follow that
rule.

One file for all rooms cannot hold the cache. One bad file would
void the cache of every room. The cache lives and dies with one
room, so the file does the same.

## What this design does not do

This design does not change what a run imports. It keeps learned
answers for a room that the stamp proves unchanged. A room that
changed between two runs loses its file and replays in full.

Delta catch-up is separate work. It needs its own issue and its own
decisions. This note takes no position on it.

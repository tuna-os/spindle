# Delivery loops

Three background loops send data out of the server: the federation
outbox drain, the push delivery loop and the appservice push loop. This
page states what each one reads, what it writes, what it promises and
what it assumes. The doc comment on each function holds the details. This
page holds the shared contract, so a new loop starts from it.

The loops are started in `spawn_delivery_loops`
(`crates/spindle-server/src/lib.rs`). That function also starts the other
background loops (media retention, presence, delayed events, forward
extremities, history retention, gap backfill and partial-state resync).
Those loops follow the same lifetime rule below, but they send nothing
out.

## The rules that every loop follows

1. **Weak references only.** A loop holds the store and every other source
   as `Weak`. It ends on the first pass where an upgrade fails. The last
   owner of the store is then the router, never a loop. A runtime that shuts
   down drops its tasks, and closing the store from such a task can wait
   forever (#292).
2. **Upgrade to read and write, let go before a request.** A pass reads
   under strong references and drops them before it sends. It upgrades
   again to record the answer. If the router went in the meantime, the loop
   ends and the row stays for the next start.
3. **At-least-once.** A row is deleted, or a cursor is moved, only after the
   peer answered. A crash between the send and the write sends again.
4. **No runtime, no loops.** When no tokio runtime is running, nothing is
   spawned. That caller gets a router that serves and never sends.
5. **Polling, not wakeups.** Each loop scans a bounded prefix on a short
   tick. The tick is also the floor of the retry backoff.

`crates/spindle-server/tests/delivery_loops.rs` tests rules 1 and 2: it
drops the router while each loop is idle and while each is mid-request.

## The contract of each loop

| | Federation outbox | Push delivery | Appservice push |
|---|---|---|---|
| Function | `federation::drain_outbox` | `push::deliver_loop` | `appservices::push_loop` |
| Started when | `[federation] enabled` | `[push] enabled` | at least one registration has a `url` |
| Holds weakly | store, federation | store, rooms, pushers, account data, profiles, gateway | store, appservices, rooms, typing, devices |
| Reads | the outbox rows and the retry rows | the room stream from the push cursor, the pushers and the push rules | the room stream from each service's cursor, typing, device lists, to-device queue |
| Writes | deletes outbox rows after an acknowledgement; saves and forgets retry rows | the pending-notification rows and the push cursor; deletes a row once it is answered; removes a pusher that a gateway rejected | each service's cursor, after an acknowledgement; deletes the to-device rows that were delivered |
| Order | one transaction at a time for each destination | one batch for each gateway on each pass, oldest first | one transaction at a time for each service |
| Tick | `retry_base_ms`, from 25 ms to 500 ms | 100 ms (`TICK`) | `retry_base_ms`, from 25 ms to 500 ms |
| Backoff | grows with the outage, up to one day; ends early when the peer sends a request; survives a restart | `retry_base_ms` doubled for each failure, to 64 times the base; kept in memory | `retry_base_ms` doubled for each failure, to 64 times the base; kept in memory |
| Bounds | 64 sends in flight, 48 of them to destinations that are retrying | 64 notifications per gateway per pass; 10,000 queued per gateway, oldest dropped first | one transaction in flight for each service |
| Gives up | never; a long outage bounds the queue of a destination that has no patience setting | a notification after 8 failed attempts, or at once on a 4xx answer other than 429 | never |
| Ephemeral data | EDUs are not retried | not applicable | an ephemeral-only transaction is dropped, not retried |

`retry_base_ms` is `[federation] retry_base_ms`. All three loops use it,
because one setting for how patient this server is with a peer is one
setting to explain.

### Failure handling

- **A peer is down.** None of the loops marks a peer as disabled. The
  federation outbox and the appservice loop keep trying with a longer wait.
  The push loop drops a notification after 8 attempts and keeps the
  gateway.
- **A delivery task panics.** The outbox treats it as a failed delivery: the
  destination backs off and its rows stay. The two other loops send inside
  their own task, so a panic ends that loop until the next start. This is
  a gap, not a promise.
- **The process stops.** Outbox rows, pending push rows and cursors are in
  the store. The in-memory state is lost: the push and appservice backoff
  start again, and every waiting push notification gets its attempts
  afresh.

### What a loop assumes

- The store is not closed while a pass holds a strong reference.
- The peer answers within the request timeout (30 s for a push gateway), or
  the loop counts the request as failed.
- A pending row stays valid until it is answered. The transaction ID of the
  outbox comes from the rows it carries, so the peer's replay table absorbs
  a re-send.

## Adding a loop

1. Take `Weak` references and end when one does not upgrade.
2. Read and write under strong references. Drop them before a request.
3. Move a cursor or delete a row only after the answer.
4. Add the loop to `spawn_delivery_loops`, behind the setting that turns it
   on.
5. Extend the table above and the test in `delivery_loops.rs`.

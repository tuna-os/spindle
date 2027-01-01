# Delivery loops

Three background loops send data out of the server: the federation
outbox drain, the push delivery loop and the appservice push loop. This
page states what each one reads, what it writes, what it promises and
what it assumes. The doc comment on each function holds the details. This
page holds the shared contract, so a new loop starts from it.

`spawn_delivery_loops` starts the loops
(`crates/spindle-server/src/lib.rs`). That function also starts the other
background loops (media retention, presence, delayed events, forward
extremities, history retention, gap backfill and partial-state resync).
Those loops follow the same lifetime rule below, but they send nothing
out.

## The rules that every loop follows

1. **Weak references only.** A loop holds the store and every other source
   as `Weak`. It ends on the first pass where an upgrade fails. The router
   always owns the store last, never a loop. A runtime that shuts down
   drops its tasks. If a task of that kind closes the store, it can wait
   forever (#292).
2. **Upgrade to read and write, let go before a request.** A pass reads
   under strong references. It drops them before it sends. It upgrades
   again to record the answer. If the router went in the meantime, the loop
   ends and the row stays for the next start.
3. **At-least-once.** A loop deletes a row or moves a cursor only after the
   peer answered. A crash between the send and the write sends again.
4. **No runtime, no loops.** When no tokio runtime exists, no loop
   starts. That caller gets a router that serves and never sends.
5. **A short tick in every loop.** Each loop scans a bounded prefix on a
   short tick, which finds a retry that fell due. For the appservice loop,
   the tick is also the floor of the retry backoff. That loop also starts a
   pass when the stream moves, when somebody starts or stops typing, and when
   a service has more of the stream to read already. The push loop reads the stream only on the tick, but
   sends the next notification as soon as a gateway answers. The federation
   outbox also starts a pass when `OutboxIndex::enqueue` queues a PDU, when
   `Federation::queue_edu` queues a to-device message, a device or signing key
   update or a typing notice, and when a delivery finishes. Queuing a receipt
   or presence does not start one. An early pass does not end a backoff.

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
| Order | one transaction at a time for each destination | one notification at a time for each device, oldest first | one transaction at a time for each service |
| Tick | `retry_base_ms`, from 25 ms to 500 ms; a pass starts early when a PDU, a to-device message, a key update or typing is queued, or when a delivery finishes | 100 ms (`TICK`) | `retry_base_ms`, from 25 ms to 500 ms; a pass starts early when the stream moves or typing changes, at least 25 ms after the last one that found the stream moved; no wait for a service that is behind the stream |
| Backoff | grows with the outage, up to one day; ends early when the peer sends a request; survives a restart | `retry_base_ms` doubled for each failure, to 64 times the base; kept in memory | `retry_base_ms` doubled for each failure, to 64 times the base; kept in memory |
| Bounds | 64 sends in flight, 48 of them to destinations that are retrying | 64 sends in flight, 48 of them to gateways that are retrying, 16 to one gateway, and 8 for one account to gateways that are not answering yet; 10,000 queued per gateway, oldest dropped first | one transaction in flight for each service |
| Gives up | never; a long outage bounds the queue of a destination that has no patience setting | a notification after 8 failed tries, or at once on a 4xx answer other than 429 | never |
| Ephemeral data | EDUs are not retried | not applicable | an ephemeral-only transaction is dropped, not retried |

`retry_base_ms` is `[federation] retry_base_ms`. All three loops use it,
because one setting for how patient this server is with a peer is one
setting to explain.

### Failure handling

- **A peer is down.** None of the loops marks a peer as disabled. The
  federation outbox and the appservice loop keep trying with a longer wait.
  The push loop drops a notification after 8 tries and keeps the
  gateway.
- **A gateway is slow.** It starts with one request in flight and gains one
  for each answer, up to 16. A failure takes it back to one. Requests that
  fail together count as one failure. Other gateways do not wait for it.
- **A delivery task panics.** The outbox and the push loop treat it as a
  failed delivery: the peer backs off and its rows stay. The appservice loop
  sends inside its own task, so a panic ends that loop until the next start.
  This is a gap, not a promise.
- **A service hangs.** Requests to different services are in flight at the
  same time. A service that takes a request and does not answer holds back
  only its own transactions until the 30 s timeout.
- **A service is busy or backing off when its news comes.** The news does not
  start a pass if no other service could be sent anything, and does not end
  the backoff. A pass that left the service out is made up for when the
  service acknowledges a transaction.
- **A burst.** The first event after a quiet spell goes at once. The rest
  share transactions: the loop rests at least 25 ms, and four times as long as
  the last pass took, but never longer than the tick. A typing notice waits
  25 ms even after a quiet spell, so that one that ends as the message is sent
  goes in the same transaction.
- **A service is far behind.** The appservice loop reads the stream 100
  events at a time for each service. It waits for the tick only when the
  service has reached the end that the loop saw, so a new or returning
  service does not wait between two reads.
  Between two reads that found nothing to send it rests as long as the read
  took, at most 25 ms, so a long history takes at most half of one core.
- **The process stops.** Outbox rows, unsent push rows and cursors are in
  the store. The in-memory state is lost. The push and appservice backoff
  start again. Each queued push notification gets all its tries
  again.

### What a loop assumes

- Nothing closes the store while a pass holds a strong reference.
- The peer answers within the request timeout (30 s for a push gateway).
  If it does not, the loop counts the request as failed.
- An unsent row stays valid until the peer answers it. The transaction ID of the
  outbox comes from the rows it carries, so the peer's replay table absorbs
  a re-send.

## Adding a loop

1. Take `Weak` references and end when one does not upgrade.
2. Read and write under strong references. Drop them before a request.
3. Move a cursor or delete a row only after the answer.
4. Add the loop to `spawn_delivery_loops`, behind the setting that turns it
   on.
5. Extend the table above and the test in `delivery_loops.rs`.

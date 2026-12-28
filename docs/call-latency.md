# Latency while a call rings (#1314)

A phone saw about 1.5 s for `GET /rooms/{roomId}/event/{eventId}` on a cold
connection, and about 1.1 s from the ring event being accepted on the
caller's server to the push arriving on the callee's phone.

**No server timings from those calls have been read yet.** Thus it is not
known how much of either figure is spent on a server. This page says where to
read it. Take the figures from both homeservers, over the time of a test call.

## Fetching one event

The callee's server, series `spindle_http_request_duration_seconds`:

```promql
histogram_quantile(0.95, sum by (le) (rate(
  spindle_http_request_duration_seconds_bucket{route="/_matrix/client/v3/rooms/{room_id}/event/{event_id}"}[5m])))
```

The series starts when the server has the request and leaves out DNS, TCP and
TLS. The other requests sent at the same time took 1.37-1.39 s, which
suggests something they share, such as the cold connection, and not this
route. That is an inference.

## From the ring to the push

Three series each cover a part of the path:

1. The caller's server sends the event to the callee's server:
   `spindle_federation_outbound_transaction_duration_seconds{result="success"}`.
   It times one transaction, from the start of the request (with the lookup of
   the other server) to the answer. So it includes the network between the
   servers and the callee's handling of `/send`. It does not include the wait
   in the outbox, and it is not split by destination or by event.
2. The callee's server takes the transaction in:
   `spindle_http_request_duration_seconds{route="/_matrix/federation/v1/send/{txn_id}"}`.
   It times the whole transaction, which includes the work before the ring is
   committed: signature checks, fetches of keys or missing events,
   authorization and state resolution.
3. The callee's server pushes the event:
   `spindle_push_dispatch_duration_seconds{kind="ring"}`, from commit to the
   gateway's answer. It includes the wait for the delivery loop's tick (up to
   100 ms), the network to the gateway and the gateway's own time. An
   encrypted ring is counted under `kind="other"`, so make the test call in an
   unencrypted room.

```promql
histogram_quantile(0.95, sum by (le) (rate(
  spindle_push_dispatch_duration_seconds_bucket{kind="ring"}[5m])))
```

A quantile covers all the traffic of the series, not the test call alone.

**Do not add these figures and subtract the sum from 1.1 s.** They overlap:
the transaction time (1) contains the callee's `/send` handling (2), and the
push clock (3) starts inside that handling, at the commit. What the series do
not cover is also not all network time. It includes:

- **The wait in the caller's outbox**, which no series measures. A new event
  wakes the outbox, so an idle server sends it without waiting for the poll.
  If a transaction to the callee's server is already in flight, the event
  still waits for it to end, and if that server is backing off, for the
  retry.
- The caller's work between accepting the event and queueing it.
- The path from the gateway through the push provider to the phone.

The callee's work before the commit is server time too. Series 2 gives an
upper limit for it, over all transactions.

## What is known about the 1.1 s

When the calls were made, a new event did not wake the caller's outbox. Up to
500 ms of the roughly 1.1 s could have been the wait for the next poll, and up
to 100 ms the wait for the push loop's tick. This comes from reading the code,
not from a measurement. The time to fetch one event is still unmeasured.

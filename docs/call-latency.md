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
suggests the cold connection and not this route, but that is an inference.

## From the ring to the push

The two homeservers each have a part:

1. The caller's server sends the event to the callee's server:
   `spindle_federation_outbound_transaction_duration_seconds{result="success"}`.
   It times one transaction. It does not include the wait in the outbox, and
   it is not split by destination or by event.
2. The callee's server pushes it:
   `spindle_push_dispatch_duration_seconds{kind="ring"}`, from commit to the
   gateway's answer. An encrypted ring is counted under `kind="other"`.

```promql
histogram_quantile(0.95, sum by (le) (rate(
  spindle_push_dispatch_duration_seconds_bucket{kind="ring"}[5m])))
```

What remains of the 1.1 s is the network between the servers, and the path
from the gateway through the push provider to the phone. The delivery loop's
100 ms tick is a known wait inside part 2.

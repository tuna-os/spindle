# Scale-out entry gate (#693)

Spindle is a single-node server. Horizontal scale-out is not a goal now
([ROADMAP](../ROADMAP.md#deliberately-not-now)). This page is the gate for
that work. It records what the single-node evidence shows today, what it
does not show, and what must exist before anyone starts a distributed design.
It does not propose an architecture. Design questions are in #694 and #695.

The numbers are in [benchmarks.md](benchmarks.md). That page is the source.
This page names a figure only to say which resource it points to.

## Exit criteria and their state

| Criterion | State |
|---|---|
| #21 and #42 are closed with reproducible evidence | Met. Both are closed. The sittings are in `docs/benchmarks/data/`. |
| Each workload names its first exhausted resource and a measured ceiling | Not met. See the table below. |
| A target operator supplies availability, scale and recovery objectives | Not met. See the next section. |
| Evidence shows why one node is insufficient | Not met. No measurement shows that one node fails a stated objective. |

## What the evidence shows for each workload

A "ceiling" here must be a rate at which one resource is full, measured
with a load generator that does not share that resource. The current rigs
run the driver on the server host, so most rows have no ceiling yet.

| Workload | What is measured | First exhausted resource | Ceiling |
|---|---|---|---|
| Message send, many rooms | About 1,700 sends per second on a four-core host over HTTP. The driver shares those cores. | Not known. The in-process probe shows the room registry lock and the fsync were removed as limits. The HTTP rig cannot resolve the next one. | Not published. The rate is a floor. |
| Incremental sync under other traffic | Reads per sync are counted and do not grow with traffic in other rooms. | Not applicable. This is a cost shape, not a rate. | None. |
| Push delivery for a ring | Last phone is told 1.9 s after the ring at 1,000 members. | The 64-notification batch per pass and one gateway round-trip each. | Set by a design constant, not by the host. |
| Call of 100 participants | Join burst seen in 180 ms. A message in a key burst is 12 times later than on an idle room. | Sync response size on three cores. | Not published. One size only. |
| Large room join, state resolution | Compared with four other servers at three rounds. | Not known. | Not published. |
| Storage growth and reopen | Million-event append and reopen are measured. | Not known. | Not published. |
| Federation fan-out | Cells for line 3 of #42 exist. | Not known. | Not published. |
| Media and disk | No measurement. | Not known. | Not published. |

To close the second criterion, each row needs a run with the driver on
another machine. The run raises the load until one resource is full:
CPU, disk write rate, fsync rate, memory, file descriptors, network or
one lock. The report names that resource and records the rate.

## What a target operator must supply

The project accepts an operator report when it has a number for each line. A range
or a word like "high" is not a number.

- **Availability objective.** The fraction of time the service must
  answer, and the window it counts over. State what counts as down.
- **Recovery objectives.** The longest accepted outage after a node
  failure (RTO). The most history that may be lost (RPO). State whether
  a restore from backup meets them.
- **Scale.** Users, rooms, the largest room, and the number of remote
  servers.
- **Traffic shape.** Peak events per second, sync clients online at
  peak, share of media, share of calls.
- **Regional constraints.** Where data must live and where users are.
- **Operating cost.** The highest cost that the operator accepts for the
  deployment.

Today's recovery tools for one node are in [operations.md](operations.md)
and [../runbooks](../runbooks). The report should say if they already meet
the recovery objectives. Design scale-out only for an objective that one
node is unable to reach.

## How to measure a ceiling

1. Put the load generator on a separate host.
2. Pick one workload from the table. Raise the load in steps.
3. Record the rate at each step, and a resource gauge from the
   [metrics](metrics.md) and from the host.
4. Stop when one resource is full and the rate stops rising. Name it.
5. Repeat for at least three rounds. Publish the range. Apply the
   separation rule in [benchmarks.md](benchmarks.md#a-sitting-is-several-rounds).
6. Commit the raw files in `docs/benchmarks/data/` and add the row here.

## Status: deferred

This gate is deferred because no target operator has supplied objectives,
and horizontal scale-out is still not a goal
([ROADMAP](../ROADMAP.md#deliberately-not-now)). The maintainer ruled this
deferral in [#693](https://github.com/tuna-os/spindle/issues/693#issuecomment-7861368798).
Work on the gate resumes, by reopening #693 or filing a new gate issue, when
an operator sends a report that meets
[What a target operator must supply](#what-a-target-operator-must-supply) and
ceilings are measured with the driver on a separate host as in
[How to measure a ceiling](#how-to-measure-a-ceiling).

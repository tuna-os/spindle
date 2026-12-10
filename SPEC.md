# Spindle — a linearized Matrix homeserver

**Status:** design specification, v0.1
**Scope:** a Matrix homeserver whose internal room model is an append-only linear
log rather than a DAG, which speaks the unmodified Matrix Client-Server API to
existing clients and the unmodified Server-Server API to existing homeservers,
and which pays the cost of state resolution only in the narrow cases where a
peer actually forces a fork.

---

The specification is split into three files so that pull requests that
change different sections do not conflict. Section numbers are global:
`§12.1` names section 12.1 whichever file holds it.

| File | Sections |
|---|---|
| [SPEC/core-design.md](SPEC/core-design.md) | 1 Summary, 2 Goals and non-goals, 3 Design thesis, 4 Room classes, 5 Core data model, 6 State without state resolution, 7 Authorization, 8 The ingest pipeline, 9 Fork handling |
| [SPEC/interfaces.md](SPEC/interfaces.md) | 10 Client-Server API compatibility, 11 Federation, 12 Linearized Matrix mode (MSC3995) |
| [SPEC/trust-and-runtime.md](SPEC/trust-and-runtime.md) | 13 Trust model, 14 Storage engine, 15 Concurrency and process model, 16 End-to-end encryption, 17 Operational surface, 18 Performance model, 19 Correctness strategy, 20 Migration and interoperability, 21 Risks and open questions, 22 Roadmap, 23 Prior art, Appendix A glossary |

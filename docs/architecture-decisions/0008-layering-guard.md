# ADR 0008: Guard the HTTP layer boundary with a test

**Status:** Accepted. A test enforces it for the listed modules.

## Evidence

#765 moved every handler out of `routes.rs`, so that part of #539 is
done. Handlers still take `State<AppState>`. Many modules never touch
it, but nothing keeps them that way. One new import of `AppState` in a
domain module would undo the work, and no check would fail.

## Decision

Spindle has three layers:

1. **HTTP layer.** `routes.rs` and the `*_routes.rs` modules. They
   parse requests and build replies. Only this layer may name
   `AppState` or take an axum `State` extractor.
2. **Domain layer.** Modules such as `accounts`, `devices`, `push` and
   `rooms`. They hold the rules.
3. **Infrastructure layer.** Modules such as `config`, `secrets`, `s3`
   and the store crates. They depend on neither of the other layers.

The test `crates/spindle-server/tests/layering.rs` lists the modules
that are already free of HTTP-layer types. It fails when one of them
names `AppState`, `State<` or a routes module.

## Consequences

- A module joins the list when its logic leaves a handler. The list may
  only grow.
- A handler that needs more than a few fields of `AppState` is the next
  step. It should call a domain function that takes only what it uses.
  That work stays open under #498 and #539.
- The test does not check the direction between domain and
  infrastructure. A later change can add that.

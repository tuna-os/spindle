# Your first contribution

This page is the shortest path from a clone to a first merged pull request.
The [contribution guide](../CONTRIBUTING.md) has the rules. The
[developer guide](developer-guide.md) maps the code. This page tells you
what to read, in what order, and what to expect from a review.

## Read in this order

1. [README.md](../README.md) says what Spindle is and where it stands.
2. Read "Workspace at a glance" and "Request and storage path" in the
   [developer guide](developer-guide.md). They show how a request reaches
   the store.
3. [ADR 0001](architecture-decisions/0001-linear-storage-dag-overlay.md)
   explains why a room is a linear log with a DAG overlay. Most of the
   code follows from this decision.
4. [SPEC.md](../SPEC.md) is the full design. Read the part that your
   change touches, not the whole file.

## The model in short

- A room is an append-only log. Events get a position in one linear order.
  Matrix ancestry (`prev_events`) is kept as a separate fact.
- The server builds state from the log, so a read does not replay events.
- The store (fjall) runs inside the server process. A test needs no database and no service.
- Federation uses the same log. Where parent states differ, the core asks
  for a state resolver, and `spindle-server` supplies it.

## Good first changes

These kinds of change are self-contained and have a clear test:

- **A test for a case that has none.** Pick a handler in
  `crates/spindle-server/src/`. Find its test file in
  `crates/spindle-server/tests/`. Add a case for an error path.
- **A documentation fix.** A path, a command or a number that is wrong.
  Run the command on this page's list to prove that the fix is right.
- **A small refactor with a test.** Move code and keep the behavior.
  Show with a test that the behavior is the same.
- **An item from an issue labelled `good first issue`.** These have a
  design in the issue. If there is no such issue, open a new issue and name
  the area that interests you.

Do not start with a new endpoint, a new MSC or a change to state
resolution. Each has extra steps ([maintenance guide](maintenance.md)) and
needs more context.

## Before you open the pull request

Run the gate that the [contribution guide](../CONTRIBUTING.md) lists:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

A full workspace test build is large. While you work, build only the
test file that your change touches:

```sh
cargo test -p spindle-server --test <file-name>
```

Then check this list:

- [ ] The change has a test that fails on the old code.
- [ ] The change does one thing.
- [ ] A new comment says why, not what.
- [ ] A page that you edited is plain prose with short sentences. The
      `Prose` check lints all Markdown.
- [ ] The commit message says what changed and why, and ends with
      `Closes #N`. Sign off each commit with `git commit -s`.

## What a review looks like

A reviewer reads the test first. They ask whether it fails without your
change. Then they read the change.

For a first pull request, a reviewer also:

- walks through the part of the code your change touches, in the pull
  request thread, if you ask;
- tells you which checks are required and which are advisory;
- keeps comments to what blocks the merge, and marks the rest as optional.

A red check is yours to read first. If a failure looks unrelated to your
change, say so in the thread and link the same failure on `main`.

## Getting help

Open an issue, or comment on the issue you picked. Name the file you are
in and what you tried. Do not post credentials, keys or private data.
Report a security problem by the route in [SECURITY.md](../SECURITY.md),
not in an issue.

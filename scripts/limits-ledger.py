#!/usr/bin/env python3
"""Hold contrib/limits/ledger.toml to the router and to the limiter.

    scripts/limits-ledger.py --check

A route that is in no rate limiter was found by reading, one route at a
time, nine times in one week (#953). Nothing failed when a new route
arrived with no limit, because "no limit" was never written down: it was
the absence of a call. The ledger makes it a row. Every route the router
serves has one, and the row either names the limits its handler spends or
says `none` and gives a reason somebody can disagree with.

--check, run in CI, fails when:
  * the router serves a route that has no row;
  * a row names a route the router no longer serves;
  * a row names a limit that `ratelimit.rs` does not define, or one that
    its handler does not reach;
  * a `none` row gives a reason the ledger does not define, or a reason
    with a `sees` list of which its handler reaches no name (a row cannot
    say "only an admin can call it" of a handler that never asks for one).

"Reach" is read out of the source: the handler's own text, and the text
of every function it calls by name, followed through `use`. Method calls
(`value.method()`) are not followed. That is enough here because a limit
is spent by a free function that takes the state, and it errs to the
strict side: a spend this cannot see fails the check and is fixed by
naming the function in a way it can follow.

What this does not prove is on the other side. A handler that reaches a
limit may spend it on one branch only, so a row can say `none` of a route
whose shared helper holds a spend the route never takes; the legacy media
routes are that case, and their rows say why. And no row says a limit is
the right size.

The route list is `coverage-dashboard.py`'s, so the two cannot disagree
about what the router serves. Like that page, it leaves out the fallback
and the routes of a build behind a Cargo feature.

The `state` table is the other half (#961): what a request can make the
server hold. It has one row for each keyspace of `spindle_core::keys` and
one for each collection the server crate keeps behind a lock. A row names
the caps that bound the store, or the function that sweeps it, and the
test that proves the bound; or it says `none` and gives a reason. --check
fails when:
  * a keyspace or a locked collection has no row, or a row names one that
    is gone;
  * a row names a cap that is no constant of the crates and no setting of
    the configuration, a sweep that is no function, or a test that is no
    test;
  * a bounded row names no test and does not say `untested`;
  * a `none` row gives a reason that `[state-reasons]` does not define.

The collections are found by their type: a field or a static whose type
has a lock around a collection, and the collection fields of a struct
that is itself kept in a lock. Test modules and `*tests.rs` files are
left out. The check holds a row to names that exist. It does not prove
that the cap is on the path of every write, and it cannot see a store
that hides behind a type alias; a reviewer reads those.
"""

from __future__ import annotations

import argparse
import importlib
import pathlib
import re
import sys
import tomllib

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
dashboard = importlib.import_module("coverage-dashboard")

LEDGER = REPO / "contrib" / "limits" / "ledger.toml"
CRATES = REPO / "crates"
SOURCE = CRATES / "spindle-server" / "src"
KEYS = CRATES / "spindle-core" / "src" / "keys.rs"
# These two define the limits and so name every one of them. Their text
# is no evidence that a handler spends anything.
DEFINERS = ("ratelimit.rs", "config.rs")


def strip(source: str) -> str:
    """`source` with comments and literals blanked, every offset kept.

    A limit named in a doc comment or a log line is not a spend, and a
    brace inside a string is not a block.
    """
    out = list(source)
    size = len(source)

    def blank(start: int, end: int) -> None:
        for index in range(start, min(end, size)):
            if out[index] != "\n":
                out[index] = " "

    index = 0
    while index < size:
        char = source[index]
        pair = source[index : index + 2]
        after_word = index > 0 and (source[index - 1].isalnum() or source[index - 1] == "_")
        raw = None if after_word else re.match(r'b?r(#*)"', source[index:])
        if pair == "//":
            end = source.find("\n", index)
            end = size if end < 0 else end
        elif pair == "/*":
            depth, end = 1, index + 2
            while end < size and depth:
                if source[end : end + 2] == "/*":
                    depth, end = depth + 1, end + 2
                elif source[end : end + 2] == "*/":
                    depth, end = depth - 1, end + 2
                else:
                    end += 1
        elif raw:
            close = '"' + raw.group(1)
            end = source.find(close, index + raw.end())
            end = size if end < 0 else end + len(close)
        elif char == '"':
            end = index + 1
            while end < size and source[end] != '"':
                end += 2 if source[end] == "\\" else 1
            end += 1
        elif char == "'":
            # A char literal, and not a lifetime: `'a'` closes, `'a` does not.
            literal = re.match(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^\\'])'", source[index:])
            if not literal:
                index += 1
                continue
            end = index + literal.end()
        else:
            index += 1
            continue
        blank(index, end)
        index = end
    return "".join(out)


def functions(text: str) -> list[tuple[str, str]]:
    """(name, text) of every `fn` that has a body, signature included."""
    found = []
    for match in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", text):
        index, depth = match.end(), 0
        # To the body's brace. A `{` inside the parameters or a generic
        # list is a pattern or a const expression, not the body.
        while index < len(text):
            char = text[index]
            if char in "(<[":
                depth += 1
            elif char in ")]" or (char == ">" and text[index - 1] not in "-="):
                depth -= 1
            elif depth <= 0 and char in ";{":
                break
            index += 1
        if index >= len(text) or text[index] == ";":
            continue
        end, depth = index, 0
        while end < len(text):
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            if depth == 0:
                break
            end += 1
        found.append((match.group(1), text[match.start() : end + 1]))
    return found


def use_paths(tree: str, prefix: tuple[str, ...] = ()) -> list[tuple[str, tuple[str, ...]]]:
    """(local name, full path) for every item one `use` tree brings in."""
    tree = tree.strip()
    if "{" not in tree:
        tree, _, alias = tree.partition(" as ")
        path = prefix + tuple(part.strip() for part in tree.split("::") if part.strip())
        if path and path[-1] == "self":
            path = path[:-1]
        return [(alias.strip() or path[-1], path)] if path else []
    head, rest = tree.split("{", 1)
    prefix = prefix + tuple(part.strip() for part in head.split("::") if part.strip())
    paths, depth, item = [], 0, ""
    for char in rest[: rest.rindex("}")] + ",":
        if char == "," and depth == 0:
            paths.extend(use_paths(item, prefix) if item.strip() else [])
            item = ""
            continue
        depth += {"{": 1, "}": -1}.get(char, 0)
        item += char
    return paths


def file_uses(text: str) -> list[str]:
    """The `use` trees at the top level of a file.

    Those inside a block belong to that block. `use super::*` in a file's
    own test module would otherwise make every bare name in the file
    resolve against the whole directory.
    """
    trees, depth, index = [], 0, 0
    statement = re.compile(r"use\s+([^;]+);")
    while index < len(text):
        found = statement.match(text, index) if depth == 0 and text[index] == "u" else None
        if found and (index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_")):
            trees.append(found.group(1))
            index = found.end()
            continue
        depth += {"{": 1, "}": -1}.get(text[index], 0)
        index += 1
    return trees


class Crate:
    """The server crate's functions, and which of them each one calls."""

    CALL = re.compile(r"(?<![.\w])((?:\w+::)*)([a-z_][a-z0-9_]*)\s*(?:::<[^>]*>)?\s*\(")

    def __init__(self, sources: dict[pathlib.Path, str]) -> None:
        self.files = {path: strip(text) for path, text in sources.items()}
        # name -> [(file, text)]; one name can be several functions.
        self.defined: dict[str, list[tuple[pathlib.Path, str]]] = {}
        self.imports: dict[pathlib.Path, dict[str, tuple[str, ...]]] = {}
        for path, text in self.files.items():
            for name, body in functions(text):
                self.defined.setdefault(name, []).append((path, body))
            self.imports[path] = dict(pair for statement in file_uses(text) for pair in use_paths(statement))

    @classmethod
    def read(cls) -> Crate:
        return cls({path: path.read_text() for path in sorted(SOURCE.rglob("*.rs"))})

    def module(self, path: pathlib.Path, segments: tuple[str, ...]) -> list[pathlib.Path]:
        """The files a module path names, seen from `path`."""
        names = [segment for segment in segments if segment not in ("crate", "self")]
        if not names:
            return [path]
        if names[-1] == "super":
            return [other for other in self.files if other.parent == path.parent or other.stem == path.parent.name]
        return [
            other
            for other in self.files
            if other.stem == names[-1] or (other.stem == "mod" and other.parent.name == names[-1])
        ]

    def resolve(self, path: pathlib.Path, qualifier: str, name: str) -> list[tuple[pathlib.Path, str]]:
        """The functions a call to `qualifier::name` in `path` can mean.

        By the rules the compiler uses, as far as text allows: a qualified
        call goes to that module, a bare one to this file or to what this
        file imported under the name. A name that is neither is a local, a
        closure or a tuple struct, and resolves to nothing. Resolving it to
        every function of that name in the crate would join unrelated
        handlers and let a row claim a limit its handler never comes near.
        """
        candidates = self.defined.get(name, [])
        imports = self.imports[path]
        parts = tuple(part for part in qualifier.split("::") if part)
        if parts and parts[-1] == "Self":
            where = [path]
        elif parts and parts[-1][0].isupper():
            return []  # `Type::function`: an associated function, not followed
        elif parts:
            where = self.module(path, imports.get(parts[0], parts[:1]) + parts[1:])
        elif any(file == path for file, _ in candidates):
            where = [path]
        elif name in imports:
            where = self.module(path, imports[name][:-1])
        elif "*" in imports:
            where = self.module(path, imports["*"][:-1])
        else:
            return []
        return [candidate for candidate in candidates if candidate[0] in where]

    def reach(self, path: pathlib.Path, handler: str) -> str:
        """The text of `handler` and of every function it calls, to any depth."""
        seen: dict[tuple[pathlib.Path, str], None] = {}
        queue = self.resolve(path, "", handler)
        while queue:
            file, body = queue.pop()
            if (file, body) in seen or file.name in DEFINERS:
                continue
            seen[(file, body)] = None
            for call in self.CALL.finditer(body):
                queue.extend(self.resolve(file, call.group(1), call.group(2)))
        return "\n".join(body for _, body in seen)


def routed_handlers() -> dict[str, tuple[pathlib.Path, str]]:
    """`METHOD path` -> (file, handler) for every route the router serves.

    The dashboard's scan, kept to the handler names it throws away. The
    two are compared below, so this one cannot quietly see a different
    router.
    """
    handlers = {}
    for source_file in dashboard.route_sources():
        source = source_file.read_text()
        prefixes = dashboard._prefixes_in(source)
        index = 0
        while (index := source.find(".route(", index)) >= 0:
            depth, end = 0, index + len(".route(") - 1
            while True:
                depth += {"(": 1, ")": -1}.get(source[end], 0)
                if depth == 0:
                    break
                end += 1
            call = source[index : end + 1]
            index = end
            path = re.search(r'"([^"]+)"', call).group(1)
            paths = [path]
            if "{prefix}" in path and prefixes:
                path = path.replace("{{", "{").replace("}}", "}")
                paths = [path.replace("{prefix}", prefix) for prefix in prefixes]
            for method, handler in re.findall(r"\b(get|post|put|delete|patch)\(\s*(\w+)\s*\)", call):
                for path in paths:
                    handlers[f"{method.upper()} {path}"] = (source_file, handler)
    served = {f"{method} {path}" for path, methods in dashboard.parse_routes() for method in methods}
    if served != set(handlers):
        odd = sorted(served ^ set(handlers))
        sys.exit(
            "limits-ledger: the dashboard and this script read different routers; "
            f"teach `routed_handlers` the registration behind {odd[:5]}"
        )
    return handlers


def defined_limits(crate: Crate) -> set[str]:
    """Every name a row may put under `spends`, as the handler writes it."""
    limiter = crate.files[SOURCE / "ratelimit.rs"]
    config = crate.files[SOURCE / "config.rs"]
    budgets = limiter[limiter.index("pub enum Budget") :]
    budgets = budgets[: budgets.index("}")]
    settings = config[config.index("pub struct RateLimitConfig") :]
    settings = settings[: settings.index("\n}")]
    return (
        set(re.findall(r"\bpub const ([A-Z][A-Z0-9_]*): Limit\b", limiter))
        | {f"Budget::{variant}" for variant in re.findall(r"^\s*([A-Z]\w*),", budgets, re.MULTILINE)}
        # A count in `[ratelimit]` that a handler turns into a `Limit` of
        # its own; the `Rate` fields are spent through `Budget`.
        | set(re.findall(r"\bpub (\w+): u32\b", settings))
    )


def names(text: str, name: str) -> bool:
    return re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text) is not None


def problems_in(ledger: dict, handlers: dict[str, tuple[pathlib.Path, str]], crate: Crate) -> list[str]:
    rows = ledger.get("routes", {})
    reasons = ledger.get("reasons", {})
    limits = defined_limits(crate)
    problems = []

    for route in sorted(set(handlers) - set(rows)):
        file, handler = handlers[route]
        reached = crate.reach(file, handler)
        spent = sorted(limit for limit in limits if names(reached, limit))
        hint = f"it reaches {', '.join(spent)}" if spent else "it reaches no limit"
        problems.append(f"the router serves `{route}` and the ledger has no row for it ({handler}: {hint})")
    for route in sorted(set(rows) - set(handlers)):
        problems.append(f"the ledger has a row for `{route}`, which the router does not serve")

    for route in sorted(set(rows) & set(handlers)):
        row = rows[route]
        file, handler = handlers[route]
        if sorted(row) not in (["none"], ["spends"]):
            problems.append(f"`{route}` must have `spends` or `none`, and only one of them")
            continue
        reached = crate.reach(file, handler)
        if "spends" in row:
            if not row["spends"]:
                problems.append(f"`{route}` spends an empty list; write `none` and a reason")
            for limit in row["spends"]:
                if limit not in limits:
                    problems.append(f"`{route}` spends {limit}, which ratelimit.rs does not define")
                elif not names(reached, limit):
                    problems.append(f"`{route}` spends {limit}, and its handler {handler} does not reach it")
            continue
        reason = reasons.get(row["none"])
        if reason is None:
            problems.append(f"`{route}` gives the reason {row['none']!r}, which `[reasons]` does not define")
        elif "sees" in reason and not any(names(reached, proof) for proof in reason["sees"]):
            problems.append(
                f"`{route}` gives the reason {row['none']!r}, and its handler {handler} "
                f"does not reach {' or '.join(reason['sees'])}"
            )

    used = {row.get("none") for row in rows.values()}
    for name, reason in sorted(reasons.items()):
        if not reason.get("text", "").strip():
            problems.append(f"the reason {name!r} has no `text`")
        if name not in used:
            problems.append(f"no row gives the reason {name!r}; remove it")
    return problems


LOCK = re.compile(r"\b(?:Mutex|RwLock|OnceLock|LazyLock|DashMap|DashSet)\b")
COLLECTION = re.compile(
    r"\b(?:HashMap|BTreeMap|HashSet|BTreeSet|Vec|VecDeque|BinaryHeap|DashMap|DashSet|IndexMap|LruCache)\b"
)
TEST_MODULE = re.compile(r"#\[cfg\(test\)\]\s*(?:pub(?:\([a-z]+\))?\s+)?mod\s+\w+\s*\{")
TEST = re.compile(
    r"#\[(?:tokio::)?test\b[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?fn\s+(\w+)"
)


def block_end(text: str, opening: int) -> int:
    """The offset of the brace that closes the one at `opening`."""
    depth = 0
    for index in range(opening, len(text)):
        depth += {"{": 1, "}": -1}.get(text[index], 0)
        if depth == 0:
            return index
    return len(text) - 1


def without_tests(text: str) -> str:
    """Stripped `text` with every `#[cfg(test)] mod` block blanked."""
    while found := TEST_MODULE.search(text):
        end = block_end(text, found.end() - 1)
        text = text[: found.start()] + re.sub(r"[^\n]", " ", text[found.start() : end + 1]) + text[end + 1 :]
    return text


def keyspaces(text: str) -> list[str]:
    """`Keyspace::Variant` for every variant of the enum in keys.rs."""
    start = text.index("pub enum Keyspace")
    body = text[text.index("{", start) : block_end(text, text.index("{", start))]
    return [f"Keyspace::{name}" for name in re.findall(r"^\s*([A-Z]\w*)\s*=", strip(body), re.MULTILINE)]


def fields(body: str) -> list[tuple[str, str]]:
    """(name, type) of every field in the body of a struct."""
    found, depth, item = [], 0, ""
    for char in body + ",":
        if char == "," and depth == 0:
            field = re.match(
                r"\s*(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*(.+)$",
                re.sub(r"#\[[^\]]*\]", "", item),
                re.DOTALL,
            )
            if field:
                found.append((field.group(1), " ".join(field.group(2).split())))
            item = ""
            continue
        depth += {"<": 1, "(": 1, "[": 1, ">": -1, ")": -1, "]": -1}.get(char, 0)
        item += char
    return found


def collections(sources: dict[pathlib.Path, str]) -> set[str]:
    """Every collection the server crate keeps behind a lock.

    `file Struct.field` for a field whose type has a lock around a
    collection, `file NAME` for such a static, and `file Struct.field`
    for each collection field of a struct that some field keeps whole
    in a `Mutex` or an `RwLock`. That struct is the one of its name in
    the file of the field, or else each one of its name in the crate.
    """
    found, structs, locked = set(), {}, set()
    for path, text in sources.items():
        if path.stem.endswith("tests"):
            continue
        text = without_tests(strip(text))
        file = path.relative_to(SOURCE).as_posix()
        for match in re.finditer(r"\bstruct\s+(\w+)(?:<[^>{;]*>)?\s*\{", text):
            structs[(file, match.group(1))] = fields(text[match.end() : block_end(text, match.end() - 1)])
        for match in re.finditer(r"\bstatic\s+(?:mut\s+)?(\w+)\s*:\s*([^=;]+)[=;]", text):
            if LOCK.search(match.group(2)) and COLLECTION.search(match.group(2)):
                found.add(f"{file} {match.group(1)}")
    for (file, name), members in structs.items():
        for field, kind in members:
            if LOCK.search(kind) and COLLECTION.search(kind):
                found.add(f"{file} {name}.{field}")
            for inner in re.findall(r"\b(?:Mutex|RwLock)<\s*(?:Option<\s*)?(?:\w+::)*([A-Z]\w*)", kind):
                locked.add((file, inner) if (file, inner) in structs else (None, inner))
    for (file, name), members in structs.items():
        if (file, name) in locked or (None, name) in locked:
            found.update(f"{file} {name}.{field}" for field, kind in members if COLLECTION.search(kind))
    return found


def settings(config: str) -> set[str]:
    """`[section] field` for every setting of a section of the configuration."""
    structs = {}
    for match in re.finditer(r"\bpub struct (\w+)\s*\{", config):
        structs[match.group(1)] = fields(config[match.end() : block_end(config, match.end() - 1)])
    found = set()
    for section, kind in structs.get("Config", []):
        inner = re.sub(r"^Option<\s*(.+?)\s*>$", r"\1", kind)
        found.update(f"[{section}] {field}" for field, _ in structs.get(inner, []))
    return found


class Defined:
    """The names a `state` row may give: caps, sweeps and tests."""

    def __init__(self, sources: dict[pathlib.Path, str], tests: dict[pathlib.Path, str]) -> None:
        code = {path: without_tests(strip(text)) for path, text in sources.items()}
        self.constants = {
            name for text in code.values() for name in re.findall(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:", text)
        }
        config = next((text for path, text in code.items() if path == SOURCE / "config.rs"), "")
        self.settings = settings(config)
        self.functions = {name for text in code.values() for name, _ in functions(text)}
        self.tests = {name for text in list(sources.values()) + list(tests.values()) for name in TEST.findall(text)}

    @classmethod
    def read(cls) -> Defined:
        sources = {path: path.read_text() for path in sorted(CRATES.glob("*/src/**/*.rs"))}
        tests = {path: path.read_text() for path in sorted(CRATES.glob("*/tests/**/*.rs"))}
        return cls(sources, tests)


SHARED_BY = {"source", "account", "device", "room", "origin", "client", "recipient", "all"}
# A cap shared by these lets one writer use it up for the others.
OPEN_TO_ONE = {"all", "room", "recipient"}


def shared_problems(store: str, row: dict, defined: Defined) -> list[str]:
    """What a cap or a sweep row says about who shares it and what happens at the cap."""
    problems = []
    shared, at_cap = row.get("shared_by"), row.get("at_cap")
    if shared not in SHARED_BY:
        problems.append(f"`{store}` must say `shared_by`: one of {', '.join(sorted(SHARED_BY))}")
    allowed = ("expire",) if "sweep" in row else ("refuse", "evict")
    if at_cap not in allowed:
        problems.append(f"`{store}` must say `at_cap` = {' or '.join(allowed)}")
    writer, accepted = row.get("per_writer"), row.get("accepted")
    if shared in OPEN_TO_ONE and at_cap != "expire":
        if (writer is None) == (accepted is None):
            problems.append(
                f"`{store}` is a cap shared by `{shared}` that one writer can use up; "
                "name the `per_writer` limit or give an `accepted` reason, one of them"
            )
    elif writer is not None or accepted is not None:
        problems.append(f"`{store}` is not a cap that one writer can use up, so it needs no `per_writer` or `accepted`")
    if writer is not None and writer not in defined.constants and writer not in defined.settings:
        problems.append(f"`{store}` names the per_writer limit {writer}, which is no constant of the crates and no setting")
    if accepted is not None and not (isinstance(accepted, str) and accepted.strip()):
        problems.append(f"`{store}` has an empty `accepted` reason")
    return problems


def state_problems(ledger: dict, stores: set[str], defined: Defined) -> list[str]:
    rows = ledger.get("state", {})
    reasons = ledger.get("state-reasons", {})
    problems = []

    for store in sorted(stores - set(rows)):
        problems.append(f"the source has the store `{store}` and the ledger has no `state` row for it")
    for store in sorted(set(rows) - stores):
        problems.append(f"the ledger has a `state` row for `{store}`, which the source does not have")

    for store in sorted(set(rows) & stores):
        row = rows[store]
        bound = sorted(set(row) & {"caps", "sweep", "none"})
        if len(bound) != 1 or set(row) - {
            "caps", "sweep", "none", "test", "untested", "shared_by", "at_cap", "per_writer", "accepted",
        }:
            problems.append(f"`{store}` must have `caps`, `sweep` or `none`, and only one of them")
            continue
        if "none" in row:
            if len(row) != 1:
                problems.append(f"`{store}` says `none`, so it can name no test")
            elif row["none"] not in reasons:
                problems.append(f"`{store}` gives the reason {row['none']!r}, which `[state-reasons]` does not define")
            continue
        problems.extend(shared_problems(store, row, defined))
        if "caps" in row and not row["caps"]:
            problems.append(f"`{store}` has an empty list of caps; write `none` and a reason")
        for cap in row.get("caps", []):
            if cap not in defined.constants and cap not in defined.settings:
                problems.append(f"`{store}` names the cap {cap}, which is no constant of the crates and no setting")
        if "sweep" in row and row["sweep"] not in defined.functions:
            problems.append(f"`{store}` names the sweep {row['sweep']}, which is no function of the crates")
        if ("test" in row) == (row.get("untested") is True):
            problems.append(f"`{store}` must name the `test` that proves its bound, or say `untested = true`")
        elif "test" in row and row["test"] not in defined.tests:
            problems.append(f"`{store}` names the test {row['test']}, which is no test of the crates")

    used = {row.get("none") for row in rows.values()}
    for name, reason in sorted(reasons.items()):
        if not reason.get("text", "").strip():
            problems.append(f"the state reason {name!r} has no `text`")
        if name not in used:
            problems.append(f"no `state` row gives the reason {name!r}; remove it")
    return problems


def stores_in_source() -> set[str]:
    sources = {path: path.read_text() for path in sorted(SOURCE.rglob("*.rs"))}
    return set(keyspaces(KEYS.read_text())) | collections(sources)


def check() -> int:
    with LEDGER.open("rb") as handle:
        ledger = tomllib.load(handle)
    handlers = routed_handlers()
    stores = stores_in_source()
    problems = problems_in(ledger, handlers, Crate.read()) + state_problems(ledger, stores, Defined.read())
    for problem in problems:
        print(f"limits-ledger: {problem}", file=sys.stderr)
    if problems:
        return 1
    limited = sum(1 for row in ledger["routes"].values() if "spends" in row)
    print(f"limits-ledger: {len(handlers)} routes in the ledger, {limited} spend a limit, every row backed")
    state = ledger["state"].values()
    bounded = sum(1 for row in state if "none" not in row)
    untested = sum(1 for row in state if row.get("untested"))
    print(
        f"limits-ledger: {len(stores)} stores in the ledger, {bounded} have a cap or a sweep "
        f"({untested} of them with no test), {len(stores) - bounded} have none"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", required=True)
    parser.parse_args()
    return check()


if __name__ == "__main__":
    sys.exit(main())

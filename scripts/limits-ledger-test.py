#!/usr/bin/env python3
"""Tests for `limits-ledger.py`, run in CI as a plain script.

No pytest, for the reason complement-check-test.py gives: plain asserts
and a non-zero exit read the same way in a CI log.

The check is a rule about a call that is missing, so every way it could
come to pass a ledger that is wrong is held here: a route with no row, a
row that outlived its route, a limit the handler never comes near, and a
reason whose proof the handler does not hold. The source reader is held
to the two mistakes that would make those checks meaningless -- joining
handlers through a name they only happen to share, and counting a limit
that is named in a comment or in the file that defines it.

The `state` table is held the same way: a store with no row, a row that
outlived its store, a cap, a sweep or a test that does not exist, and a
bounded row that names no test without saying so. The reader of the
stores is held to what it must find (a locked collection, a static, a
collection inside a locked struct) and to what it must leave alone (a
field with no lock, a comment, a test module).

Usage: python3 scripts/limits-ledger-test.py
"""

from __future__ import annotations

import copy
import importlib.util
import pathlib
import sys
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("limits_ledger", HERE / "limits-ledger.py")
ledger = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = ledger
spec.loader.exec_module(ledger)

SOURCE = ledger.SOURCE

# A crate small enough to read: one limited handler that spends through a
# helper in another module, one admin handler, one that asks for nobody.
RATELIMIT = """
pub const LOGIN_PER_SOURCE: Limit = Limit::new(5, Duration::from_secs(60));
pub enum Budget {
    /// A send.
    Message,
    Join,
}
pub(crate) fn limit_write(state: &AppState, class: Budget) -> Result<(), E> {
    let all = [Budget::Message, Budget::Join];
    Ok(())
}
"""
CONFIG = """
pub struct RateLimitConfig {
    pub enabled: bool,
    pub rings_per_minute: u32,
    pub messages: Rate,
}
"""
ROUTES = """
use crate::ratelimit::{Budget, limit_write};
use crate::web;

async fn send(State(state): State<AppState>, Authenticated(who): Authenticated) -> R {
    limit_write(&state, Budget::Message)?;
    Ok(())
}

async fn login(State(state): State<AppState>) -> R {
    web::spend(&state)
}

async fn users(State(state): State<AppState>, _admin: AdminActor) -> R {
    // LOGIN_PER_SOURCE is not spent here, whatever this comment says.
    let label = "Budget::Message";
    Ok(())
}

async fn open(State(state): State<AppState>) -> R {
    let refused = |reason: &str| reason.len();
    refused("no")
}

#[cfg(test)]
mod tests {
    use super::*;
}
"""
WEB = """
use crate::ratelimit::LOGIN_PER_SOURCE;

pub(crate) fn spend(state: &AppState) -> R {
    state.limiter.check("source", LOGIN_PER_SOURCE)
}
"""
# `open` calls a closure named `refused`. This file has a function of that
# name which spends a limit; the two have nothing to do with each other.
OTHER = """
use crate::ratelimit::{Budget, limit_write};

pub(crate) fn refused(state: &AppState) -> R {
    limit_write(state, Budget::Join)
}
"""


def crate() -> object:
    return ledger.Crate(
        {
            SOURCE / "ratelimit.rs": RATELIMIT,
            SOURCE / "config.rs": CONFIG,
            SOURCE / "routes.rs": ROUTES,
            SOURCE / "web.rs": WEB,
            SOURCE / "other.rs": OTHER,
        }
    )


HANDLERS = {
    "PUT /send": (SOURCE / "routes.rs", "send"),
    "POST /login": (SOURCE / "routes.rs", "login"),
    "GET /users": (SOURCE / "routes.rs", "users"),
    "GET /open": (SOURCE / "routes.rs", "open"),
}
GOOD = {
    "reasons": {
        "admin": {"text": "Only a server admin can call it.", "sees": ["AdminActor"]},
        "open": {"text": "It needs no account."},
    },
    "routes": {
        "PUT /send": {"spends": ["Budget::Message"]},
        "POST /login": {"spends": ["LOGIN_PER_SOURCE"]},
        "GET /users": {"none": "admin"},
        "GET /open": {"none": "open"},
    },
}


def problems(change) -> list[str]:
    book = copy.deepcopy(GOOD)
    change(book)
    return ledger.problems_in(book, HANDLERS, crate())


def test_a_ledger_that_matches_the_code_passes() -> None:
    assert problems(lambda book: None) == []


def test_a_route_with_no_row_fails_and_says_what_it_reaches() -> None:
    found = problems(lambda book: book["routes"].pop("POST /login"))
    assert len(found) == 1, found
    assert "`POST /login`" in found[0] and "no row" in found[0]
    # The message does the reading for whoever adds the row.
    assert "it reaches LOGIN_PER_SOURCE" in found[0], found[0]
    found = problems(lambda book: book["routes"].pop("GET /open"))
    assert "it reaches no limit" in found[0], found[0]


def test_a_row_for_a_route_that_is_gone_fails() -> None:
    found = problems(lambda book: book["routes"].update({"GET /gone": {"none": "open"}}))
    assert found == ["the ledger has a row for `GET /gone`, which the router does not serve"], found


def test_a_limit_the_handler_does_not_reach_fails() -> None:
    # The claim that would hide an unlimited route: a real limit, on a
    # handler that never spends it.
    found = problems(lambda book: book["routes"].update({"GET /open": {"spends": ["Budget::Message"]}}))
    assert len(found) == 2 and "does not reach it" in found[0], found
    # ...and `open` no longer being cited is reported with it.
    assert "no row gives the reason 'open'" in found[1], found


def test_a_limit_that_is_not_defined_fails() -> None:
    found = problems(lambda book: book["routes"].update({"PUT /send": {"spends": ["Budget::Missing"]}}))
    assert found == ["`PUT /send` spends Budget::Missing, which ratelimit.rs does not define"], found


def test_a_reason_needs_its_proof() -> None:
    # "Only an admin" of a handler that takes no admin.
    found = problems(lambda book: book["routes"].update({"GET /open": {"none": "admin"}}))
    assert len(found) == 2 and "does not reach AdminActor" in found[0], found
    found = problems(lambda book: book["routes"].update({"GET /open": {"none": "because"}}))
    assert "which `[reasons]` does not define" in found[0], found


def test_a_row_says_one_thing() -> None:
    both = {"spends": ["Budget::Message"], "none": "open"}
    found = problems(lambda book: book["routes"].update({"PUT /send": both}))
    assert found == ["`PUT /send` must have `spends` or `none`, and only one of them"], found
    found = problems(lambda book: book["routes"].update({"PUT /send": {"spends": []}}))
    assert "empty list" in found[0], found


def test_a_reason_nobody_gives_and_one_with_no_text_fail() -> None:
    found = problems(lambda book: book["reasons"].update({"spare": {"text": "Nobody cites it."}}))
    assert found == ["no row gives the reason 'spare'; remove it"], found
    found = problems(lambda book: book["reasons"]["open"].update({"text": " "}))
    assert found == ["the reason 'open' has no `text`"], found


def test_the_limits_are_read_from_the_limiter() -> None:
    assert ledger.defined_limits(crate()) == {
        "LOGIN_PER_SOURCE",
        "Budget::Message",
        "Budget::Join",
        "rings_per_minute",
    }


def test_reach_follows_imports_and_nothing_else() -> None:
    code = crate()
    routes = SOURCE / "routes.rs"
    # Through `use crate::web;` and a qualified call.
    assert "LOGIN_PER_SOURCE" in code.reach(routes, "login")
    # A comment and a string are not a spend.
    users = code.reach(routes, "users")
    assert "LOGIN_PER_SOURCE" not in users and "Budget::Message" not in users, users
    # `refused` is a closure in `open`; other.rs's function of that name
    # is not what it calls. Nor does the test module's `use super::*`
    # make every bare name resolve against the directory.
    assert "Budget::Join" not in code.reach(routes, "open")
    # The limiter's own text names every budget, and is not evidence.
    assert "Budget::Join" not in code.reach(routes, "send")


def test_strip_keeps_code_and_offsets() -> None:
    source = 'fn a<\'x>(s: &\'x str) { let c = \'}\'; let t = r#"}"#; /* } */ b("}") } // }\n'
    stripped = ledger.strip(source)
    assert len(stripped) == len(source)
    assert stripped.count("}") == 1 and stripped.count("{") == 1, stripped
    assert "'x" in stripped, "a lifetime is not a char literal"


def test_a_function_body_starts_after_its_signature() -> None:
    text = ledger.strip(
        """
fn first(State(state): State<AppState>, Path(Ids { room, user }): Path<Ids>) -> Result<(), E>
where
    E: From<Error>,
{
    inner()
}
fn declared(x: u32);
fn second() -> impl Fn(u32) -> u32 { |x| x }
"""
    )
    found = dict(ledger.functions(text))
    assert sorted(found) == ["first", "second"], sorted(found)
    assert "inner()" in found["first"] and "second" not in found["first"]


def test_use_trees() -> None:
    paths = dict(ledger.use_paths("crate::{ratelimit::{self, Budget, limit_write as spend}, web}"))
    assert paths == {
        "ratelimit": ("crate", "ratelimit"),
        "Budget": ("crate", "ratelimit", "Budget"),
        "spend": ("crate", "ratelimit", "limit_write"),
        "web": ("crate", "web"),
    }, paths
    assert ledger.file_uses("use a::b;\nmod tests {\n    use super::*;\n}\nuse c::{d, e};\n") == ["a::b", "c::{d, e}"]


# The state half: an enum of keyspaces, and a crate with one collection of
# each kind the reader must find and one of each kind it must leave alone.
KEYSPACES = """
/// Every keyspace. `Gone = 0x7f` in a comment is no variant.
#[repr(u8)]
pub enum Keyspace {
    /// `(room_id, li)` -> log entry.
    Log = 0x01,
    /// A stored filter.
    Filter = 0x12,
}

pub fn filter(user: &str) -> Vec<u8> {
    vec![Keyspace::Filter as u8]
}
"""
STORES = """
pub struct Federation {
    /// `seen: Mutex<HashMap<String, u8>>` in a comment is no field.
    negative: std::sync::Mutex<HashMap<String, Instant>>,
    slots: tokio::sync::Semaphore,
    names: Vec<String>,
    table: Mutex<Table>,
    #[allow(dead_code)]
    pub(crate) codes: Arc<RwLock<BTreeMap<(String, u64), Value>>>,
}

struct Table {
    connections: HashMap<String, u64>,
    swept: Instant,
}

static CACHE: Mutex<Option<HashMap<String, Arc<Value>>>> = Mutex::new(None);
const MAX_ORIGINS: usize = 8;

fn sweep_expired(table: &mut Table) {
    table.connections.clear();
}

#[cfg(test)]
mod tests {
    struct Fake {
        seen: Mutex<Vec<String>>,
    }
    const ONLY_IN_TESTS: usize = 1;

    #[test]
    fn the_negative_cache_is_bounded() {}

    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::too_many_lines)]
    async fn an_expired_connection_goes() {}

    fn a_helper_is_no_test() {}
}
"""
# A struct named `Table` that nothing locks in its own file, and that the
# lock in stores.rs does not mean.
ELSEWHERE = """
struct Table {
    rows: Vec<String>,
}
struct Holder {
    state: Mutex<State>,
}
"""
STATE_CONFIG = """
pub struct Config {
    pub limits: LimitsConfig,
    pub email: Option<EmailConfig>,
    pub name: String,
}
pub struct LimitsConfig {
    /// Filters one user may hold.
    #[serde(default = "default_filters")]
    pub filters_per_user: usize,
}
pub struct EmailConfig {
    pub tokens_per_hour: u32,
}
"""
STATE_SOURCES = {
    SOURCE / "stores.rs": STORES,
    SOURCE / "elsewhere.rs": ELSEWHERE,
    SOURCE / "config.rs": STATE_CONFIG,
    SOURCE / "stores_tests.rs": "struct Rig { asked: Mutex<Vec<String>> }\n",
}
STATE_TESTS = {
    ledger.CRATES / "spindle-server" / "tests" / "filters.rs": "#[tokio::test]\nasync fn the_filter_cap_refuses() {}\n"
}
STORES_FOUND = {
    "Keyspace::Log",
    "Keyspace::Filter",
    "stores.rs Federation.negative",
    "stores.rs Federation.codes",
    "stores.rs Table.connections",
    "stores.rs CACHE",
}
GOOD_STATE = {
    "state-reasons": {
        "history": {"text": "It holds the events of a room."},
        "follows": {"text": "It has one entry for each row of another store."},
    },
    "state": {
        "Keyspace::Log": {"none": "history"},
        "Keyspace::Filter": {
            "caps": ["[limits] filters_per_user"],
            "shared_by": "account",
            "at_cap": "refuse",
            "test": "the_filter_cap_refuses",
        },
        "stores.rs Federation.negative": {
            "caps": ["MAX_ORIGINS"],
            "shared_by": "all",
            "at_cap": "refuse",
            "per_writer": "MAX_ORIGINS",
            "test": "the_negative_cache_is_bounded",
        },
        "stores.rs Federation.codes": {"none": "follows"},
        "stores.rs Table.connections": {
            "sweep": "sweep_expired",
            "shared_by": "device",
            "at_cap": "expire",
            "test": "an_expired_connection_goes",
        },
        "stores.rs CACHE": {
            "caps": ["MAX_ORIGINS"],
            "shared_by": "all",
            "at_cap": "evict",
            "accepted": "A cache. A lost entry costs one fetch.",
            "untested": True,
        },
    },
}


def state_problems(change) -> list[str]:
    book = copy.deepcopy(GOOD_STATE)
    change(book)
    return ledger.state_problems(book, STORES_FOUND, ledger.Defined(STATE_SOURCES, STATE_TESTS))


def test_the_stores_are_read_from_the_source() -> None:
    assert ledger.keyspaces(KEYSPACES) == ["Keyspace::Log", "Keyspace::Filter"]
    # A lock around a collection, a static, and the collection of a struct
    # that a field keeps in a lock. Not: a field with no lock, a field with
    # no collection, a comment, a test module, a `*tests.rs` file, or the
    # struct of the same name in a file that does not lock it.
    assert ledger.collections(STATE_SOURCES) == {store for store in STORES_FOUND if not store.startswith("Keyspace::")}
    # With no struct of that name in the locking file, each one in the
    # crate is meant: the reader cannot tell them apart, so it asks for both.
    apart = {
        SOURCE / "a.rs": "struct A { table: RwLock<Table> }\n",
        SOURCE / "b.rs": "struct Table { rows: Vec<u8> }\n",
    }
    assert ledger.collections(apart) == {"b.rs Table.rows"}


def test_the_names_a_state_row_may_give_are_read_from_the_source() -> None:
    defined = ledger.Defined(STATE_SOURCES, STATE_TESTS)
    assert defined.constants == {"MAX_ORIGINS"}, defined.constants
    assert defined.settings == {
        "[limits] filters_per_user",
        "[email] tokens_per_hour",
    }, defined.settings
    assert defined.functions == {"sweep_expired"}, defined.functions
    assert defined.tests == {
        "the_negative_cache_is_bounded",
        "an_expired_connection_goes",
        "the_filter_cap_refuses",
    }, defined.tests


def test_a_state_table_that_matches_the_code_passes() -> None:
    assert state_problems(lambda book: None) == []


def test_a_store_with_no_row_and_a_row_with_no_store_fail() -> None:
    found = state_problems(lambda book: book["state"].pop("Keyspace::Filter"))
    assert found == ["the source has the store `Keyspace::Filter` and the ledger has no `state` row for it"], found
    found = state_problems(lambda book: book["state"].pop("stores.rs Table.connections"))
    assert found == [
        "the source has the store `stores.rs Table.connections` and the ledger has no `state` row for it"
    ], found
    found = state_problems(lambda book: book["state"].update({"Keyspace::Gone": {"none": "history"}}))
    assert found == ["the ledger has a `state` row for `Keyspace::Gone`, which the source does not have"], found


def test_a_cap_a_sweep_or_a_test_that_does_not_exist_fails() -> None:
    row = "stores.rs Federation.negative"
    found = state_problems(lambda book: book["state"][row].update({"caps": ["MAX_ORIGINS", "MAX_NOTHING"]}))
    assert found == [f"`{row}` names the cap MAX_NOTHING, which is no constant of the crates and no setting"], found
    # A constant that only a test module defines bounds nothing.
    found = state_problems(lambda book: book["state"][row].update({"caps": ["ONLY_IN_TESTS"]}))
    assert len(found) == 1 and "names the cap ONLY_IN_TESTS" in found[0], found
    found = state_problems(lambda book: book["state"]["Keyspace::Filter"].update({"caps": ["[limits] filters"]}))
    assert len(found) == 1 and "names the cap [limits] filters," in found[0], found
    row = "stores.rs Table.connections"
    found = state_problems(lambda book: book["state"][row].update({"sweep": "sweep_nothing"}))
    assert found == [f"`{row}` names the sweep sweep_nothing, which is no function of the crates"], found
    # A function that is not under a test attribute proves nothing.
    found = state_problems(lambda book: book["state"][row].update({"test": "a_helper_is_no_test"}))
    assert found == [f"`{row}` names the test a_helper_is_no_test, which is no test of the crates"], found


def test_a_bounded_row_names_its_test_or_says_it_has_none() -> None:
    row = "stores.rs Federation.negative"
    wanted = [f"`{row}` must name the `test` that proves its bound, or say `untested = true`"]
    found = state_problems(lambda book: book["state"][row].pop("test"))
    assert found == wanted, found
    found = state_problems(lambda book: book["state"][row].update({"untested": True}))
    assert found == wanted, found
    found = state_problems(lambda book: book["state"]["stores.rs CACHE"].update({"untested": False}))
    assert found == ["`stores.rs CACHE` must name the `test` that proves its bound, or say `untested = true`"], found


def test_a_state_row_says_one_thing() -> None:
    row = "Keyspace::Filter"
    one = [f"`{row}` must have `caps`, `sweep` or `none`, and only one of them"]
    found = state_problems(lambda book: book["state"][row].update({"sweep": "sweep_expired"}))
    assert found == one, found
    found = state_problems(lambda book: book["state"].update({row: {"test": "the_filter_cap_refuses"}}))
    assert found == one, found
    found = state_problems(lambda book: book["state"][row].update({"cap": "MAX_ORIGINS"}))
    assert found == one, found
    found = state_problems(lambda book: book["state"][row].update({"caps": []}))
    assert found == [f"`{row}` has an empty list of caps; write `none` and a reason"], found
    found = state_problems(lambda book: book["state"]["Keyspace::Log"].update({"test": "the_filter_cap_refuses"}))
    assert found == ["`Keyspace::Log` says `none`, so it can name no test"], found


def test_a_cap_says_who_shares_it_and_what_happens_at_the_cap() -> None:
    row = "Keyspace::Filter"
    shared = f"`{row}` must say `shared_by`: one of {', '.join(sorted(ledger.SHARED_BY))}"
    found = state_problems(lambda book: book["state"][row].pop("shared_by"))
    assert found == [shared], found
    found = state_problems(lambda book: book["state"][row].update({"shared_by": "everyone"}))
    assert found == [shared], found
    found = state_problems(lambda book: book["state"][row].pop("at_cap"))
    assert found == [f"`{row}` must say `at_cap` = refuse or evict"], found
    # A sweep expires; it has no count to refuse at.
    found = state_problems(lambda book: book["state"][row].update({"at_cap": "expire"}))
    assert found == [f"`{row}` must say `at_cap` = refuse or evict"], found
    found = state_problems(lambda book: book["state"]["stores.rs Table.connections"].update({"at_cap": "refuse"}))
    assert found == ["`stores.rs Table.connections` must say `at_cap` = expire"], found


def test_a_cap_that_one_writer_can_use_up_names_its_per_writer_limit() -> None:
    row = "stores.rs Federation.negative"
    wanted = [
        f"`{row}` is a cap shared by `all` that one writer can use up; "
        "name the `per_writer` limit or give an `accepted` reason, one of them"
    ]
    found = state_problems(lambda book: book["state"][row].pop("per_writer"))
    assert found == wanted, found
    found = state_problems(lambda book: book["state"][row].update({"accepted": "A cache."}))
    assert found == wanted, found
    found = state_problems(lambda book: book["state"][row].update({"per_writer": "MAX_NOTHING"}))
    assert len(found) == 1 and "names the per_writer limit MAX_NOTHING" in found[0], found
    found = state_problems(lambda book: book["state"][row].update({"per_writer": "[limits] filters_per_user"}))
    assert found == [], found
    # Who shares the cap decides: a cap for each account needs neither.
    found = state_problems(lambda book: book["state"][row].update({"shared_by": "account"}))
    assert found == [f"`{row}` is not a cap that one writer can use up, so it needs no `per_writer` or `accepted`"], found
    found = state_problems(lambda book: book["state"][row].update({"shared_by": "room", "per_writer": ""}))
    assert len(found) == 1 and "names the per_writer limit " in found[0], found
    found = state_problems(lambda book: book["state"]["stores.rs CACHE"].update({"accepted": " "}))
    assert found == ["`stores.rs CACHE` has an empty `accepted` reason"], found
    found = state_problems(lambda book: book["state"]["stores.rs CACHE"].pop("accepted"))
    assert len(found) == 1 and "that one writer can use up" in found[0], found


def test_a_state_reason_is_defined_cited_and_has_text() -> None:
    found = state_problems(lambda book: book["state"].update({"Keyspace::Log": {"none": "because"}}))
    assert found[0] == "`Keyspace::Log` gives the reason 'because', which `[state-reasons]` does not define", found
    assert found[1:] == ["no `state` row gives the reason 'history'; remove it"], found
    found = state_problems(lambda book: book["state-reasons"]["follows"].update({"text": ""}))
    assert found == ["the state reason 'follows' has no `text`"], found


def test_the_repository_passes() -> None:
    assert ledger.check() == 0


def test_the_repository_state_table_is_held_to_the_real_source() -> None:
    with ledger.LEDGER.open("rb") as handle:
        real = tomllib.load(handle)
    stores = ledger.stores_in_source()
    defined = ledger.Defined.read()

    def with_change(change) -> list[str]:
        book = copy.deepcopy(real)
        change(book)
        return ledger.state_problems(book, stores, defined)

    negative = "federation.rs Federation.negative"
    assert real["state"][negative]["caps"] == ["MAX_KEY_FETCH_ORIGINS"], real["state"][negative]
    found = with_change(lambda book: book["state"].pop(negative))
    assert found == [f"the source has the store `{negative}` and the ledger has no `state` row for it"], found
    found = with_change(lambda book: book["state"].pop("Keyspace::ToDevice"))
    assert found == ["the source has the store `Keyspace::ToDevice` and the ledger has no `state` row for it"], found
    found = with_change(lambda book: book["state"][negative].update({"caps": ["MAX_KEY_FETCH_ORIGIN"]}))
    assert len(found) == 1 and "names the cap MAX_KEY_FETCH_ORIGIN," in found[0], found
    found = with_change(lambda book: book["state"][negative].update({"test": "no_such_test"}))
    assert len(found) == 1 and "names the test no_such_test" in found[0], found


def test_the_repository_ledger_is_held_to_the_real_router() -> None:
    # The same three failures, on the real tree: the check is only worth
    # its CI step if the real ledger cannot drift either.
    with ledger.LEDGER.open("rb") as handle:
        real = tomllib.load(handle)
    handlers = ledger.routed_handlers()
    code = ledger.Crate.read()

    def with_change(change) -> list[str]:
        book = copy.deepcopy(real)
        change(book)
        return ledger.problems_in(book, handlers, code)

    login = "POST /_matrix/client/v3/login"
    whoami = "GET /_matrix/client/v3/account/whoami"
    assert real["routes"][login] == {"spends": ["FAILED_LOGIN_PER_ACCOUNT", "FAILED_LOGIN_PER_SOURCE"]}
    found = with_change(lambda book: book["routes"].pop(login))
    assert len(found) == 1 and "FAILED_LOGIN_PER_ACCOUNT, FAILED_LOGIN_PER_SOURCE" in found[0], found
    found = with_change(lambda book: book["routes"].update({whoami: {"spends": ["Budget::Message"]}}))
    assert found == [f"`{whoami}` spends Budget::Message, and its handler whoami does not reach it"], found
    found = with_change(lambda book: book["routes"].update({whoami: {"none": "admin"}}))
    assert found == [f"`{whoami}` gives the reason 'admin', and its handler whoami does not reach AdminActor"], found


def main() -> int:
    tests = [value for name, value in sorted(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
        print(f"ok {test.__name__}")
    print(f"limits-ledger-test: {len(tests)} passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

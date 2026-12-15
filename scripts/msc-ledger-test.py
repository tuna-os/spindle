#!/usr/bin/env python3
"""Tests for the MSC upkeep reports in `scripts/msc-ledger.py`, run in CI
as a plain script.

No pytest, and no new dependency for it, because this repository has no
Python test harness and one test file is not the reason to acquire one. Plain
asserts and a non-zero exit read the same way in a CI log.

What is worth testing here is narrow but real: discovery is the step that
decides whether a merged MSC becomes a tracking issue, and a wrong verdict
is either spam in the tracker or a spec change Spindle never hears about.
The network calls are not tested -- the classification of a fetched
proposal is. Every case below is a real MSC, checked against the proposals
repository and the spec changelog on 2026-12-09:

* MSC4323 (user suspension endpoints) is cited under Client-Server API
  in spec v1.18: a homeserver change, whatever its labels say.
* MSC4183 (submitToken error codes) carries the A-Client Server label
  yet is cited under Identity Service API in v1.18: the changelog
  section, not the label, decides.
* MSC2545 (image packs) has no area label at all and is still cited
  under Client-Server API in v1.19: no label must not mean no issue.
* MSC4452 (preview URL capability) is merged but unreleased, so no
  changelog cites it yet: the label plus the endpoint it names decide.
* MSC4313 (HTML `<ol>` start attribute) is also labelled A-Client Server
  but names no server endpoint: a human reads it, the workflow does not
  file it.

Usage: python3 scripts/msc-ledger-test.py
"""

from __future__ import annotations

import importlib.util
import io
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "msc-ledger.py"


def load_module():
    """Import the script under test, whose name is not an identifier."""
    spec = importlib.util.spec_from_file_location("msc_ledger", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(name: str, got, want) -> None:
    if got != want:
        print(f"FAIL {name}: got {got!r}, want {want!r}")
        sys.exit(1)
    print(f"ok {name}")


def check_upstream(ledger) -> None:
    entries = [
        {"number": 4210, "title": "Legacy mentions", "status": "served", "stable": "1.17"},
        {"number": 4423, "title": "Room directory order", "status": "served", "merged": True},
        {"number": 4452, "title": "Preview URL capability", "status": "served"},
        {"number": 4492, "title": "Directionless tokens", "status": "served", "merged": True},
    ]
    releases = [
        {"tag_name": "v1.20-rc.1", "prerelease": True, "body": "## Client-Server API\n- MSC4452"},
        {"tag_name": "v1.19", "body": "## Client-Server API\n- MSC4423"},
        {"tag_name": "v1.17", "body": "## Client-Server API\n- MSC4210"},
    ]
    merged = {"merged": True, "state": "closed", "labels": []}
    output = io.StringIO()
    with (
        patch.object(ledger, "github_pages", return_value=releases),
        patch.object(ledger, "github", return_value=merged),
        redirect_stdout(output),
    ):
        status = ledger.upstream(entries)
    check("upstream report exit", status, 0)
    check(
        "upstream findings distinguish released and merged MSCs",
        [line for line in output.getvalue().splitlines() if line.startswith("- MSC")],
        [
            '- MSC4423 (Room directory order) is cited in Matrix v1.19: check for a stable spelling and record `stable = "1.19"`',
            "- MSC4452 (Preview URL capability) has merged upstream but no spec release cites it: record `merged = true`",
        ],
    )
    with patch.object(ledger, "github_pages", return_value=None), redirect_stderr(io.StringIO()):
        status = ledger.upstream(entries)
    check("unreadable releases fail the upstream report", status, 1)


def main() -> int:
    ledger = load_module()
    check_upstream(ledger)

    # A new proposal adds exactly one file named after its own number.
    # An amendment edits an old file, or a file of another number.
    check(
        "new proposal file",
        ledger.is_new_proposal(
            [{"filename": "proposals/4323-suspend-user.md", "status": "added"}], 4323
        ),
        True,
    )
    check(
        "amendment to an old proposal",
        ledger.is_new_proposal(
            [{"filename": "proposals/4143-matrix-rtc.md", "status": "modified"}], 4520
        ),
        False,
    )
    check(
        "moved content keeps the old number",
        ledger.is_new_proposal(
            [{"filename": "proposals/4519-rtc-membership.md", "status": "added"}], 4520
        ),
        False,
    )
    check(
        "no files at all",
        ledger.is_new_proposal([], 4323),
        False,
    )

    # The changelog is the source for the stable version and the section
    # that decides relevance. A clarification that cites an old MSC under
    # a section still counts: the MSC is in that part of the spec.
    releases = [
        {
            "tag_name": "v1.19",
            "body": (
                "## Client-Server API\n\n"
                "* [MSC2545: Image packs](https://github.com/matrix-org/"
                "matrix-spec-proposals/pull/2545)\n\n"
                "## Identity Service API\n\n"
                "* [MSC4183: submitToken error codes](https://github.com/"
                "matrix-org/matrix-spec-proposals/pull/4183)\n"
            ),
        },
        {
            "tag_name": "v1.18",
            "body": (
                "## Client-Server API\n\n"
                "* [MSC4323: User suspension](https://github.com/matrix-org/"
                "matrix-spec-proposals/pull/4323)\n"
            ),
        },
    ]
    changelog = ledger.parse_changelog(releases)
    check("changelog MSC2545", changelog.get(2545), ("1.19", "Client-Server API"))
    check("changelog MSC4183", changelog.get(4183), ("1.19", "Identity Service API"))
    check("changelog MSC4323", changelog.get(4323), ("1.18", "Client-Server API"))
    check("changelog misses nothing cited", 9999 in changelog, False)

    # Tier A: the changelog section is the first word, not the last.
    # The proposal text must also ask the server for something.
    check(
        "MSC4323 is a homeserver change",
        ledger.classify(
            ["A-Client Server", "A-Safety"],
            ("1.18", "Client-Server API"),
            "The server exposes PUT /_matrix/client/v1/admin/suspend/{userId}.",
        )[0],
        "homeserver",
    )
    check(
        "MSC4183 is not, despite its label",
        ledger.classify(["A-Client Server"], ("1.19", "Identity Service API"), "")[0],
        "not-homeserver",
    )
    check(
        "MSC2545 is, despite no label",
        ledger.classify(
            [],
            ("1.19", "Client-Server API"),
            "The homeserver stores image packs as account data under /_matrix/client/v3/user/{userId}/account_data/m.image_packs.",
        )[0],
        "homeserver",
    )
    check(
        "a room version change is",
        ledger.classify(
            ["A-Room Spec"], ("1.19", "Room Versions"), "This room version changes state resolution."
        )[0],
        "homeserver",
    )
    check(
        "MSC4313: cited, but a client rendering rule",
        ledger.classify(
            ["A-Client Server"],
            ("1.18", "Client-Server API"),
            "Clients render the start attribute of an ordered list in the message body.",
        )[0],
        "needs-triage",
    )
    check(
        "MSC4436: cited, but the text names no endpoint",
        ledger.classify(
            ["A-Federation"],
            ("1.19", "Server-Server API"),
            "Server ACLs compare the server name without case. The change is in how the list is read.",
        )[0],
        "needs-triage",
    )
    check(
        "MSC4153: a passing mention of the homeserver is not enough",
        ledger.classify(
            [],
            ("1.18", "Client-Server API"),
            "Clients should exclude devices that are not cross-signed. The homeserver already returns the data.",
        )[0],
        "needs-triage",
    )

    # Tier B: merged but unreleased, so the label and the proposal text
    # together decide. Both must agree before an issue is filed.
    check(
        "MSC4452: label plus a capability endpoint",
        ledger.classify(
            ["A-Client Server"],
            None,
            "Clients learn whether the server offers previews from "
            "GET /_matrix/client/v1/capabilities and the m.preview_url flag.",
        )[0],
        "homeserver",
    )
    check(
        "MSC4313: label alone is not enough",
        ledger.classify(
            ["A-Client Server"],
            None,
            "Clients render the start attribute of an ordered list in "
            "the message body. No server behaviour changes.",
        )[0],
        "needs-triage",
    )
    check(
        "no label and no endpoint is not enough",
        ledger.classify(
            [],
            None,
            "Clients should exclude devices that are not cross-signed "
            "when they encrypt a message.",
        )[0],
        "needs-triage",
    )
    check(
        "an identity-only label fails",
        ledger.classify(["A-Identity Service"], None, "")[0],
        "not-homeserver",
    )

    print("msc-ledger-test: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

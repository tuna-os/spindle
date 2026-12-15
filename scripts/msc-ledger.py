#!/usr/bin/env python3
"""Hold contrib/msc/ledger.toml to the code, and to upstream.

    scripts/msc-ledger.py              # rewrite docs/mscs.md from the ledger
    scripts/msc-ledger.py --check      # fail on a claim the code does not back
    scripts/msc-ledger.py --upstream   # ask GitHub what became of each MSC

--check, run in CI:
  * every `org.matrix.mscNNNN` flag in surface::UNSTABLE_FEATURES has a
    ledger entry that is served or partial;
  * every route the router serves under `unstable/org.matrix.mscNNNN` has one;
  * every evidence file exists, and a served or partial entry has at least
    one test file among them that mentions the MSC number;
  * docs/mscs.md is what this ledger renders.

--upstream, run weekly by upkeep.yml (GITHUB_TOKEN raises the rate limit):
  the proposal's pull request on matrix-org/matrix-spec-proposals is read
  and the ledger's view compared with it. Only a published spec release
  can supply a `stable` version. A merged proposal with no such release
  gets `merged = true` instead. A closed, unmerged proposal marked
  planned is one to stop planning for.

--discover, run weekly by upkeep.yml (same token):
  the proposals merged since --since that the ledger does not know yet,
  judged on whether a homeserver serves them. A merged proposal is a new
  MSC only when it adds a file named after its own number: most merged
  pull requests amend an old MSC instead. Relevance is read from the spec
  changelog first -- a MSC cited under Client-Server, Server-Server,
  Application Service, Push Gateway or Room Versions in a release is a
  candidate, and one cited under Identity Service is not. The candidate
  still has to ask the server for something in its own text, because
  those sections also hold client rules and content flags. A merged
  proposal no release cites yet is judged the same way, with its area
  labels as the first word instead. Either signal alone is a guess, and
  no signal at all is a human read, not a filing. The run prints the
  candidates as a report section and, with --json, writes the same
  candidates with a ready issue body, so the workflow files one issue
  per homeserver verdict and nothing else. The ledger is the dedup for
  what Spindle already tracks; the workflow checks the tracker for any
  issue, open or closed, before it files one.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import importlib
import json
import os
import pathlib
import re
import sys
import time
import tomllib
import urllib.error
import urllib.request

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
dashboard = importlib.import_module("coverage-dashboard")

LEDGER = REPO / "contrib" / "msc" / "ledger.toml"
SURFACE = REPO / "crates" / "spindle-server" / "src" / "surface.rs"
OUT = REPO / "docs" / "mscs.md"
STATUSES = ("served", "partial", "planned", "design", "superseded", "declined")
BUILT = ("served", "partial")
PROPOSALS = "matrix-org/matrix-spec-proposals"
SPEC = "matrix-org/matrix-spec"

# Changelog sections a homeserver serves, and the one it does not. Any
# other section -- an encryption appendix, an internal change -- is not
# decided here; the candidate goes to a human instead.
HS_SECTIONS = (
    "Client-Server API",
    "Server-Server API",
    "Application Service API",
    "Push Gateway API",
    "Room Versions",
)
NON_HS_SECTIONS = ("Identity Service API", "Appendices", "Internal Changes")

# Area labels on the proposals repository. Labels are a maintainer's
# first guess, and they are sometimes wrong or missing, so they never
# decide alone: for an unreleased MSC they must agree with the text.
HS_AREA_LABELS = (
    "A-Client Server",
    "A-Federation",
    "A-Application Services",
    "A-Push",
    "A-Room Spec",
)
NON_HS_AREA_LABELS = (
    "A-Identity Service",
    "A-Widgets",
    "A-Tools",
    "A-Integrations",
    "A-Process",
)
# Server endpoints a proposal text names when it asks the homeserver
# for something, rather than telling a client how to render, and the
# normative words for what the server itself must do. The group is
# non-capturing so findall returns the whole match, not one part. The
# bare word "homeserver" is not a signal: a client-side proposal can
# mention the homeserver in passing (MSC4153 does), while a real server
# change can name no endpoint at all (MSC4436, server ACLs) -- those go
# to a human, and that is the point of the triage verdict.
BODY_PATHS = re.compile(
    r"/_matrix/(?:client|federation|app/v1|push)/|/sync|/capabilities|room version|server (?:must|should)",
    re.IGNORECASE,
)


def load() -> list[dict]:
    with LEDGER.open("rb") as handle:
        entries = tomllib.load(handle)["msc"]
    seen = set()
    for entry in entries:
        if entry["status"] not in STATUSES:
            sys.exit(f"msc-ledger: MSC{entry['number']} has status {entry['status']!r}; one of {STATUSES}")
        if entry["number"] in seen:
            sys.exit(f"msc-ledger: MSC{entry['number']} is listed twice")
        seen.add(entry["number"])
    return sorted(entries, key=lambda e: e["number"])


def advertised_flags() -> list[str]:
    """The unstable_features flags surface.rs advertises as true."""
    text = SURFACE.read_text()
    block = text[text.index("UNSTABLE_FEATURES"):]
    block = block[: block.index("];")]
    return re.findall(r'\("([^"]+)",\s*true\)', block)


def msc_of(text: str) -> int | None:
    match = re.search(r"msc(\d{4})", text)
    return int(match.group(1)) if match else None


def check(entries: list[dict]) -> int:
    by_number = {entry["number"]: entry for entry in entries}
    problems: list[str] = []

    for flag in advertised_flags():
        # A flag an entry claims under `unstable` belongs to that entry,
        # whatever number its spelling carries: MSC4186 kept MSC3575's
        # `org.matrix.simplified_msc3575`.
        claimed = [e for e in entries if flag in e.get("unstable", [])]
        number = claimed[0]["number"] if claimed else msc_of(flag)
        entry = by_number.get(number) if number else None
        if number is None:
            # Vendor flags (im.nheko.summary) are matched by the `unstable`
            # field instead of by number.
            owners = [e for e in entries if flag in e.get("unstable", [])]
            if not owners:
                problems.append(f"/versions advertises {flag} and no ledger entry lists it under `unstable`")
            elif owners[0]["status"] not in BUILT:
                problems.append(f"/versions advertises {flag} but MSC{owners[0]['number']} is {owners[0]['status']}")
            continue
        if entry is None:
            problems.append(f"/versions advertises {flag} and the ledger has no MSC{number}")
        elif entry["status"] not in BUILT:
            problems.append(f"/versions advertises {flag} but the ledger says MSC{number} is {entry['status']}")
        elif flag not in entry.get("unstable", []):
            problems.append(f"MSC{number} does not list {flag} under `unstable`, and /versions advertises it")

    for path, _ in dashboard.parse_routes():
        if "/unstable/" not in path:
            continue
        number = msc_of(path)
        if number is None:
            continue
        entry = by_number.get(number)
        if entry is None:
            problems.append(f"router serves {path} and the ledger has no MSC{number}")
        elif entry["status"] not in BUILT + ("superseded",):
            # A superseded entry may still own a route: MSC4186 kept
            # MSC3575's prefix, and the entry's notes say so.
            problems.append(f"router serves {path} but the ledger says MSC{number} is {entry['status']}")

    for entry in entries:
        number = entry["number"]
        evidence = entry.get("evidence", [])
        for rel in evidence:
            if not (REPO / rel).exists():
                problems.append(f"MSC{number} names evidence {rel}, which does not exist")
        if entry["status"] in BUILT:
            tests = [rel for rel in evidence if "/tests/" in rel and (REPO / rel).exists()]
            if not tests:
                problems.append(f"MSC{number} is {entry['status']} and names no test file as evidence")
            elif not any(re.search(rf"MSC[\d/, ]*(?<!\d){number}(?!\d)", (REPO / rel).read_text()) for rel in tests):
                problems.append(f"MSC{number} is {entry['status']} and none of its test files mentions MSC{number}")
        for flag in entry.get("unstable", []):
            if flag not in advertised_flags():
                problems.append(f"MSC{number} lists {flag} under `unstable` and /versions does not advertise it")

    rendered = render(entries)
    if not OUT.exists() or OUT.read_text() != rendered:
        problems.append(f"{OUT.relative_to(REPO)} is stale; run scripts/msc-ledger.py")

    for problem in problems:
        print(f"msc-ledger: {problem}", file=sys.stderr)
    if problems:
        return 1
    built = sum(1 for e in entries if e["status"] in BUILT)
    print(f"msc-ledger: {len(entries)} MSCs in the ledger, {built} served or partial, every claim backed")
    return 0


def render(entries: list[dict]) -> str:
    lines = [
        "# MSCs",
        "",
        "<!-- Generated by scripts/msc-ledger.py from contrib/msc/ledger.toml. Do not edit by hand. -->",
        "",
        "What Spindle serves of the Matrix spec proposals, held to the code by",
        "`scripts/msc-ledger.py --check`: an advertised flag or an `unstable/`",
        "route with no served entry here fails CI, and so does a served entry",
        "with no test that names the MSC. The weekly upkeep run asks upstream",
        "what became of each proposal.",
        "",
    ]
    order = ["served", "partial", "planned", "design", "superseded", "declined"]
    titles = {
        "served": "Served",
        "partial": "Partly served",
        "planned": "Planned",
        "design": "Design basis",
        "superseded": "Superseded",
        "declined": "Declined",
    }
    for status in order:
        group = [e for e in entries if e["status"] == status]
        if not group:
            continue
        lines += [f"## {titles[status]}", "", "| MSC | Title | Stable in | Flags | Evidence | Notes |", "|---|---|---|---|---|---|"]
        for e in group:
            link = f"[MSC{e['number']}](https://github.com/{PROPOSALS}/pull/{e['number']})"
            stable = f"v{e['stable']}" if e.get("stable") else ("merged, unreleased" if e.get("merged") else "—")
            flags = ", ".join(f"`{f}`" for f in e.get("unstable", [])) or "—"
            evidence = ", ".join(f"`{pathlib.Path(rel).name}`" for rel in e.get("evidence", [])) or "—"
            notes = e.get("notes", "").replace("|", "\\|")
            lines.append(f"| {link} | {e['title']} | {stable} | {flags} | {evidence} | {notes} |")
        lines.append("")
    return "\n".join(lines)


def github(path: str) -> dict | None:
    """One GET against the API, with the pause and the one retry GitHub's
    secondary rate limit asks of a burst of forty calls in a row."""
    request = urllib.request.Request(f"https://api.github.com/{path}", headers={"Accept": "application/vnd.github+json"})
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    for attempt in (1, 2):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                time.sleep(0.5)
                return json.load(response)
        except urllib.error.HTTPError as error:
            if error.code in (403, 429) and attempt == 1:
                time.sleep(10)
                continue
            print(f"msc-ledger: GET {path}: HTTP {error.code}", file=sys.stderr)
            return None
    return None


def upstream(entries: list[dict]) -> int:
    """Compare the ledger with proposal pull requests and spec releases."""
    changelog = released_mscs()
    if changelog is None:
        return 1
    findings = []
    unread = []
    print("| MSC | Ledger | Upstream | Labels |")
    print("|---|---|---|---|")
    for entry in entries:
        number = entry["number"]
        pr = github(f"repos/{PROPOSALS}/pulls/{number}")
        if pr is None:
            unread.append(number)
            continue
        labels = sorted(label["name"] for label in pr.get("labels", []))
        if pr.get("merged"):
            state = "merged"
        elif pr.get("state") == "closed":
            state = "closed"
        else:
            state = "open"
        print(f"| MSC{number} | {entry['status']} | {state} | {', '.join(labels)} |")
        if entry["status"] in BUILT and not entry.get("stable"):
            if number in changelog:
                version, _ = changelog[number]
                findings.append(f"MSC{number} ({entry['title']}) is cited in Matrix v{version}: check for a stable spelling and record `stable = \"{version}\"`")
            elif (state == "merged" or "spec-pr-merged" in labels) and not entry.get("merged"):
                findings.append(f"MSC{number} ({entry['title']}) has merged upstream but no spec release cites it: record `merged = true`")
        if state == "closed" and entry["status"] == "planned":
            findings.append(f"MSC{number} ({entry['title']}) was closed unmerged upstream and is still `planned` here")
        if "obsolete" in labels and entry["status"] in BUILT + ("planned",):
            findings.append(f"MSC{number} ({entry['title']}) is labelled obsolete upstream; the ledger says {entry['status']}")
    print()
    if unread:
        print(f"Could not read {len(unread)} of {len(entries)} proposals from GitHub (set GITHUB_TOKEN for the rate limit): "
              + ", ".join(f"MSC{n}" for n in unread))
    if findings:
        print("Findings:")
        for finding in findings:
            print(f"- {finding}")
    elif not unread:
        print("Findings: none; the ledger agrees with upstream.")
    return 1 if unread and len(unread) == len(entries) else 0


def is_new_proposal(files: list[dict], number: int) -> bool:
    """True when the pull request adds the file of its own MSC number.

    A merged pull request is usually an amendment to an old MSC, not a
    new one. The number is the test: a new proposal adds exactly one
    file, `proposals/NNNN-....md`, and the number is the PR number. A
    move can add a file of another number (MSC4519's text moved out of
    MSC4143), so the file's number must match the PR's.
    """
    wanted = f"proposals/{number}-"
    return any(
        file.get("status") == "added"
        and file.get("filename", "").startswith(wanted)
        and file["filename"].endswith(".md")
        for file in files
    )


def parse_changelog(releases: list[dict]) -> dict[int, tuple[str, str]]:
    """Map each MSC a spec release cites to its version and section.

    Release bodies group MSCs under `## <section>` headings, so the
    section is the relevance verdict for a released MSC. A release can
    cite an old MSC in a clarification; the map keeps the newest
    release that cites it, which is the version that names it.
    """
    found: dict[int, tuple[str, str]] = {}
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        version = str(release.get("tag_name", "")).lstrip("v")
        section = ""
        for line in str(release.get("body") or "").splitlines():
            if line.startswith("## "):
                section = line[3:].strip()
                continue
            if not section:
                continue
            for match in re.finditer(r"MSC(\d{4,})", line):
                number = int(match.group(1))
                if number not in found:
                    found[number] = (version, section)
    return found


def classify(
    labels: list[str], changelog: tuple[str, str] | None, body: str
) -> tuple[str, list[str]]:
    """Judge whether a merged MSC is a homeserver change.

    Returns the verdict -- `homeserver`, `not-homeserver` or
    `needs-triage` -- and the reasons in plain words. The changelog
    section is the first word, not the last: a MSC cited under a
    server section still has to ask the server for something in its
    own text, because that section also holds client rules (MSC4313,
    an HTML rendering rule) and content flags (MSC4230). A MSC no
    release cites yet is judged the same way, with its area labels as
    the first word instead. Either signal alone is a guess, and no
    signal at all is a human read, not a filing.
    """
    area = sorted(label for label in labels if label.startswith("A-"))
    if changelog is not None:
        version, section = changelog
        if section in HS_SECTIONS:
            paths = sorted({match.lower() for match in BODY_PATHS.findall(body)})
            if paths:
                return "homeserver", [
                    f"Cited under {section} in spec v{version}",
                    f"Proposal names {', '.join(paths)}",
                ]
            return "needs-triage", [
                f"Cited under {section} in spec v{version}, but the proposal names no server endpoint"
            ]
        if section in NON_HS_SECTIONS:
            return "not-homeserver", [f"Cited under {section} in spec v{version}; no homeserver serves that part"]
        return "needs-triage", [f"Cited under {section} in spec v{version}; that section settles nothing here"]
    named = sorted(set(label for label in labels if label in HS_AREA_LABELS))
    only_other = bool(area) and all(label in NON_HS_AREA_LABELS for label in area)
    paths = sorted({match.lower() for match in BODY_PATHS.findall(body)})
    if only_other:
        return "not-homeserver", [f"Labelled only {', '.join(area)}"]
    if named and paths:
        return "homeserver", [
            f"Labelled {', '.join(named)}",
            f"Proposal names {', '.join(paths)}",
        ]
    if named:
        return "needs-triage", [f"Labelled {', '.join(named)} but the proposal names no server endpoint"]
    if area:
        return "needs-triage", [f"Labelled {', '.join(area)}; the proposal needs a human read"]
    return "needs-triage", ["No area label and no release cites it yet; the proposal needs a human read"]


def github_pages(path: str, stop) -> list[dict] | None:
    """GET every page of a list endpoint, until `stop` says enough.

    The pulls list is sorted by update time, so a weekly run stops
    after the first page with nothing new. Returns None when a page
    cannot be read at all, so the caller can say so instead of
    reporting that nothing changed.
    """
    items: list[dict] = []
    url = f"https://api.github.com/{path}"
    while url:
        request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                page = json.load(response)
                link = response.headers.get("Link", "")
        except urllib.error.HTTPError as error:
            print(f"msc-ledger: GET {url}: HTTP {error.code}", file=sys.stderr)
            return None
        time.sleep(0.5)
        if not isinstance(page, list):
            return None
        items.extend(page)
        if stop(page):
            break
        next_url = ""
        for part in link.split(","):
            if 'rel="next"' in part:
                next_url = part.split(";")[0].strip().strip("<>")
        url = next_url
    return items


def proposal_text(filename: str) -> str:
    """The proposal file as it stands on the proposals main branch.

    A merged pull request can be a move, so the file is re-read from
    main rather than trusted from the pull request. An empty string
    means it could not be read, and the candidate goes to triage.
    """
    data = github(f"repos/{PROPOSALS}/contents/{filename}?ref=main")
    if not data or "content" not in data:
        return ""
    try:
        return base64.b64decode(data["content"]).decode("utf-8", "replace")
    except (ValueError, UnicodeDecodeError):
        return ""


def issue_body(candidate: dict) -> str:
    """The body the workflow files for a homeserver verdict.

    Written as an implementation task, not a triage question: the verdict
    is the discovery run's, and the acceptance list is what a finished
    implementation looks like in this repo. The issue is filed with the
    `msc` label only; a person promotes it for hive pickup with the
    stage and direction labels, because direction is a human grant.
    """
    spec = f"spec v{candidate['spec_version']}" if candidate["spec_version"] else "merged, no spec release names it yet"
    lines = [
        f"## Implement MSC{candidate['number']}: {candidate['title']}",
        "",
        f"This MSC merged into the Matrix spec on {candidate['merged_at']} ({spec}), and Spindle does not track it yet.",
        "",
        f"Proposal: https://github.com/{PROPOSALS}/pull/{candidate['number']}",
        "",
        "Why the discovery run judged it a homeserver change:",
        "",
    ]
    lines += [f"- {reason}" for reason in candidate["reasons"]]
    lines += [
        "",
        "## Acceptance",
        "",
        "- [ ] The behaviour the proposal requires of a homeserver is implemented",
        "- [ ] A ledger entry in `contrib/msc/ledger.toml` records the result (`served`, or `partial` with `notes` saying which part), with at least one evidence test that names the MSC",
        "- [ ] `docs/mscs.md` is what `scripts/msc-ledger.py` renders from the ledger",
        "- [ ] Any deliberate divergence from the proposal is recorded in `SPEC.md`",
        "",
        "_Filed by the weekly MSC discovery run (`scripts/msc-ledger.py --discover`), labelled `msc` only. "
        "A person promotes it for hive pickup with `stage/010-actionable` and `approved-direction`. "
        "Close it if the proposal turns out not to be ours._",
    ]
    return "\n".join(lines)


def released_mscs() -> dict[int, tuple[str, str]] | None:
    releases = github_pages(f"repos/{SPEC}/releases?per_page=100", lambda page: False)
    if releases is None:
        print("msc-ledger: could not read the spec releases", file=sys.stderr)
        return None
    return parse_changelog(releases)


def discover(entries: list[dict], since: str, json_path: str | None) -> int:
    """Find merged MSCs the ledger does not know, and judge each one."""
    known = {entry["number"] for entry in entries}
    changelog = released_mscs()
    if changelog is None:
        return 1
    pulls = github_pages(
        f"repos/{PROPOSALS}/pulls?state=closed&sort=updated&direction=desc&per_page=100",
        lambda page: not any(str(item.get("updated_at", ""))[:10] >= since for item in page),
    )
    if pulls is None:
        print("msc-ledger: could not read the merged proposals", file=sys.stderr)
        return 1
    merged = [
        pr
        for pr in pulls
        # The list endpoint carries no `merged` flag, only `merged_at`:
        # a date there means the pull request merged.
        if pr.get("merged_at") and str(pr.get("merged_at", ""))[:10] >= since
    ]
    candidates = []
    already_known = 0
    unread = []
    for pr in sorted(merged, key=lambda item: item["number"]):
        number = pr["number"]
        files = github(f"repos/{PROPOSALS}/pulls/{number}/files?per_page=100")
        if files is None:
            unread.append(number)
            continue
        if not is_new_proposal(files, number):
            continue
        if number in known:
            already_known += 1
            continue
        added = next(
            file["filename"]
            for file in files
            if file.get("status") == "added" and file.get("filename", "").startswith(f"proposals/{number}-")
        )
        cited = changelog.get(number)
        labels = sorted(label["name"] for label in pr.get("labels", []))
        # The text is read for every candidate, released or not: the
        # changelog section alone cannot tell a server change from a
        # client rule in the same section (MSC4313, MSC4230).
        body = proposal_text(added)
        verdict, reasons = classify(labels, cited, body)
        candidate = {
            "number": number,
            "title": str(pr.get("title", "")).removeprefix(f"MSC{number}:").strip()
            or f"MSC{number}",
            "url": pr.get("html_url", f"https://github.com/{PROPOSALS}/pull/{number}"),
            "merged_at": str(pr.get("merged_at", ""))[:10],
            "spec_version": cited[0] if cited else "",
            "section": cited[1] if cited else "",
            "verdict": verdict,
            "reasons": reasons,
        }
        candidate["issue_body"] = issue_body(candidate)
        candidates.append(candidate)
    if unread:
        print(f"msc-ledger: could not read the files of {len(unread)} merged proposals: "
              + ", ".join(f"MSC{n}" for n in unread), file=sys.stderr)
        print(f"Could not read the files of {len(unread)} merged proposals; "
              "they are not in the table above.")
    counts = {
        verdict: sum(1 for c in candidates if c["verdict"] == verdict)
        for verdict in ("homeserver", "not-homeserver", "needs-triage")
    }
    print(f"Merged since {since}: {len(merged)} pull requests, {len(candidates)} new MSCs, "
          f"{already_known} already in the ledger.")
    print()
    print("| MSC | Merged | Spec | Verdict | Why |")
    print("|---|---|---|---|---|")
    for candidate in candidates:
        link = f"[MSC{candidate['number']}]({candidate['url']})"
        spec = f"v{candidate['spec_version']}" if candidate["spec_version"] else "unreleased"
        print(f"| {link} | {candidate['merged_at']} | {spec} | {candidate['verdict']} | "
              f"{'; '.join(candidate['reasons'])} |")
    print()
    print(f"File an issue for each `homeserver` verdict ({counts['homeserver']}); "
          f"{counts['not-homeserver']} are not homeserver changes and "
          f"{counts['needs-triage']} need a human read first.")
    if json_path:
        pathlib.Path(json_path).write_text(json.dumps(candidates, indent=2) + "\n")
        print(f"msc-ledger: wrote {len(candidates)} candidates to {json_path}")
    return 1 if unread and len(unread) == len(merged) else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--upstream", action="store_true")
    parser.add_argument("--discover", action="store_true")
    parser.add_argument(
        "--since",
        default=(datetime.date.today() - datetime.timedelta(days=14)).isoformat(),
        help="merged on or after this date (default: 14 days ago)",
    )
    parser.add_argument("--json", default=None, help="write the discovered candidates to this file")
    args = parser.parse_args()
    entries = load()
    if args.discover:
        return discover(entries, args.since, args.json)
    if args.upstream:
        return upstream(entries)
    if args.check:
        return check(entries)
    OUT.write_text(render(entries))
    print(f"msc-ledger: wrote {OUT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

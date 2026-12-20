#!/usr/bin/env python3
"""Report run-time `pip install` lines that break the org pinning policy.

Policy (tuna-os/gtk-office-suite#2297): a job that holds a write token, a
secret or builds a released artifact installs from a hashed requirements file
(`--require-hashes -r FILE`); any other job pins exact versions (`==`).

The scan is line based so it needs no YAML library on the runner. A job is
"sensitive" when its text (or the workflow's top-level permissions) grants a
`: write` permission, reads `secrets.` other than the implicit token, or it
lives in a release workflow. Report-only: exits 0 unless --strict is given.
"""
import re
import sys
from pathlib import Path

PIP = re.compile(r"\bpip3?\s+install\b(.*)")
SENSITIVE = re.compile(r":\s*write\b|\bsecrets\.(?!GITHUB_TOKEN)\w+")


def split_jobs(text):
    """Return (header, [(name, start_line, lines)]) from a workflow file."""
    lines = text.splitlines()
    try:
        at = next(i for i, l in enumerate(lines) if l.rstrip() == "jobs:")
    except StopIteration:
        return lines, []
    jobs, cur = [], None
    for i in range(at + 1, len(lines)):
        m = re.match(r"^  ([\w.-]+):\s*$", lines[i])
        if m:
            cur = (m.group(1), i + 1, [])
            jobs.append(cur)
        elif cur is not None:
            cur[2].append((i + 1, lines[i]))
    return lines[:at], jobs


def check_line(args, sensitive):
    args = args.split("#")[0]
    if sensitive:
        if "--require-hashes" not in args or not re.search(r"(^|\s)-r\s", args):
            return "needs `--require-hashes -r FILE` (job holds a write token, secret or releases)"
        return None
    if re.search(r"(^|\s)-r\s", args):
        return None
    pkgs = [t for t in args.split() if not t.startswith("-")]
    bad = [p for p in pkgs if "==" not in p and not p.startswith(("$", "\\"))]
    return f"unpinned package(s) {', '.join(bad)}; use `==`" if bad else None


def scan(path):
    header, jobs = split_jobs(path.read_text())
    top_write = any(SENSITIVE.search(l) for l in header)
    release = path.stem.startswith("release")
    out = []
    for name, _, body in jobs:
        sensitive = top_write or release or any(
            SENSITIVE.search(l) for _, l in body
        )
        for no, line in body:
            m = PIP.search(line)
            if m and not line.lstrip().startswith("#"):
                why = check_line(m.group(1), sensitive)
                if why:
                    out.append(f"{path}:{no}: job `{name}`: {why}")
    return out


def main(argv):
    strict = "--strict" in argv
    root = Path(next((a for a in argv if not a.startswith("--")), ".github/workflows"))
    found = [f for p in sorted(root.glob("*.yml")) for f in scan(p)]
    for f in found:
        print(f"::warning::{f}" if not strict else f)
    print(f"pinned-installs: {len(found)} violation(s)")
    return 1 if found and strict else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

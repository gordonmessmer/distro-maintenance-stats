#!/usr/bin/env python3
"""Fedora: source packages (components) with a security bug filed in a window.

Uses the Red Hat Bugzilla REST API (bugzilla.redhat.com), which hosts Fedora's
bugs. Security trackers are bugs in product "Fedora" with the SecurityTracking
keyword. Stdlib only.

A bug counts as open until its status is CLOSED. That is only approximate: a
tracker may be closed because a release reached end of life, or left open after
an update fixed it. To measure work done, compare the affected count with the
number of source packages in the release's updates repo (see README.md).

Authentication (optional but recommended; may raise the page size limit):
    export BUGZILLA_API_KEY=...

Examples:
    ./fedora_security_stats.py --from 2025-01-01 --to 2026-01-01
    ./fedora_security_stats.py --from 2025-01-01 --release 42 --list open
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import date, timedelta

API = "https://bugzilla.redhat.com/rest/bug"
FIELDS = "id,component,summary,creation_time,status"
TAG_RE = re.compile(r"\[fedora-(all|\d+)\]", re.I)


def request(url, key):
    headers = {"Accept": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    for attempt in range(6):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers),
                                        timeout=120) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < 5:
                wait = int(e.headers.get("Retry-After", 2 ** attempt))
                print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            if e.code in (401, 403):
                sys.exit(f"error: HTTP {e.code}; check BUGZILLA_API_KEY")
            raise


def fetch_bugs(since, until, key, page_size):
    """Yield all security tracker bugs created in [since, until)."""
    params = [("product", "Fedora"), ("keywords", "SecurityTracking"),
              ("include_fields", FIELDS), ("limit", page_size),
              ("order", "bug_id"),
              ("f1", "creation_ts"), ("o1", "greaterthaneq"), ("v1", since),
              ("f2", "creation_ts"), ("o2", "lessthan"), ("v2", until)]
    offset = 0
    while True:
        url = f"{API}?{urllib.parse.urlencode(params + [('offset', offset)])}"
        data = request(url, key)
        bugs = data["bugs"]
        if offset == 0:
            print(f"{data['total_matches']} matching bugs "
                  f"({len(bugs)} per page)", file=sys.stderr)
        yield from bugs
        offset += len(bugs)  # the server may cap the page size below what we asked for
        if not bugs or offset >= data["total_matches"]:
            return
        time.sleep(0.2)


def affects_release(summary, release):
    """Approximate: a tracker covers a release if tagged [fedora-N] or [fedora-all]."""
    tags = {t.lower() for t in TAG_RE.findall(summary)}
    return release in tags or "all" in tags


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from", dest="start", required=True, type=date.fromisoformat,
                    help="YYYY-MM-DD (inclusive)")
    ap.add_argument("--to", dest="end", default="now",
                    help="YYYY-MM-DD (exclusive) or 'now' (default)")
    ap.add_argument("--release", help="only trackers tagged [fedora-N] or [fedora-all] "
                                      "in the summary (approximation)")
    ap.add_argument("--page-size", type=int, default=1000)
    ap.add_argument("--list", choices=["affected", "open"],
                    help="also print package names in this category, with bug counts")
    a = ap.parse_args()
    until = (date.today() + timedelta(days=1) if a.end == "now"
             else date.fromisoformat(a.end))

    key = os.environ.get("BUGZILLA_API_KEY")
    if not key:
        print("note: BUGZILLA_API_KEY not set; using unauthenticated access",
              file=sys.stderr)

    affected, open_ = Counter(), Counter()
    n_bugs = n_open = 0
    for bug in fetch_bugs(a.start.isoformat(), until.isoformat(), key, a.page_size):
        if a.release and not affects_release(bug["summary"], a.release.lower()):
            continue
        is_open = bug["status"] != "CLOSED"
        n_bugs += 1
        n_open += is_open
        for comp in bug["component"]:
            affected[comp] += 1
            if is_open:
                open_[comp] += 1

    print(f"Window: {a.start} .. {until}" + (f", release {a.release}" if a.release else ""))
    print(f"Source packages with a security bug:      {len(affected)}")
    print(f"  with at least one bug not CLOSED:       {len(open_)}")
    print(f"Security tracker bugs:                    {n_bugs}")
    print(f"  not CLOSED:                             {n_open}")
    if a.list:
        print()
        cats = {"affected": affected, "open": open_}
        for comp, n in sorted(cats[a.list].items(), key=lambda x: (-x[1], x[0])):
            print(f"{n:5d} {comp}")


if __name__ == "__main__":
    main()

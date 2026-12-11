#!/usr/bin/env python3
"""Compare security-fix coverage of Fedora and Debian releases since release day.

For each distribution, over the window [release date, now):
  components            total source packages in the release
  with CVE              components with a CVE recorded in the window
  updated               components with any update in the window
  CVE, not updated      components with a CVE but no update
  unresolved CVE        components with a CVE that is still open

Definitions (they differ in detail, see the notes printed at the end):
  Fedora  CVE      = a Bugzilla security tracker filed in the window against a
                     component in the release (needs BUGZILLA_API_KEY for speed)
          updated  = component present in the release's updates repo
          unresolved = tracker bug not CLOSED
  Debian  CVE      = CVE published (NVD) in the window that the Security Tracker
                     lists as affecting the release; "unimportant" entries ignored
          updated  = source version differs from release day, across the release,
                     -updates and -security suites (snapshot.debian.org)
          unresolved = tracker status open/undetermined

Requires python3-debian (for the Debian side).
Optional env: BUGZILLA_API_KEY, NVD_API_KEY. Refresh by re-running.

Example:
    ./compare_distros.py --fedora-release 44 --fedora-from 2026-04-28 \\
        --debian-release trixie --debian-from 2025-08-10 [--json out.json]
"""
import argparse
import json
import os
import sys
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

DEFAULT_CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "distro-stats"
FEDORA = "https://dl.fedoraproject.org/pub/fedora/linux/{kind}/{release}/Everything/source/tree/"


def fedora(release, start, cache, key):
    import centos_stream_updates as rpm
    import fedora_security_stats as bz
    names = {}
    for kind in ("releases", "updates"):
        names[kind] = {b.name for b in rpm.load_repo_url(
            FEDORA.format(kind=kind, release=release), f"fedora{release}_{kind}", kind, cache)}
    total = names["releases"] | names["updates"]
    updated = names["updates"]

    cve, unresolved, outside = set(), set(), set()
    for bug in bz.fetch_bugs(start.isoformat(), "2100-01-01", key, 1000):
        for comp in bug["component"]:
            if comp not in total:
                outside.add(comp)
                continue
            cve.add(comp)
            if bug["status"] != "CLOSED":
                unresolved.add(comp)
    return {"total": total, "cve": cve, "updated": updated, "unresolved": unresolved,
            "notes": [f"{len(outside)} components with trackers are not in Fedora {release} "
                      f"source repos and were ignored (rawhide-only, retired, ...)"]}


def debian(release, start, cache, nvd_key):
    import debian_security_stats as ds
    import debian_updates as sc

    suites = [release, f"{release}-updates", f"debian-security:{release}-security"]
    now = datetime.now(timezone.utc)
    t0 = datetime(start.year, start.month, start.day, tzinfo=timezone.utc)
    old = sc.load("debian", "debian", t0, suites, ["main"], cache)
    new = sc.load("debian", "debian", now, suites, ["main"], cache)
    total = set(new)
    updated = {p for p in old if p in new and new[p] != old[p]}

    cves = ds.nvd_cves(start, date.today() + timedelta(days=1), nvd_key)
    tracker = json.loads(ds.cached(cache, "debian_tracker.json", ds.TRACKER_JSON).read_bytes())
    cve, unresolved = set(), set()
    for pkg, entries in tracker.items():
        if pkg not in total:
            continue
        for cve_id, info in entries.items():
            r = info.get("releases", {}).get(release)
            if cve_id not in cves or not r or r.get("urgency") == "unimportant":
                continue
            is_open = r.get("status") in ("open", "undetermined")
            if is_open or r.get("fixed_version") != "0":
                cve.add(pkg)
            if is_open:
                unresolved.add(pkg)
    # extra context: every open, non-unimportant issue regardless of publication date
    open_all = Counter()
    for pkg, entries in tracker.items():
        if pkg not in total:
            continue
        urg = {i["releases"][release].get("urgency") for i in entries.values()
               if release in i.get("releases", {})
               and i["releases"][release].get("status") in ("open", "undetermined")}
        urg.discard("unimportant")
        if urg:
            open_all[min(urg, key=lambda u: ["high", "medium", "low"].index(u)
                         if u in ("high", "medium", "low") else 9)] += 1
    notes = ["components with any open, non-unimportant CVE in the tracker (any date), "
             "by highest urgency: " + ", ".join(f"{k}={v}" for k, v in sorted(open_all.items()))]
    return {"total": total, "cve": cve, "updated": updated, "unresolved": unresolved,
            "notes": notes}


def summarize(name, start, d):
    t, c, u = d["total"], d["cve"], d["updated"]
    return {"name": name, "since": start.isoformat(), "components": len(t),
            "with_cve": len(c), "updated": len(u), "cve_not_updated": len(c - u),
            "unresolved_cve": len(d["unresolved"]), "notes": d["notes"]}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fedora-release", default="44")
    ap.add_argument("--fedora-from", dest="fedora_start", type=date.fromisoformat,
                    default=date(2026, 4, 28), help="Fedora release date (default: %(default)s)")
    ap.add_argument("--debian-release", default="trixie")
    ap.add_argument("--debian-from", dest="debian_start", type=date.fromisoformat,
                    default=date(2025, 8, 10), help="Debian release date (default: %(default)s)")
    ap.add_argument("--only", choices=["fedora", "debian"])
    ap.add_argument("--json", type=Path, help="also write results to this file")
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE,
                    help=f"download cache (default: {DEFAULT_CACHE})")
    a = ap.parse_args()

    rows = []
    if a.only != "debian":
        key = os.environ.get("BUGZILLA_API_KEY")
        if not key:
            print("note: BUGZILLA_API_KEY not set; Fedora queries will be slow", file=sys.stderr)
        rows.append(summarize(f"Fedora {a.fedora_release}", a.fedora_start,
                              fedora(a.fedora_release, a.fedora_start, a.cache, key)))
    if a.only != "fedora":
        rows.append(summarize(f"Debian {a.debian_release}", a.debian_start,
                              debian(a.debian_release, a.debian_start, a.cache,
                                     os.environ.get("NVD_API_KEY"))))

    print(f"\n{'':20}" + "".join(f"{r['name']:>16}" for r in rows))
    for label, k in [("since", "since"), ("components", "components"), ("with CVE", "with_cve"),
                     ("updated", "updated"), ("CVE, not updated", "cve_not_updated"),
                     ("unresolved CVE", "unresolved_cve")]:
        print(f"{label:20}" + "".join(f"{r[k]:>16}" for r in rows))
    for r in rows:
        for n in r["notes"]:
            print(f"note ({r['name']}): {n}")
    if a.json:
        a.json.write_text(json.dumps({"generated": datetime.now(timezone.utc).isoformat(),
                                      "results": rows}, indent=2))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Debian: source packages affected by CVEs, optionally filtered to a window.

Data sources:
  * Debian Security Tracker JSON: maps CVE -> source packages and per-release
    status. A package counts as affected if any release is open/undetermined, or
    resolved with a real fixed version (fixed_version "0" means not affected).
  * snapshot.debian.org (via debian_updates.py): when --from is given with
    --release, the start-date snapshot is loaded to filter out CVEs that were
    already fixed before that date. Requires python3-debian.
  * NVD API 2.0 (slow): when --from is given without --release, CVEs are
    filtered to those published in the window. Optional: NVD_API_KEY env var.
  * data/DSA/list and data/DLA/list: dated advisories (stable and LTS) naming the
    source package that received a security update.

Fast mode (recommended): --release trixie [--from 2025-08-10]
  Counts packages in the tracker for a named release. With --from, resolved
  CVEs whose fix was already present in the start-date snapshot are excluded,
  giving a count of CVEs that actually appeared (or remained open) during the
  window (up to now; --to is not supported). Requires python3-debian for the
  version comparison.

NVD mode: --from 2026-04-28 [--to 2026-12-01]
  Counts packages affected by CVEs published in the window, and compares them
  with packages that received a DSA/DLA in the window.

Examples:
    ./debian_security_stats.py --release trixie
    ./debian_security_stats.py --release trixie --from 2025-08-10
    ./debian_security_stats.py --from 2026-04-28 --to 2026-12-01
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
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TRACKER_JSON = "https://security-tracker.debian.org/tracker/data/json"
RAW = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/{}/list"
ADV_RE = re.compile(r"^\[(\d+ \w{3} \d{4})\] (D[SL]A-\S+) (\S+) ")
DEFAULT_CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "distro-stats"
MAX_DAYS = 120  # NVD limit for a published-date range


def get(url, headers=None, tries=6):
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers=headers or {})
            with urllib.request.urlopen(req, timeout=180) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503) and attempt < tries - 1:
                wait = 10 * (attempt + 1)
                print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            raise


def cached(cache, name, url, max_age_hours=12):
    path = cache / name
    if not path.exists() or time.time() - path.stat().st_mtime > max_age_hours * 3600:
        print(f"fetching {url}", file=sys.stderr)
        cache.mkdir(parents=True, exist_ok=True)
        path.write_bytes(get(url))
    return path


def nvd_cves(since, until, key):
    """Return set of CVE ids published in [since, until)."""
    headers = {"apiKey": key} if key else {}
    delay = 0.7 if key else 6.5  # public limit: 5 requests / 30 s
    ids = set()
    start = since
    while start < until:
        end = min(start + timedelta(days=MAX_DAYS), until)
        index = 0
        while True:
            q = urllib.parse.urlencode({
                "pubStartDate": f"{start}T00:00:00.000",
                "pubEndDate": f"{end}T00:00:00.000",
                "resultsPerPage": 2000, "startIndex": index})
            data = json.loads(get(f"{NVD}?{q}", headers))
            ids.update(v["cve"]["id"] for v in data["vulnerabilities"])
            index += data["resultsPerPage"]
            print(f"NVD {start}..{end}: {min(index, data['totalResults'])}/"
                  f"{data['totalResults']}", file=sys.stderr)
            time.sleep(delay)
            if index >= data["totalResults"]:
                break
        start = end
    return ids


def affected_packages(tracker, cves, ignore_unimportant, release=None,
                      start_versions=None):
    """Return {package: {cve: is_open}} for CVEs that affect a Debian package.

    cves:           restrict to this set of CVE ids (None = all).
    release:        only consider the tracker's assessment for this release
                    (None = any release).
    start_versions: {package: Version} from the start-date snapshot. When
                    provided, resolved CVEs whose fixed_version is <= the
                    snapshot version are excluded: the fix was already present
                    before the window and shouldn't be counted.
    """
    out = {}
    for pkg, entries in tracker.items():
        snap_ver = start_versions.get(pkg) if start_versions else None
        for cve, info in entries.items():
            if cves is not None and cve not in cves:
                continue
            rels = info.get("releases", {})
            for r in ([rels[release]] if release in rels else []) if release else rels.values():
                if ignore_unimportant and r.get("urgency") == "unimportant":
                    continue
                is_open = r.get("status") in ("open", "undetermined")
                fv = r.get("fixed_version", "0")
                if not is_open and fv != "0" and snap_ver is not None:
                    # Resolved: skip if the fix was already in the start snapshot
                    try:
                        from debian.debian_support import Version
                        if snap_ver >= Version(fv):
                            continue
                    except Exception:
                        pass  # version comparison unavailable; include conservatively
                if is_open or fv != "0":
                    out.setdefault(pkg, {})[cve] = is_open or out.get(pkg, {}).get(cve, False)
                    if is_open:
                        break
    return out


def advisory_packages(cache, since, until):
    pkgs = set()
    for name in ("DSA", "DLA"):
        path = cached(cache, f"debian_{name}.list", RAW.format(name))
        for line in path.read_text(errors="replace").splitlines():
            if m := ADV_RE.match(line):
                if since <= datetime.strptime(m.group(1), "%d %b %Y").date() < until:
                    pkgs.add(m.group(3))
    return pkgs


def print_cve_report(by_pkg, list_mode=None):
    """Print per-package and per-CVE counts from affected_packages() output."""
    open_pkgs  = {p for p, c in by_pkg.items() if any(c.values())}
    fixed_pkgs = {p for p, c in by_pkg.items() if any(not v for v in c.values())}
    total_cves = sum(len(c) for c in by_pkg.values())
    open_cves  = sum(sum(c.values()) for c in by_pkg.values())
    fixed_cves = total_cves - open_cves

    print(f"Source packages with a CVE recorded:         {len(by_pkg)}")
    print(f"  with at least one CVE still open:          {len(open_pkgs)}")
    print(f"  with at least one CVE fixed:               {len(fixed_pkgs)}")
    print(f"  open CVEs only (none fixed):               {len(open_pkgs - fixed_pkgs)}")
    pct = lambda n: f"  ({100 * n / total_cves:.1f}%)" if total_cves else ""
    print(f"CVEs recorded:                               {total_cves}")
    print(f"  fixed:                                     {fixed_cves}{pct(fixed_cves)}")
    print(f"  still open:                                {open_cves}{pct(open_cves)}")
    if list_mode in ("open", "affected"):
        print()
        print("\n".join(sorted(open_pkgs if list_mode == "open" else by_pkg)))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--release", help="Debian release (e.g. trixie): only count the tracker's "
                                      "assessment for it. Without --from, no date filter is "
                                      "applied and NVD is not queried (fast).")
    ap.add_argument("--from", dest="start", type=date.fromisoformat,
                    help="YYYY-MM-DD (inclusive); without --release, queries NVD (slow)")
    ap.add_argument("--to", dest="end",
                    help="YYYY-MM-DD (exclusive) or 'now' (default); NVD mode only")
    ap.add_argument("--include-unimportant", action="store_true",
                    help="also count entries Debian rates 'unimportant' (default: ignored)")
    ap.add_argument("--list", choices=["cve-only", "advisory-only", "both", "open", "affected"],
                    help="also print package names in this category "
                         "(open/affected: --release mode; others: NVD mode)")
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE,
                    help=f"download cache (default: {DEFAULT_CACHE})")
    a = ap.parse_args()

    if a.start is None and not a.release:
        ap.error("give --release (no date filter) and/or --from")
    if a.release and a.end is not None:
        ap.error("--to is only supported without --release (NVD mode)")
    until = (date.today() + timedelta(days=1) if a.end in (None, "now")
             else date.fromisoformat(a.end))
    ignore = not a.include_unimportant
    tracker = json.loads(cached(a.cache, "debian_tracker.json", TRACKER_JSON).read_bytes())

    if a.start is None:
        by_pkg = affected_packages(tracker, None, ignore, a.release)
        print(f"Release: {a.release}" + ("" if ignore else " (including unimportant)"))
        print_cve_report(by_pkg, a.list)
        return

    if a.release:
        # Fast mode with date filter: load start snapshot to exclude CVEs already
        # fixed before the window. Falls back gracefully if python3-debian is absent.
        start_versions = None
        try:
            import debian_updates as du
            suites = [a.release, f"{a.release}-updates",
                      f"debian-security:{a.release}-security"]
            t0 = datetime(a.start.year, a.start.month, a.start.day, tzinfo=timezone.utc)
            start_versions = du.load("debian", "debian", t0, suites, ["main"], a.cache)
            print(f"loaded start snapshot for {a.release} at {a.start} "
                  f"({len(start_versions)} packages)", file=sys.stderr)
        except ImportError:
            print("note: python3-debian not available; "
                  "resolved CVEs will not be filtered by start-date version",
                  file=sys.stderr)
        by_pkg = affected_packages(tracker, None, ignore, a.release, start_versions)
        note = f" (CVEs whose fix predates {a.start} excluded)" if start_versions else ""
        print(f"Release: {a.release}, since {a.start}{note}" +
              ("" if ignore else " (including unimportant)"))
        print_cve_report(by_pkg, a.list)
        return

    cves = nvd_cves(a.start, until, os.environ.get("NVD_API_KEY"))
    by_pkg = affected_packages(tracker, cves, ignore, a.release)
    cve_pkgs = set(by_pkg)
    adv_pkgs = advisory_packages(a.cache, a.start, until)

    print(f"Window: {a.start} .. {until}")
    print(f"CVEs published (NVD):                      {len(cves)}")
    print(f"Source packages affected by those CVEs:    {len(cve_pkgs)}")
    print(f"Source packages with a DSA/DLA update:     {len(adv_pkgs)}")
    print(f"  both:                                    {len(cve_pkgs & adv_pkgs)}")
    print(f"  CVE, no advisory in window:              {len(cve_pkgs - adv_pkgs)}")
    print(f"  advisory, no new CVE in window:          {len(adv_pkgs - cve_pkgs)}")
    if a.list:
        cats = {"both": cve_pkgs & adv_pkgs, "cve-only": cve_pkgs - adv_pkgs,
                "advisory-only": adv_pkgs - cve_pkgs}
        print()
        print("\n".join(sorted(cats[a.list])))


if __name__ == "__main__":
    main()

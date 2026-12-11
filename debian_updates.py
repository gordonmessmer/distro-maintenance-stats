#!/usr/bin/env python3
"""Compare Debian or Ubuntu source packages between two snapshot dates.

Data: Sources.xz from snapshot.debian.org or snapshot.ubuntu.com. A snapshot
timestamp is redirected to the nearest earlier snapshot. When several suites are
given, the highest version of each source package across them is used.

--release R is shorthand for the release plus its updates and security suites:
  debian: R, R-updates, debian-security:R-security
  ubuntu: R, R-updates, R-security

Requires: python3-debian (apt install python3-debian)

Examples:
    ./debian_updates.py --release trixie --from 2025-08-09
    ./debian_updates.py --distro ubuntu --release noble --from 2024-04-25
    ./debian_updates.py --suite bookworm --suite bookworm-updates \\
        --from 2023-06-10 --to 2024-06-10 --list changed
"""
import argparse
import lzma
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from debian.deb822 import Sources
from debian.debian_support import Version

# Per-distro presets. Add a new entry to support another snapshot service.
#   url:        template for Sources.xz ({ts}, {suite}, {component}, {archive})
#   archive:    default value for {archive} (None if the URL has no such field)
#   components: default components
#   release:    suites that --release expands to ({r} = release name)
DISTROS = {
    "debian": {
        "url": "https://snapshot.debian.org/archive/{archive}/{ts}/dists/{suite}/{component}/source/Sources.xz",
        "archive": "debian",
        "components": ["main"],
        "release": ["{r}", "{r}-updates", "debian-security:{r}-security"],
    },
    "ubuntu": {
        "url": "https://snapshot.ubuntu.com/ubuntu/{ts}/dists/{suite}/{component}/source/Sources.xz",
        "archive": None,
        "components": ["main", "universe"],
        "release": ["{r}", "{r}-updates", "{r}-security"],
    },
}
DEFAULT_CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "distro-stats"


def parse_date(s):
    if s == "now":
        return datetime.now(timezone.utc)
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)


def fetch(distro, archive, ts, suite, component, cache):
    """Download (with on-disk cache) Sources.xz and return its raw bytes.

    snapshot.debian.org redirects a timestamp to the nearest earlier snapshot.
    """
    key = cache / f"{distro}_{archive or ''}_{ts}_{suite}_{component}.Sources.xz"
    if not key.exists():
        url = DISTROS[distro]["url"].format(archive=archive, ts=ts, suite=suite, component=component)
        print(f"fetching {url}", file=sys.stderr)
        cache.mkdir(parents=True, exist_ok=True)
        tmp = key.with_suffix(".part")
        with urllib.request.urlopen(url, timeout=120) as r, open(tmp, "wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)
        tmp.rename(key)
    return key.read_bytes()


def load(distro, archive, when, suites, components, cache):
    """Return {source package: highest Version} across the given suites."""
    ts = when.strftime("%Y%m%dT%H%M%SZ")
    pkgs = {}
    for spec in suites:
        # "archive:suite" overrides the archive, e.g. debian-security:trixie-security
        arch, _, suite = spec.rpartition(":")
        arch = arch or archive
        for comp in components:
            try:
                data = fetch(distro, arch, ts, suite, comp, cache)
            except urllib.error.HTTPError as e:
                print(f"warning: {suite}/{comp} at {ts}: {e}", file=sys.stderr)
                continue
            for src in Sources.iter_paragraphs(lzma.decompress(data), use_apt_pkg=False):
                name, ver = src["Package"], Version(src["Version"])
                if name not in pkgs or ver > pkgs[name]:
                    pkgs[name] = ver
    return pkgs


def report_summary(old, new, start, end):
    unchanged = [p for p in old if p in new and new[p] == old[p]]
    upgraded = [p for p in old if p in new and new[p] > old[p]]
    downgraded = [p for p in old if p in new and new[p] < old[p]]
    removed = [p for p in old if p not in new]
    added = [p for p in new if p not in old]
    n = len(old)
    pct = lambda x: f"{100 * len(x) / n:6.2f}%"
    print(f"Source packages at {start}: {n}")
    print(f"Source packages at {end}: {len(new)}")
    print(f"  unchanged:  {len(unchanged):6d} {pct(unchanged)}")
    print(f"  changed:    {len(upgraded) + len(downgraded):6d} {pct(upgraded + downgraded)}"
          f"  (upgraded {len(upgraded)}, downgraded {len(downgraded)})")
    print(f"  removed:    {len(removed):6d} {pct(removed)}")
    print(f"  added:      {len(added):6d}  (new since start)")
    return {"unchanged": unchanged, "changed": upgraded + downgraded,
            "removed": removed, "added": added}



def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--distro", choices=sorted(DISTROS), default="debian",
                    help="snapshot service preset (default: debian)")
    ap.add_argument("--archive", default=None,
                    help="Debian only: debian (default) or debian-security")
    which = ap.add_mutually_exclusive_group(required=True)
    which.add_argument("--release", help="release name (e.g. trixie, noble); "
                                         "includes its updates and security suites")
    which.add_argument("--suite", action="append",
                       help="suite name, repeatable (e.g. trixie, trixie-updates, "
                            "debian-security:trixie-security)")
    ap.add_argument("--component", action="append", default=None,
                    help="repeatable (default: debian: main; ubuntu: main, universe)")
    ap.add_argument("--from", dest="start", required=True, help="YYYY-MM-DD or ISO datetime")
    ap.add_argument("--to", dest="end", default="now",
                    help="YYYY-MM-DD, ISO datetime, or 'now' (default)")
    ap.add_argument("--end-suite", action="append",
                    help="suites to use for the end date, if different from --suite "
                         "(e.g. start: trixie; end: trixie, trixie-updates)")
    ap.add_argument("--list", choices=["unchanged", "changed", "removed", "added"],
                    help="also print package names in this category")
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE,
                    help=f"download cache (default: {DEFAULT_CACHE})")
    a = ap.parse_args()

    d = DISTROS[a.distro]
    archive = a.archive or d["archive"]
    comps = a.component or d["components"]
    suites = [s.format(r=a.release) for s in d["release"]] if a.release else a.suite
    end_suites = a.end_suite or suites
    old = load(a.distro, archive, parse_date(a.start), suites, comps, a.cache)
    new = load(a.distro, archive, parse_date(a.end), end_suites, comps, a.cache)
    for label, pkgs, when, ss in (("start", old, a.start, suites), ("end", new, a.end, end_suites)):
        if not pkgs:
            sys.exit(f"error: no source packages found at {label} date ({when}) for "
                     f"suites {ss}, components {comps}. The suite may not have "
                     f"existed yet (or the snapshot service doesn't go back that far).")
    cats = report_summary(old, new, a.start, a.end)
    if a.list:
        print()
        for p in sorted(cats[a.list]):
            print(p)


if __name__ == "__main__":
    main()

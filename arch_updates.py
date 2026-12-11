#!/usr/bin/env python3
"""Compare Arch Linux source packages (pkgbase) between two dates. Stdlib only.

Data: pacman repo databases ({core,extra,multilib}.db). Each binary package has a
%BASE% (its source component), %VERSION% and %BUILDDATE%. Past dates come from the
Arch Linux Archive (archive.archlinux.org/repos/YYYY/MM/DD/), today from the live
mirror. The archive has no redirect to the nearest snapshot, so if the exact day
is missing the previous days are tried.

Reports, for the window [--from, --to]:
  * source package counts at both dates; unchanged / changed (version differs) /
    removed / added
  * number of source packages whose last build (max %BUILDDATE% over their binary
    packages) is on or after --from, in the --to snapshot

Caveat: Arch rebuilds packages for dependency changes without upstream changes
(pkgrel bumps), which count as changes here. Version *ordering* is not computed,
so changes are not split into upgrades/downgrades.

Examples:
    ./arch_updates.py --from 2025-08-10
    ./arch_updates.py --from 2025-01-01 --to 2025-07-01 --repo core --repo extra \\
        --list changed
"""
import argparse
import io
import os
import sys
import tarfile
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

LIVE = "https://geo.mirror.pkgbuild.com/{repo}/os/x86_64/{repo}.db"
ARCHIVE = "https://archive.archlinux.org/repos/{y:04d}/{m:02d}/{d:02d}/{repo}/os/x86_64/{repo}.db"
DEFAULT_REPOS = ["core", "extra", "multilib"]
DEFAULT_CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "distro-stats"
FALLBACK_DAYS = 7


def fetch_db(repo, day, cache):
    """Return (bytes, date actually used). Today is fetched live and not cached."""
    if day >= date.today():
        url = LIVE.format(repo=repo)
        print(f"fetching {url}", file=sys.stderr)
        with urllib.request.urlopen(url, timeout=120) as r:
            return r.read(), date.today()
    for back in range(FALLBACK_DAYS + 1):
        d = day - timedelta(days=back)
        path = cache / f"arch_{repo}_{d.isoformat()}.db"
        if path.exists():
            return path.read_bytes(), d
        url = ARCHIVE.format(y=d.year, m=d.month, d=d.day, repo=repo)
        try:
            print(f"fetching {url}", file=sys.stderr)
            with urllib.request.urlopen(url, timeout=120) as r:
                data = r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            raise
        cache.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return data, d
    raise SystemExit(f"error: no {repo} snapshot within {FALLBACK_DAYS} days before {day}")


def parse_desc(text):
    """Parse a pacman desc file into {FIELD: [values]}."""
    out, key = {}, None
    for line in text.splitlines():
        if line.startswith("%") and line.endswith("%"):
            key = line.strip("%")
            out[key] = []
        elif line and key:
            out[key].append(line)
    return out


def load(day, repos, cache):
    """Return {pkgbase: (version, last_build_timestamp)} across the repos."""
    comps = {}
    for repo in repos:
        data, used = fetch_db(repo, day, cache)
        if used != day and day < date.today():
            print(f"note: {repo}: no snapshot for {day}, used {used}", file=sys.stderr)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
            for m in tar:
                if not m.name.endswith("/desc"):
                    continue
                d = parse_desc(tar.extractfile(m).read().decode("utf-8", "replace"))
                base = (d.get("BASE") or d["NAME"])[0]
                built = int(d["BUILDDATE"][0])
                ver, prev = comps.get(base, (d["VERSION"][0], 0))
                comps[base] = (ver, max(built, prev))
    return comps


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from", dest="start", required=True, type=date.fromisoformat,
                    help="YYYY-MM-DD")
    ap.add_argument("--to", dest="end", default="now", help="YYYY-MM-DD or 'now' (default)")
    ap.add_argument("--repo", action="append",
                    help=f"repo name, repeatable (default: {', '.join(DEFAULT_REPOS)})")
    ap.add_argument("--list", choices=["unchanged", "changed", "removed", "added"],
                    help="also print package names in this category")
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE,
                    help=f"download cache (default: {DEFAULT_CACHE})")
    a = ap.parse_args()

    end = date.today() if a.end == "now" else date.fromisoformat(a.end)
    repos = a.repo or DEFAULT_REPOS
    old = load(a.start, repos, a.cache)
    new = load(end, repos, a.cache)

    unchanged = [p for p in old if p in new and new[p][0] == old[p][0]]
    changed = [p for p in old if p in new and new[p][0] != old[p][0]]
    removed = [p for p in old if p not in new]
    added = [p for p in new if p not in old]
    since_ts = datetime(a.start.year, a.start.month, a.start.day, tzinfo=timezone.utc).timestamp()
    rebuilt = [p for p, (_, t) in new.items() if t >= since_ts]

    n = len(old)
    pct = lambda x: f"{100 * len(x) / n:6.2f}%"
    print(f"Source packages at {a.start}: {n}")
    print(f"Source packages at {end}: {len(new)}")
    print(f"  unchanged:  {len(unchanged):6d} {pct(unchanged)}")
    print(f"  changed:    {len(changed):6d} {pct(changed)}  (version differs)")
    print(f"  removed:    {len(removed):6d} {pct(removed)}")
    print(f"  added:      {len(added):6d}  (new since start)")
    print(f"Source packages in the {end} snapshot with a build on/after {a.start}: "
          f"{len(rebuilt)} of {len(new)} ({100 * len(rebuilt) / len(new):.2f}%)")
    if a.list:
        print()
        cats = {"unchanged": unchanged, "changed": changed, "removed": removed, "added": added}
        print("\n".join(sorted(cats[a.list])))


if __name__ == "__main__":
    main()

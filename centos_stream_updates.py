#!/usr/bin/env python3
"""Count CentOS Stream source packages with a build between two dates.

CentOS Stream has no snapshots, but each SRPM repo retains several recent builds
of every package, each with a build timestamp. From that we report:
  * total unique source package names
  * how many have at least one build in [--from, --to) (changed) or not (unchanged)

Because only recent builds are retained, removed packages can't be detected and
packages first added during the window are indistinguishable from changed ones.

Requires only the Python stdlib. Repo metadata is usually zstd-compressed:
Python >= 3.14, the `zstandard` module, or the `zstd` command line tool
(apt install zstd) is needed.

Examples:
    ./centos_stream_updates.py --release 9 --from 2024-01-01
    ./centos_stream_updates.py --release 10 --from 2025-01-01 --to 2025-07-01 \\
        --repo BaseOS --repo AppStream --list changed
"""
import argparse
import gzip
import lzma
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

MIRROR = "https://mirror.stream.centos.org/{release}-stream/{repo}/source/tree/"
DEFAULT_REPOS = ["BaseOS", "AppStream", "CRB"]
DEFAULT_CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "distro-stats"
NS = {"c": "http://linux.duke.edu/metadata/common", "r": "http://linux.duke.edu/metadata/repo"}


@dataclass
class Build:
    name: str
    version: str   # epoch:ver-rel
    time: int      # unix timestamp
    repo: str


def parse_date(s):
    if s == "now":
        return datetime.now(timezone.utc)
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)


def download(url, dest):
    if dest.exists():
        return dest.read_bytes()
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"fetching {url}", file=sys.stderr)
    with urllib.request.urlopen(url, timeout=120) as r:
        data = r.read()
    dest.write_bytes(data)
    return data


def decompress(data, href):
    if href.endswith(".gz"):
        return gzip.decompress(data)
    if href.endswith(".xz"):
        return lzma.decompress(data)
    if href.endswith(".zst"):
        try:
            from compression import zstd  # Python 3.14+
            return zstd.decompress(data)
        except ImportError:
            pass
        try:
            import zstandard
            return zstandard.ZstdDecompressor().decompressobj().decompress(data)
        except ImportError:
            pass
        if shutil.which("zstd"):
            return subprocess.run(["zstd", "-dc"], input=data, check=True,
                                  capture_output=True).stdout
        sys.exit("error: need Python 3.14, the zstandard module, or the zstd tool "
                 "to read zstd-compressed repo metadata")
    return data


def load_repo(release, repo, cache):
    return load_repo_url(MIRROR.format(release=release, repo=repo),
                         f"centos-stream{release}_{repo}", repo, cache)


def load_repo_url(base, key, repo, cache):
    """Load Build records from any RPM repo URL (ending in '/', containing repodata/)."""
    # repomd.xml is always re-fetched; the primary file is cached by its checksummed name
    with urllib.request.urlopen(base + "repodata/repomd.xml", timeout=60) as r:
        repomd = ET.fromstring(r.read())
    href = next(d.find("r:location", NS).get("href") for d in repomd.findall("r:data", NS)
                if d.get("type") == "primary")
    raw = decompress(download(base + href, cache / f"{key}_{Path(href).name}"), href)
    builds = []
    for pkg in ET.fromstring(raw).findall("c:package", NS):
        v = pkg.find("c:version", NS)
        builds.append(Build(
            name=pkg.find("c:name", NS).text,
            version=f"{v.get('epoch')}:{v.get('ver')}-{v.get('rel')}",
            time=int(pkg.find("c:time", NS).get("build")),
            repo=repo,
        ))
    return builds


def report_summary(builds, args):
    by_name = defaultdict(list)
    for b in builds:
        by_name[b.name].append(b)
    since = int(parse_date(args.start).timestamp())
    until = int(parse_date(args.end).timestamp())

    updated = {n for n, bs in by_name.items() if any(since <= b.time < until for b in bs)}
    # Retention is limited, so if even the oldest retained build is inside the
    # range we can't tell whether the package changed earlier too.
    truncated = {n for n in updated if min(b.time for b in by_name[n]) >= since}
    oldest = min(b.time for b in builds)
    total = len(by_name)
    fmt = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d")
    print(f"Total SRPM builds retained: {len(builds)}")
    print(f"Unique source packages:     {total}")
    print(f"Oldest retained build:      {fmt(oldest)}")
    print(f"Range: {fmt(since)} .. {fmt(until)}")
    print(f"  unchanged:  {total - len(updated):6d} {100 * (total - len(updated)) / total:6.2f}%"
          f"  (no build in range)")
    print(f"  changed:    {len(updated):6d} {100 * len(updated) / total:6.2f}%  (a build in range)")
    print(f"  (of the changed, {len(truncated)} have no retained build before the range, "
          f"so may be new or may have had more updates than visible)")
    if since < oldest:
        print(f"warning: range starts before the oldest retained build ({fmt(oldest)}); "
              f"'unchanged' may undercount history", file=sys.stderr)
    return {"changed": updated, "unchanged": set(by_name) - updated}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--release", required=True, help="CentOS Stream release, e.g. 9 or 10")
    ap.add_argument("--repo", action="append",
                    help=f"repo name, repeatable (default: {', '.join(DEFAULT_REPOS)})")
    ap.add_argument("--from", dest="start", required=True, help="YYYY-MM-DD or ISO datetime")
    ap.add_argument("--to", dest="end", default="now",
                    help="YYYY-MM-DD, ISO datetime, or 'now' (default)")
    ap.add_argument("--list", choices=["unchanged", "changed"],
                    help="also print package names in this category")
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE,
                    help=f"download cache (default: {DEFAULT_CACHE})")
    a = ap.parse_args()

    builds = []
    for repo in a.repo or DEFAULT_REPOS:
        try:
            builds += load_repo(a.release, repo, a.cache)
        except urllib.error.HTTPError as e:
            print(f"warning: {repo}: {e}", file=sys.stderr)
    if not builds:
        sys.exit("error: no packages found")
    cats = report_summary(builds, a)
    if a.list:
        print()
        for n in sorted(cats[a.list]):
            print(n)


if __name__ == "__main__":
    main()

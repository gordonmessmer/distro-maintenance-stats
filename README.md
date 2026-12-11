# Distribution update and security statistics

Scripts that estimate how much maintenance work a Linux distribution needed
to do over a release (or a period of time), and how much it did, using the
distribution's public data:

- **Work needed:** the number of source packages that had a CVE reported to
  the distribution (security reports).
- **Work done:** the number of source packages that were updated (update
  reports).

Some data sources also show which CVEs are still open, and the scripts
report that where it's available.

| Script                      | Distribution     | Data                                         |
|-----------------------------|------------------|----------------------------------------------|
| `debian_updates.py`         | Debian, Ubuntu   | snapshot.debian.org, snapshot.ubuntu.com     |
| `arch_updates.py`           | Arch Linux       | Arch Linux Archive, live repo databases      |
| `centos_stream_updates.py`  | CentOS Stream    | SRPM repo metadata                           |
| `debian_security_stats.py`  | Debian           | Debian Security Tracker, DSA/DLA lists, NVD  |
| `fedora_security_stats.py`  | Fedora           | Red Hat Bugzilla security trackers           |
| `compare_distros.py`        | Fedora vs Debian | combines the above                           |

The data differs between distributions, so the scripts offer different
reports, and the numbers can't always be compared directly. Each script's
`--help` describes its data sources and caveats.

## Requirements

- Python 3.8 or newer. The scripts use only the standard library, except:
- `python3-debian` for `debian_updates.py`, `compare_distros.py`, and
  `debian_security_stats.py --release R --from DATE`.
- To read CentOS Stream metadata (zstd-compressed): Python 3.14+, the
  `zstandard` module, or the `zstd` command.

Some scripts import others, so keep them together in one directory.

## Common options

These options behave the same way in every script that supports them:

| Option            | Meaning                                                              |
|-------------------|----------------------------------------------------------------------|
| `--from DATE`     | Start of the period, `YYYY-MM-DD`.                                   |
| `--to DATE`       | End of the period, `YYYY-MM-DD` or `now` (the default).              |
| `--release NAME`  | Distribution release, e.g. `trixie`, `noble`, `10`, `43`.            |
| `--repo NAME`     | Repository to include; repeatable. Each script has its own defaults. |
| `--list CATEGORY` | Print the package names in one category after the summary.           |
| `--cache DIR`     | Download cache (default `~/.cache/distro-stats`, honoring `XDG_CACHE_HOME`). |

Results go to stdout, and progress messages go to stderr. "Source package" means
the Debian source package, the Arch `pkgbase`, or the RPM SRPM name/component.
Downloads are cached, so later runs over the same dates are fast. Live data,
such as today's repositories and the security trackers, is fetched again.

## Update reports

Each update script compares the source packages at `--from` with those at
`--to` and reports how many are **unchanged**, **changed**, **removed**, and
**added**. Pass one of those category names to `--list` to see the packages:

```sh
./debian_updates.py --release trixie --from 2025-08-09
./debian_updates.py --distro ubuntu --release noble --from 2024-04-25 --list changed
./arch_updates.py --from 2025-08-10 --to 2026-08-10
./centos_stream_updates.py --release 10 --from 2025-01-01
```

How each script differs:

- `debian_updates.py`: `--release R` includes R plus its `-updates` and
  `-security` suites. Use `--suite` (repeatable, `archive:suite` allowed)
  for any other combination, and `--end-suite` if the end date needs
  different suites. Changes are split into upgrades and downgrades.
- `arch_updates.py`: if the archive has no snapshot for a date, it uses the
  closest earlier day. Rebuilds that only bump pkgrel count as changes. It
  also reports how many packages were built on or after `--from`.
- `centos_stream_updates.py`: CentOS Stream has no snapshots, so this
  script counts packages with at least one retained build in the period.
  It only reports unchanged and changed.

### Fedora

There is no Fedora update script, because dnf can already answer the question.
A Fedora release repo never changes after release day. Its updates repo holds
the latest update for every source package that has been updated since then.

```sh
dnf repoquery --releasever=44 --repo=fedora-source --qf '%{name}\n' | sort -u | wc -l  # source packages at release
dnf repoquery --releasever=44 --repo=updates-source --qf '%{name}\n' | sort -u | wc -l # updated (or added) since
```

## Security reports

```sh
./debian_security_stats.py --release trixie                    # all tracker data for a release
./debian_security_stats.py --release trixie --from 2025-08-10  # CVEs open or fixed since a date
./debian_security_stats.py --from 2026-04-28 --to 2026-12-01   # CVEs published in a period (NVD, slow)
./fedora_security_stats.py --from 2026-04-28 --release 44 --list open
./compare_distros.py --fedora-release 44 --fedora-from 2026-04-28 \
    --debian-release trixie --debian-from 2025-08-10 --json results.json
```

Each security script reports how many source packages are **affected**
(have had a security issue reported), and how many still have one **open**.
Both are valid `--list` categories.
Other figures depend on the data:

- `debian_security_stats.py` also counts individual CVEs. With `--release`
  and `--from`, it leaves out CVEs that were already fixed in the starting
  snapshot. Without `--release`, it compares CVEs published in the period
  (via NVD) with packages that got a DSA/DLA.
- `fedora_security_stats.py` counts Bugzilla tracker bugs filed in the
  period. `--release` matches the `[fedora-N]`/`[fedora-all]` tag in the bug
  summary, so it is approximate. "Open" means not CLOSED, which doesn't
  reliably show whether a release got the fix.
- `compare_distros.py` puts the two measures side by side for Fedora and
  Debian, from each release's release date: packages with a CVE, packages
  updated, and packages with a CVE but no update.

### Arch Linux

There is no Arch security script. The Arch Security Tracker has no dates, and
it has covered few CVEs since 2022 (tens per year, compared with thousands
before then). Its counts would mostly show how much tracking was done, not how
many packages were affected, so they can't be compared with Debian or Fedora.

API keys are optional. Set them in the environment to avoid rate limits:

| Variable           | Used by                                             |
|--------------------|-----------------------------------------------------|
| `BUGZILLA_API_KEY` | `fedora_security_stats.py`, `compare_distros.py`    |
| `NVD_API_KEY`      | `debian_security_stats.py` (NVD mode), `compare_distros.py` |

## License

0BSD; see `LICENSE`.

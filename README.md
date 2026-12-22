# Wayback Archive OSINT

Summarise a domain's public history in the Wayback Machine: first and
latest captures, snapshot counts by year, status codes and content types,
the most frequently archived paths, and flags for sensitive-looking paths
(admin panels, backups, config files) that were once publicly reachable.

It uses the Internet Archive's public CDX API plus the Availability API
(for the latest homepage capture, since CDX rows come back oldest-first).
Only index metadata is fetched — no archived pages are downloaded.
Python 3 standard library only, nothing to install.

## Usage

```bash
# Live lookup for a domain (public CDX API)
python3 wayback_archive_osint.py example.com

# Cap how many CDX rows are fetched (default 5000, oldest first)
python3 wayback_archive_osint.py example.com --limit 200

# Machine-readable output
python3 wayback_archive_osint.py example.com --json

# Offline demo on bundled synthetic data
python3 wayback_archive_osint.py --sample

# Parse a saved CDX JSON response
python3 wayback_archive_osint.py --file samples/sample_cdx.json
```

Exit codes: `0` = no review findings, `1` = at least one `[review]`
finding (e.g. a historically archived sensitive-looking path),
`2` = usage or network error.

## Example run (offline sample)

```text
$ python3 wayback_archive_osint.py --sample
Wayback archive report: sample-shop.example
============================================================
Snapshots returned : 9
First capture      : 2008-03-14
Last in rows       : 2024-06-01
Distinct URLs      : 7
Distinct contents  : 9 (unique digests)
By year            : 2008:1, 2010:2, 2015:2, 2020:2, 2024:2
By status code     : 200:8, 404:1
By content type    : text/html:8, application/zip:1

Most archived paths:
      4  /
      2  /products
      1  /admin/login
      1  /backup.zip
      1  /old-page

Findings:
  [info] Archive history spans 18 years (first capture 2008-03-14) - old pages may reveal previous owners, products, or contact details.
  [review] Historically archived sensitive-looking path: /admin/login (1 snapshot) - check it is not still publicly reachable.
  [review] Historically archived sensitive-looking path: /backup.zip (1 snapshot) - check it is not still publicly reachable.
  [info] 1 snapshot captured HTTP error responses (4xx/5xx).
```

A live run against `example.com --limit 200` reported 200 capped rows
(first capture 2002-01-20, latest homepage capture 2026-12-22 via the
Availability API). Because CDX rows are oldest-first, when results are
capped the counts and paths describe the earliest snapshots — raise
`--limit` for large sites.

## Why this matters

A site's archive history is public OSINT gold: it can reveal previous
owners, old products and pricing, forgotten sub-pages, and paths that
should never have been public. Defensively, running this on your own
domain tells you what an attacker can learn about your past — and which
old paths to double-check are really gone.

## Authorised use only

Use this tool only on domains you own or are authorised to research.
Archived snapshots are public data, but respect the site owner's rights,
the Internet Archive's terms of use, and rate limits. This tool only
reads public index metadata; it does not bypass access controls, and a
flagged historical path is a prompt to check your own site — not an
invitation to probe someone else's.

## License

MIT — see [LICENSE](LICENSE).

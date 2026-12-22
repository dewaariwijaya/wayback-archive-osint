#!/usr/bin/env python3
"""Wayback Archive OSINT - summarise public Wayback Machine snapshots.

Queries the Internet Archive's public CDX API for a domain and reports
first/last capture, snapshot counts by year, status codes, content types,
and the most frequently archived paths. Public data only; nothing is
downloaded except the CDX index rows themselves.

Authorised use only: use on domains you own or are authorised to research.
Archived pages are public, but respect the site owner's rights and the
Internet Archive's terms of use.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

CDX_URL = "https://web.archive.org/cdx/search/cdx"
AVAILABLE_URL = "https://archive.org/wayback/available"
USER_AGENT = "wayback-archive-osint/1.0 (public CDX API client)"
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
# Path fragments that are interesting in a site's public history: old admin
# panels, backups, or config files that were once publicly reachable.
NOTABLE_HINTS = (
    "admin", "login", "backup", ".env", "config", "wp-admin", "phpmyadmin",
    ".git", "staging", "private",
)


def normalise_domain(raw):
    """Accept 'example.com', 'https://example.com/path' -> 'example.com'."""
    text = raw.strip()
    if "://" in text:
        text = urllib.parse.urlparse(text).netloc
    text = text.split("/")[0].split(":")[0].rstrip(".").lower()
    if text.startswith("www."):
        text = text[4:]
    if not DOMAIN_RE.match(text):
        raise ValueError(f"not a valid domain: {raw!r}")
    return text


def fetch_cdx(domain, limit, timeout=30):
    params = {
        "url": domain + "/*",
        "output": "json",
        "fl": "timestamp,original,statuscode,mimetype,digest",
        "limit": str(limit),
    }
    url = CDX_URL + "?" + urllib.parse.urlencode(params)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    last_exc = None
    for _attempt in range(2):  # the CDX service drops connections at times
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read().decode("utf-8", "replace")
            return parse_cdx(body)
        except (ConnectionError, TimeoutError) as exc:
            last_exc = exc
    raise last_exc


def fetch_latest_homepage(domain, timeout=30):
    """Latest archived homepage snapshot via the Availability API.

    The CDX API returns rows oldest-first, so when results are capped the
    newest capture is not in the rows; this fills that gap. Returns an
    ISO timestamp string or None (failure here is non-fatal).
    """
    url = AVAILABLE_URL + "?" + urllib.parse.urlencode({"url": domain})
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
        closest = data.get("archived_snapshots", {}).get("closest", {})
        when = parse_timestamp(closest.get("timestamp", ""))
        return when.isoformat() if when else None
    except Exception:
        return None


def parse_cdx(body):
    """Parse CDX JSON (first row is the header) into a list of dicts."""
    body = body.strip()
    if not body:
        return []
    rows = json.loads(body)
    if not rows:
        return []
    header = rows[0]
    records = []
    for row in rows[1:]:
        record = dict(zip(header, row))
        if record.get("timestamp"):
            records.append(record)
    return records


def parse_timestamp(ts):
    """CDX timestamps are YYYYMMDDHHMMSS (sometimes shorter)."""
    ts = (ts or "").ljust(14, "0")[:14]
    try:
        return datetime.strptime(ts, "%Y%m%d%H%M%S").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None


def path_of(original):
    parsed = urllib.parse.urlparse(original)
    path = parsed.path or "/"
    return path


def summarise(domain, records, limit, capped, latest_homepage=None):
    times = [t for t in (parse_timestamp(r["timestamp"]) for r in records) if t]
    years = Counter(t.year for t in times)
    statuses = Counter(r.get("statuscode") or "-" for r in records)
    mimetypes = Counter(r.get("mimetype") or "-" for r in records)
    paths = Counter(path_of(r.get("original", "")) for r in records)
    distinct_urls = len({r.get("original", "") for r in records})
    distinct_digests = len(
        {r["digest"] for r in records if r.get("digest") and r["digest"] != "-"}
    )

    findings = []
    if not records:
        findings.append(
            ("info", "No Wayback snapshots found - the domain has no "
                     "public archive history (or was excluded).")
        )
    else:
        first, last = min(times), max(times)
        age_days = (datetime.now(timezone.utc) - first).days
        if age_days > 3650:
            findings.append(
                ("info", f"Archive history spans {age_days // 365} years "
                         f"(first capture {first:%Y-%m-%d}) - old pages may "
                         "reveal previous owners, products, or contact details.")
            )
        notable = sorted(
            {p for p in paths if any(h in p.lower() for h in NOTABLE_HINTS)}
        )
        for path in notable[:10]:
            noun = "snapshot" if paths[path] == 1 else "snapshots"
            findings.append(
                ("review", f"Historically archived sensitive-looking path: "
                           f"{path} ({paths[path]} {noun}) - check it "
                           "is not still publicly reachable.")
            )
        errors = sum(n for code, n in statuses.items()
                     if code.isdigit() and int(code) >= 400)
        if errors:
            noun = "snapshot" if errors == 1 else "snapshots"
            findings.append(
                ("info", f"{errors} {noun} captured HTTP error "
                         "responses (4xx/5xx).")
            )
        if capped:
            findings.append(
                ("info", f"Results capped at --limit {limit}: CDX rows are "
                         "oldest-first, so counts/paths describe the "
                         "earliest snapshots; raise --limit for more.")
            )

    return {
        "domain": domain,
        "snapshots_returned": len(records),
        "capped": capped,
        "first_capture": min(times).isoformat() if times else None,
        "last_capture_in_rows": max(times).isoformat() if times else None,
        "latest_homepage_capture": latest_homepage,
        "distinct_urls": distinct_urls,
        "distinct_content_digests": distinct_digests,
        "by_year": dict(sorted(years.items())),
        "by_status": dict(statuses.most_common()),
        "by_mimetype": dict(mimetypes.most_common(10)),
        "top_paths": paths.most_common(15),
        "findings": [{"level": lvl, "message": msg} for lvl, msg in findings],
    }


def print_report(report):
    print(f"Wayback archive report: {report['domain']}")
    print("=" * 60)
    if report["snapshots_returned"] == 0:
        print("Snapshots returned : 0")
    else:
        print(f"Snapshots returned : {report['snapshots_returned']}"
              + (" (capped)" if report["capped"] else ""))
        print(f"First capture      : {report['first_capture'][:10]}")
        print(f"Last in rows       : {report['last_capture_in_rows'][:10]}")
        if report["latest_homepage_capture"]:
            print("Latest homepage    : "
                  f"{report['latest_homepage_capture'][:10]} "
                  "(Availability API)")
        print(f"Distinct URLs      : {report['distinct_urls']}")
        print(f"Distinct contents  : {report['distinct_content_digests']} "
              "(unique digests)")
        years = ", ".join(f"{y}:{n}" for y, n in report["by_year"].items())
        print(f"By year            : {years}")
        statuses = ", ".join(f"{c}:{n}" for c, n in report["by_status"].items())
        print(f"By status code     : {statuses}")
        mimes = ", ".join(f"{m}:{n}" for m, n in report["by_mimetype"].items())
        print(f"By content type    : {mimes}")
        print("\nMost archived paths:")
        for path, count in report["top_paths"]:
            print(f"  {count:>5}  {path}")
    if report["findings"]:
        print("\nFindings:")
        for finding in report["findings"]:
            print(f"  [{finding['level']}] {finding['message']}")
    else:
        print("\nFindings: none")


SAMPLE_ROWS = [
    ["timestamp", "original", "statuscode", "mimetype", "digest"],
    ["20080314120000", "http://sample-shop.example/", "200", "text/html", "AAA111"],
    ["20100601120000", "http://sample-shop.example/", "200", "text/html", "BBB222"],
    ["20100601120500", "http://sample-shop.example/products", "200", "text/html", "CCC333"],
    ["20150520120000", "http://sample-shop.example/admin/login", "200", "text/html", "DDD444"],
    ["20150520121000", "http://sample-shop.example/backup.zip", "200", "application/zip", "EEE555"],
    ["20200101120000", "https://sample-shop.example/", "200", "text/html", "FFF666"],
    ["20200101120500", "https://sample-shop.example/old-page", "404", "text/html", "GGG777"],
    ["20240601120000", "https://sample-shop.example/", "200", "text/html", "HHH888"],
    ["20240601120500", "https://sample-shop.example/products", "200", "text/html", "III999"],
]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Summarise a domain's public Wayback Machine snapshots "
                    "via the CDX API (public data only)."
    )
    parser.add_argument("domain", nargs="?",
                        help="domain to look up, e.g. example.com")
    parser.add_argument("--limit", type=int, default=5000,
                        help="max CDX rows to fetch (default 5000)")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    parser.add_argument("--sample", action="store_true",
                        help="run offline on bundled synthetic CDX data")
    parser.add_argument("--file", metavar="PATH",
                        help="parse a saved CDX JSON response from a file")
    args = parser.parse_args(argv)

    modes = sum([bool(args.domain), args.sample, bool(args.file)])
    if modes != 1:
        parser.error("give exactly one of: a domain, --sample, or --file PATH")
    if args.limit < 1:
        parser.error("--limit must be at least 1")

    capped = False
    latest_homepage = None
    if args.sample:
        domain = "sample-shop.example"
        records = parse_cdx(json.dumps(SAMPLE_ROWS))
    elif args.file:
        path = Path(args.file)
        if not path.is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 2
        try:
            records = parse_cdx(path.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            print(f"error: could not parse CDX JSON: {exc}", file=sys.stderr)
            return 2
        domain = path.name
    else:
        try:
            domain = normalise_domain(args.domain)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        try:
            records = fetch_cdx(domain, args.limit)
        except urllib.error.HTTPError as exc:
            print(f"error: CDX API returned HTTP {exc.code}", file=sys.stderr)
            return 2
        except (urllib.error.URLError, TimeoutError, ConnectionError,
                ValueError) as exc:
            print(f"error: could not reach the CDX API: {exc}", file=sys.stderr)
            return 2
        capped = len(records) >= args.limit
        latest_homepage = fetch_latest_homepage(domain)

    report = summarise(domain, records, args.limit, capped, latest_homepage)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return 1 if any(f["level"] == "review" for f in report["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())

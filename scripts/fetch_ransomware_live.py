#!/usr/bin/env python3
"""Fetch the most recently disclosed ransomware victims from ransomware.live.

No auth, but rate-limited to 1 request/minute per endpoint, which is a real
constraint.

/v2/recentvictims returns only the latest ~100 victims, so to keep
MAX_ENTRIES (200) the list is topped up from the month listing

    GET https://api.ransomware.live/v2/victims/<YYYY>/<MM>

(the endpoint fetch_ransomware_trends.py uses daily). Normally that is one
extra request, the current month. Early in a month, when the current month
has too few victims, the previous month is fetched as well, REQUEST_SPACING_S
later. The two sources are merged, de-duplicated and sorted newest first by
`discovered`.

The month listing is best effort: if it fails (a 429 because the daily
trends job hit the same endpoint, TLS, timeout, odd shape), the file is
still written from /recentvictims alone. If /recentvictims fails too and
nothing usable comes back, the previous file is kept.

Standalone contextual feed, not IOC enrichment: no IP extraction.
"""

import datetime
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import fetch_capped, now_iso, write_atomic

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VICTIMS_PATH = os.path.join(BASE, "data", "ransomware_victims.json")
RECENT_VICTIMS_URL = "https://api.ransomware.live/v2/recentvictims"
MONTH_URL = "https://api.ransomware.live/v2/victims/{year:04d}/{month:02d}"
USER_AGENT = "CyberThreatDashboard/1.0 (ransomware recent victims)"
# api.ransomware.live's TLS certificate expired in Nov 2026: wait for it to be renewed, never pass verify=False.

MAX_ENTRIES = 200
TIMEOUT_S = 30  # per socket read
RECENT_DEADLINE_S = 60
RECENT_MAX_BYTES = 5 * 1024 * 1024
MONTH_DEADLINE_S = 120  # a month is a few MB and normally takes seconds
MONTH_MAX_BYTES = 50 * 1024 * 1024
REQUEST_SPACING_S = 65  # same endpoint twice: 1 request/minute, plus margin
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")


def fetch_json(url, max_bytes, deadline_s):
    """Parsed JSON list, or None on any error."""
    try:
        body = fetch_capped(
            url, max_bytes, deadline_s, timeout=TIMEOUT_S,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
        data = json.loads(body)
    except Exception as e:
        print(f"ransomware.live {url}: fetch failed: {e}")
        return None
    if not isinstance(data, list):
        print(f"ransomware.live {url}: unexpected response shape, skipping.")
        return None
    return [r for r in data if isinstance(r, dict)]


def record(entry):
    """Normalise one entry from either endpoint (the month listing has used
    some alternative field names), or None without a usable discovered date."""
    published = str(entry.get("discovered") or "").strip()
    if not DATE_RE.match(published):
        return None
    return {
        "group": entry.get("group") or entry.get("group_name"),
        "victim": entry.get("victim") or entry.get("post_title"),
        "country": entry.get("country"),
        "sector": entry.get("activity") or entry.get("sector"),
        "published": published,
        "domain": entry.get("domain") or entry.get("website"),
        "url": entry.get("url") or entry.get("post_url"),
    }


def sort_key(rec):
    # "2026-12-11T22:41:59.52+00:00" and "2026-12-11 22:41:59" order the same.
    return rec["published"].replace(" ", "T")


def dedupe_key(rec):
    victim = " ".join(str(rec.get("victim") or "").split()).casefold()
    group = " ".join(str(rec.get("group") or "").split()).casefold()
    return (group, victim, sort_key(rec)[:16])  # to the minute


def merge(*lists):
    out, seen_keys, seen_urls = [], set(), set()
    for entries in lists:
        for entry in entries or []:
            rec = record(entry)
            if not rec:
                continue
            k = dedupe_key(rec)
            url = rec.get("url")
            if k in seen_keys or (url and url in seen_urls):
                continue
            seen_keys.add(k)
            if url:
                seen_urls.add(url)
            out.append(rec)
    out.sort(key=sort_key, reverse=True)
    return out[:MAX_ENTRIES]


def month_listing(year, month):
    return fetch_json(MONTH_URL.format(year=year, month=month), MONTH_MAX_BYTES, MONTH_DEADLINE_S)


def main(today=None):
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    recent = fetch_json(RECENT_VICTIMS_URL, RECENT_MAX_BYTES, RECENT_DEADLINE_S)

    # Top up from the month listing(s), best effort.
    months = []
    current = month_listing(today.year, today.month)
    if current is not None:
        months.append(current)
        if len(merge(recent, current)) < MAX_ENTRIES:
            prev = (today.replace(day=1) - datetime.timedelta(days=1))
            time.sleep(REQUEST_SPACING_S)
            previous = month_listing(prev.year, prev.month)
            if previous is not None:
                months.append(previous)

    victims = merge(recent, *months)
    if not victims:
        print("ransomware.live: nothing usable fetched, keeping the previous file.")
        return

    payload = {"generated_at": now_iso(), "victims": victims}
    write_atomic(VICTIMS_PATH, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    print(
        f"ransomware.live: {len(victims)} recent victims recorded "
        f"({len(recent or [])} from /recentvictims, {sum(len(m) for m in months)} in month listings)."
    )


if __name__ == "__main__":
    main()

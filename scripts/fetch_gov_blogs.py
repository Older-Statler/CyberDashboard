#!/usr/bin/env python3
"""Fetch the latest posts from the NCSC blog and GOV.UK government blogs
(blog.gov.uk) via their public RSS/Atom feeds.

Writes data/gov_blogs.json: {generated_at, max_age_days, sources, items}.
Each item is {title, link, source, published, summary, cyber}.
`cyber` is a keyword guess for "this post is about security", which the
page offers as a filter: the GOV.UK blogs cover digital government in
general, while every NCSC post counts as cyber.

Unlike the UK news headlines (48h window), blogs post every week or two,
so this keeps the newest MAX_PER_SOURCE posts per source that are under
MAX_AGE_DAYS old.

No auth. One request per source per run. A failing source is recorded in
`sources` and skipped; if every source fails, the previous file is left
untouched so the page keeps showing the last good list.
"""

import datetime
import json
import os

import requests

from fetch_uk_news import CYBER_RE, USER_AGENT, clean_text, iso, now_utc, parse_feed

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_PATH = os.path.join(BASE, "data", "gov_blogs.json")

MAX_AGE_DAYS = 180
MAX_PER_SOURCE = 10

# (name, url, link_filter). The NCSC "blog post" feed also carries /news/
# items, which the UK news tab already shows, so only /blogs/ links are kept.
SOURCES = [
    ("NCSC", "https://www.ncsc.gov.uk/api/1/services/v1/blog-post-rss-feed.xml", "/blogs/"),
    ("GDS", "https://gds.blog.gov.uk/feed/", None),
    ("Technology in government", "https://technology.blog.gov.uk/feed/", None),
    ("Government Digital and Data", "https://cddo.blog.gov.uk/feed/", None),
    ("Government Security", "https://securityprofession.blog.gov.uk/feed/", None),
]


def fetch_source(name, url, link_filter, cutoff):
    resp = requests.get(url, timeout=30, headers={"User-Agent": USER_AGENT})
    resp.raise_for_status()
    items = []
    for title, link, published, summary in parse_feed(resp.content):
        title = clean_text(title)
        link = (link or "").strip()
        if not title or not link.startswith("https://"):
            continue
        if link_filter and link_filter not in link:
            continue
        if published is None or published < cutoff:
            continue
        summary = clean_text(summary)
        items.append(
            {
                "title": title,
                "link": link,
                "source": name,
                "published": iso(published),
                "summary": summary,
                "cyber": name == "NCSC" or bool(CYBER_RE.search(f"{title} {summary}")),
            }
        )
    # Feeds are usually newest first, but don't rely on it.
    items.sort(key=lambda i: i["published"], reverse=True)
    return items[:MAX_PER_SOURCE]


def main():
    now = now_utc()
    cutoff = now - datetime.timedelta(days=MAX_AGE_DAYS)
    all_items, sources = [], []

    for name, url, link_filter in SOURCES:
        try:
            items = fetch_source(name, url, link_filter, cutoff)
            sources.append({"name": name, "status": "ok", "count": len(items)})
            all_items.extend(items)
        except Exception as e:
            print(f"Gov blogs: {name} failed: {e}")
            sources.append({"name": name, "status": "error", "count": 0, "error": str(e)[:200]})

    if not any(s["status"] == "ok" for s in sources):
        print("Gov blogs: every source failed, keeping previous file.")
        return

    seen, deduped = set(), []
    for item in sorted(all_items, key=lambda i: i["published"], reverse=True):
        key = item["link"].split("?")[0].rstrip("/").lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)

    payload = {
        "generated_at": iso(now),
        "max_age_days": MAX_AGE_DAYS,
        "sources": sources,
        "items": deduped,
    }
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    print(f"Gov blogs: {len(deduped)} posts from {len(sources)} sources.")


if __name__ == "__main__":
    main()

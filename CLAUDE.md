# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A static threat-intel dashboard. There is no backend and no build step: GitHub Actions runs Python scripts that fetch feeds and commit JSON into `data/`, and GitHub Pages serves `index.html` / `app.js` / `styles.css`, which read those JSON files same-origin. README.md has the full feature tour, setup (repo secrets, OTX subscriptions) and per-feed operational gotchas.

## Commands

```bash
pip install -r requirements.txt              # only dependency is requests

# Serve the dashboard locally (same as .claude/launch.json)
python -m http.server 8791                   # then open http://localhost:8791

# Run one feed fetch, then rebuild the snapshot (main 30-min pipeline)
python scripts/fetch_kev.py                  # writes data/raw/cisa_kev.json (gitignored)
python scripts/build_snapshot.py             # merges data/raw/*.json -> data/latest.json

# Daily enrichment scripts read data/latest.json and write their own data/*.json
python scripts/fetch_epss.py
```

Keyed fetchers read their key from env vars (`THREATFOX_AUTH_KEY`, `URLHAUS_AUTH_KEY`, `MALWAREBAZAAR_AUTH_KEY`, `OTX_API_KEY`, `GREYNOISE_API_KEY`, `ABUSEIPDB_API_KEY`). Without one, the script records an error or no-ops; it does not crash.

There are no tests, linter, or JS tooling. Verify changes by running the scripts and loading the page in a browser.

## Architecture

**Two pipelines, two workflows:**

- `.github/workflows/fetch-feeds.yml` (every 30 min): the six bulk feeds (ThreatFox, URLhaus, MalwareBazaar, CISA KEV, OTX, Blocklist.de), plus ransomware.live and UK news headlines (`fetch_uk_news.py`, RSS, last 48h), which write their own `data/ransomware_victims.json` / `data/uk_news.json` and are committed alongside `latest.json`. Each `fetch_*.py` calls `common.write_raw()` to produce `data/raw/<feed>.json` with `{status, fetched_at, count, items, error?}`. `build_snapshot.py` merges these into `data/latest.json`. If a feed's raw file is missing or `status == "error"`, it **carries forward the previous snapshot's items** for that feed, so one broken feed never blanks the dashboard. Only `data/latest.json` is committed.
- `.github/workflows/daily-intel.yml` (06:23 UTC): enrichment and auxiliary sources (GreyNoise, geo/ASN, EPSS, EPSS movers, Tor exits, InternetDB, AbuseIPDB, Spamhaus DROP, ransomware trends, trend rollup). Tor exits are context only and deliberately not a `computeSignalCount` signal. `ransomware_trends.json` is `git add`-ed only if it exists, since a missing path would fail the whole commit. New fetchers should use `fetch_capped()` (size cap, wall-clock deadline, https-only) and `write_atomic()` from `scripts/common.py`, and their workflow steps need a `timeout-minutes` that fits inside the job's 90-minute limit. These **read `data/latest.json`** instead of `data/raw/`, and each writes its own committed file in `data/`. Per-IP enrichers get their IP set from `scripts/lib/extract_ips.py`: `get_ips_from_snapshot()` returns a set, and the quota-limited enrichers (GreyNoise, InternetDB, AbuseIPDB) use `get_ranked_ips_from_snapshot()` so their per-run cap goes to the highest-priority IPs first. Use these rather than re-implementing extraction. `internetdb.json` and `abuseipdb.json` are full lookup caches the scripts depend on; the page loads the slim `*_view.json` copies written by `build_enrichment_views.py`. If you add a field the page reads, add it to that script too.

Every step uses `continue-on-error: true`, and each script catches its own exceptions. Keep new scripts fault-tolerant in the same way.

**Rate and quota caps are deliberate.** Several scripts self-limit to stay inside free tiers: GreyNoise about 7/day, which is why it runs in the daily workflow and not the 30-min cron; geo max 500 new IPs per run with a permanent cache; InternetDB 300 per run with a 30-day TTL; AbuseIPDB 500/day with a 14-day TTL; EPSS chunks of 100 CVEs; ransomware.live 1 request/min per endpoint. Don't raise these without checking the provider's limits (see README "Operational notes").

**Frontend (`app.js`):** a single IIFE with one `state` object. `loadData()` fetches `latest.json` (streamed with progress) plus every auxiliary JSON via `fetchJsonBestEffort`. A missing or failed auxiliary file must degrade silently, with no badge or panel shown and nothing broken. `render()` then builds everything client-side: KPIs, per-feed tables (`renderTable` with sort, search and export), cross-feed correlation and signal-count scoring (`buildCorrelation` / `computeSignalCount`), triage digest, watchlist (stored in `localStorage` only), sparklines, and the geo choropleth from `assets/world-map.svg`. All HTML is built from strings, so pass feed data through `escapeHtml()`.

IOC detail drawer: `buildCorrelation` keeps every IOC (not just correlated ones) in `state.iocIndex`, keyed `type|value`, with a reference to each source item. Any element with `data-ioc-type` / `data-ioc-value` attributes opens the drawer through one delegated handler (`initIocDrawer`); use `iocButton(norm)` to add a trigger. `render()` ends with `refreshIocDrawer()` so an open drawer follows auto-refresh.

CVE detail pop-up: CVE ids in the KEV table are `cveOpenButton()` triggers (`button[data-cve]`) handled by `initCveModal`. The dialog combines the KEV item, EPSS and OTX pulses from memory with per-CVE detail from `data/kev_details/<year>.json` (lazy-loaded per year, plus `meta.json` for source status and CWE names), written daily by `scripts/fetch_kev_details.py` from NVD (`hasKev`, bulk), cvelistV5 (CNA + CISA ADP SSVC, cached 30 days, 400 per run), MITRE ATT&CK STIX (groups/campaigns/software citing the CVE) and CTID's KEV→ATT&CK mappings. Missing shards degrade to the KEV-only view.

New since last visit: `computeSince()` runs in `render()` after `buildCorrelation()` and marks items whose id isn't in the stored baseline (localStorage `ctd-seen`; `ctd-seen-active` holds the last-activity time). `sinceAfterLoad()` at the end of `loadData()` handles visit boundaries (more than 60 minutes idle) and captures ids. To track a new table, give its `FEED_DEFS` entry `sinceCat` and `sinceKey`; `renderTable` then adds the NEW badge and the "new only" filter. Correlated IOCs are only tracked at `SEEN_IOC_MIN_SIGNALS` (2) or more, to keep storage small.

KEV vendor watchlist: terms live in localStorage `threatDashboardKevVendors` and are compiled into matchers in `state.kevWatch` once per edit (escaped, whole-word Unicode RegExp over normalized vendor + product). A `FEED_DEFS` entry's `isWatched` hook makes `renderTable` add the `watchlist-match` highlight and the "Watched only" filter (applied after "New only", before search). `scrollToMatch` turns both filters off so a jump can't land on an empty table.

Shareable links: view state lives in the URL fragment (`tab`, `q`, `sort`, `uk`, `ioc`, `cc`; format in the comment at the top of the "Shareable links" section). The fragment is attacker-controlled: `parseHashState` validates every key against allow-lists and length caps, and values may only reach the page via `.value`, `textContent` or the escaped render paths. State changes call `scheduleHashSync()`, which writes `buildHash("live")` with `history.replaceState` (debounced), not `pushState`. The live address bar deliberately omits `q` and `ioc` (they'd land in browser history); only the "Copy link" buttons include them (`buildHash("view")`, or `"ioc"` for the drawer). The page must not run framed: the `<head>` script adds `html.is-framed` and the DOMContentLoaded handler returns early. If you add view state worth sharing, add it to `parseHashState`/`buildHash`; never put per-browser state (watchlists, "New only", "Watched only", the "new since" baseline) in the fragment.

Layout: a full-width command center (KPIs and triage | ransomware globe | live 72h victim feed), then a tabbed "data deck" holding every table. Section ids such as `section-<feed>` and `geo-section` are what `scrollToMatch` and the tabs target, so keep them stable; `activateTab()` must run before scrolling to a section. The globe (`initGlobe` / `updateGlobe`) lazy-loads globe.gl, topojson-client and world-atlas from jsDelivr at pinned versions, and the page must keep working if that fails or WebGL is off. `render()` processes every IP in every feed, so per-IP lookups must stay cheap: an uncached Spamhaus DROP check once took over a minute of CPU.

**Hard constraints (by design):**
- The browser never calls external threat-intel APIs, and API keys live only in Actions secrets. New data sources go through a Python script plus a committed JSON file.
- No backend or shared storage: watchlist stays per-browser, there's no alerting, and there's no historical IOC archive. `trends.json` holds daily counts only, capped at 90 entries.

**Adding a bulk feed** touches several hard-coded lists: `FEEDS` in `build_snapshot.py` and `append_trend.py`, `FEED_LABELS` and the table/column definitions in `app.js`, `get_ips_from_snapshot()` if the feed carries IPs, a section in `index.html`, and a step plus secret in `fetch-feeds.yml`. Daily scripts also need their output path added to the `git add` line in `daily-intel.yml`.

## Repo conventions

- `data/*.json` is bot-committed with `[skip ci]` messages, and most of git history is these commits. Expect frequent upstream data commits, so pull before pushing. Avoid hand-editing data files except to test.
- Scheduled workflows auto-disable after 60 days without repo activity; successful data commits normally keep them alive.

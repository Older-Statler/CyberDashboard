# Cyber Threat Dashboard

A static, browser-based dashboard of current IOCs, known-exploited vulnerabilities, and
attack-source IPs, pulled from six free/open-source threat intel feeds. There is no server
to run: a GitHub Actions cron job does the fetching and commits a JSON snapshot; GitHub
Pages serves the static site that reads it.

## How it works

```
GitHub Actions (cron, every 30 min)
   -> scripts/fetch_*.py pull each feed (using repo secrets for auth)
   -> scripts/build_snapshot.py merges them into data/latest.json
   -> scripts/fetch_ransomware_live.py refreshes data/ransomware_victims.json
   -> scripts/fetch_uk_news.py refreshes data/uk_news.json (UK cyber headlines, last 48h)
   -> scripts/fetch_gov_blogs.py refreshes data/gov_blogs.json (latest NCSC and GOV.UK blog posts)
   -> commits them if they changed
   -> GitHub Pages serves the repo, including data/latest.json

Browser
   -> loads index.html / app.js
   -> fetches data/latest.json (same-origin, no CORS issue, no keys involved)
   -> renders everything client-side
```

A second workflow (`daily-intel.yml`) runs once a day and pulls seven more sources, each
as its own independently-fault-tolerant step, all committed as small JSON files the
frontend reads the same way it reads `latest.json`:

- annotates IPs seen across the feeds with GreyNoise Community classifications
  (`data/enrichment.json`) — separate from the main cron because GreyNoise's free tier is
  quota-limited (~50/week); bundling it into a 30-minute cron would exhaust it in hours.
- geolocates + ASN-tags IPs via ip-api.com's free batch endpoint, building a permanent
  cache (`data/geo.json`) and a recomputed aggregate (`data/geo_summary.json`) for the
  world map / top-countries / top-ASNs view.
- scores every KEV CVE's exploit probability via FIRST.org's EPSS API (`data/epss.json`).
- looks up what's actually exposed on IPs via Shodan InternetDB (`data/internetdb.json`).
- looks up crowd-sourced abuse reports via AbuseIPDB (`data/abuseipdb.json`) — optional,
  needs a free key.
- fetches Spamhaus DROP's criminal-controlled netblocks (`data/spamhaus_drop.json`).
- appends today's per-feed item counts to a small rolling history (`data/trends.json`,
  capped at 90 days) that drives the sparklines in each feed's header.

Feeds are not called directly from the browser because none of them serve permissive
CORS headers, and several require an API key that can't be safely shipped in client-side
JS. Doing the fetch inside GitHub Actions keeps keys server-side (as encrypted secrets)
while keeping the actual dashboard 100% static. Everything added in phases 2 and 3
(correlation, triage digest, watchlist, export, the extended signal-count scoring) follows
the same rule and runs entirely client-side from data already loaded — no new external
calls from the browser at all. The one external fetch the page makes is for display
libraries: the 3D globe loads globe.gl, topojson-client and world-atlas country shapes
from jsDelivr (pinned versions). If that fails, the rest of the dashboard still works.

## Layout (phase 4)

A full-width, dark "ops center" layout:

- **Command center** (first screen) — KPIs and the triage digest on the left; in the
  middle a rotating 3D globe marking every country with ransomware victims disclosed in
  the last 72 hours (red columns sized by victim count, pulsing rings, hover for groups,
  click to zoom and filter); on the right a live 72-hour victim feed plus top countries
  and most active groups. The 72h window uses ransomware.live's *discovered* date, i.e.
  when the victim appeared on a leak site, not the date of the attack. Victims without a
  listed country are counted but can't be placed on the globe. Country positions come
  from `assets/country-centroids.json`.
- **Data deck** — every feed table, the correlated IOCs, source-IP geography and the
  watchlist live in one tabbed panel below. Clicking anything that points at a row
  (triage, correlated IOCs, the victim feed) opens the right tab with the search filled in.
- ransomware.live now refreshes in the 30-minute workflow so the 72h view stays current.
- Dark only — the light theme and its toggle were removed.

## Feature tour (phase 2)

- **Cross-feed correlation** — computed client-side from the loaded snapshot: IOCs
  (normalized IPs/domains/hashes) seen independently in 2+ feeds surface in their own
  section above the individual tables, sorted by feed-count then recency. Clicking a row
  filters and scrolls to the matching feed table.
- **Triage digest** — top 5 each of: ransomware-tied KEV entries, GreyNoise-confirmed
  `malicious` IPs, and top correlated IOCs. Each card hides itself independently if its
  underlying data is empty/missing — never a partial-broken-looking panel.
- **Watchlist** — paste IPs, CIDR ranges, or domains (one per line) into the Watchlist
  box. Stored only in `localStorage`, per-browser, never transmitted anywhere — clearing
  your browser data or opening the dashboard elsewhere starts fresh. Matching rows get a
  highlighted background and surface in a "Watchlist matches" panel.
- **Export** — every feed table (and the correlated-IOC panel) has CSV/JSON export
  buttons that respect whatever search filter is currently active, built entirely
  client-side via a `Blob` + temporary download link. CSV cells that start with `=`, `+`,
  `-` or `@` get a leading `'` so spreadsheets don't run feed data as formulas.
- **GreyNoise quota meter** — a small usage meter ("GreyNoise: N / 50 this week") next to
  the last-updated timestamp, computed from a rolling 7-day log the enrichment script
  keeps in `data/enrichment.json`. The self-imposed cap was tightened from the original
  8–10/day to **7/day (≈49/week)** to stay under the ~50/week ceiling with a small margin.
- **Trend sparklines** — a small 30-day trend line in each feed section's header, from
  `data/trends.json`. Degrades silently (no sparkline shown) until 2+ days of history
  exist.
- **Geo/ASN world map** — a log-scaled choropleth (world map SVG:
  [simple-world-map](https://github.com/flekschas/simple-world-map) by Al MacDonald /
  Fritz Lekschas, [CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/) —
  attribution kept in the page footer per the license) plus accessible Top 10
  countries/ASNs tables and bars. Coverage builds gradually: at most 500 new IPs are
  geolocated per day and cached permanently in `data/geo.json` (an IP's country/ASN is
  effectively permanent, so it's never re-fetched) — full coverage of large feeds like
  Blocklist.de's ~21,500 unique IPs takes roughly a few weeks of daily runs. This is
  expected, not a bug.

## Feature tour (phase 3)

- **EPSS scores** — every CISA KEV entry gets an EPSS score + percentile column (sortable)
  from FIRST.org, showing the probability a CVE gets exploited in the next 30 days —
  CISA KEV tells you it *has* been exploited, EPSS tells you how likely it is to be
  exploited *again*. The triage panel adds a card for KEV entries that are both
  ransomware-tagged and in EPSS's top 10th percentile — about as urgent as this data gets.
- **Shodan InternetDB** — a badge on any IP with exposed ports/CVEs/hostnames on record
  ("3 ports, 1 CVE"), hover for the detail. Entries are re-checked after 30 days since
  exposure changes over time, unlike the permanent geo cache.
- **AbuseIPDB** — a color-coded badge (reusing the dashboard's existing ok/warning/danger
  colors, never color alone) by abuse-confidence-score band. Optional — needs a free
  `ABUSEIPDB_API_KEY`; badges simply don't appear without one.
- **Spamhaus DROP** — criminal-controlled netblocks, one level up from individual IPs. Any
  IP inside a DROP range gets a "netblock flagged" badge, plus its own KPI tile. Reuses the
  same CIDR-matching helper originally built for the watchlist.
- **UK News** — a data-deck tab of cyber security headlines from the last 48 hours, pulled
  from the public RSS feeds of UK outlets (NCSC, The Register, Computer Weekly, Infosecurity
  Magazine, The Guardian, ITPro, Graham Cluley, plus security stories from BBC News and Tech
  Monitor). Each headline links to the article. A "UK stories only" toggle narrows it to
  stories that mention the UK (keyword match). The page re-applies the 48h cut-off against
  the browser clock, so stale data never shows old headlines. Add or drop outlets in
  `SOURCES` in `fetch_uk_news.py`.
- **Gov & NCSC blogs** — the tab next to UK News: the newest posts (up to 10 per blog, under
  180 days old) from the NCSC blog and the GOV.UK blogs GDS, Technology in government,
  Government Digital and Data, and Government Security. Has a search box and a "Cyber posts
  only" toggle (NCSC posts always count; GOV.UK posts by keyword match). The tab stays hidden
  until `data/gov_blogs.json` exists. Add or drop blogs in `SOURCES` in `fetch_gov_blogs.py`.
- **Ransomware Activity** — a new section listing recent ransomware.live victim
  disclosures (group, victim, sector, country, date) — the organizational complement to
  the ransomware-tagged KEV entries: one says "this vulnerability is used by ransomware
  operators," this says "and here's who they've hit lately." (Since phase 4 the recent
  victims show in the command center's live feed instead of a triage card.) Intentionally *not* cross-referenced against the IOC feeds —
  victim data isn't shaped for that kind of matching.
- **Extended correlation scoring** — "Correlated IOCs" is now "Correlated / High-Confidence
  IOCs," ranked by total *signal count* rather than raw feed-count alone: appearing in 2+
  feeds is one signal, and GreyNoise `malicious`, AbuseIPDB ≥ 75, a Spamhaus DROP match,
  and an InternetDB CVE each add one more. A single-feed IP corroborated by two enrichment
  sources now ranks alongside one seen in two raw feeds, instead of being excluded
  entirely as it was in phase 2.
- **Shared IP-extraction helper** (`scripts/lib/extract_ips.py`) — the "which IPs appear
  across the bulk feeds" logic used to be duplicated in the GreyNoise and geo scripts;
  now every per-IP enricher (GreyNoise, geo, InternetDB, AbuseIPDB) imports one function.

## Feature tour (phase 5)

- **IOC detail drawer** — the small "i" button next to an IOC in the ThreatFox, URLhaus,
  MalwareBazaar and Blocklist.de tables, a Correlated row, a triage IOC, or a watchlist
  match opens a side panel with everything the page knows about that IOC: every feed hit
  with its details, the signal count and its breakdown, GreyNoise / AbuseIPDB / InternetDB
  / Spamhaus DROP enrichment, and "show in table" buttons (OTX hits search by pulse name,
  since the OTX table only searches pulse names and tags). It also has lookup links to
  VirusTotal, Shodan, AbuseIPDB, GreyNoise, ThreatFox, MalwareBazaar, URLhaus and Spamhaus.
  These are plain links that open in a new tab; the page itself still makes no requests to
  those services. Live malicious URLs are shown as text, never as links.
- **Prioritised enrichment** — GreyNoise, InternetDB and AbuseIPDB used to spend their
  daily budget on whichever IPs came out of a set first. They now take IPs in priority
  order (`get_ranked_ips_from_snapshot()` in `scripts/lib/extract_ips.py`): seen in more
  feeds, then in ThreatFox, then inside a Spamhaus DROP range, then AbuseIPDB score ≥ 75,
  then most recently seen. AbuseIPDB leaves out its own score, so new IPs come before
  re-checks of known-bad ones. At most 2 IPs from any one /24 keep their place near the
  front; the rest of that netblock goes to the back. Anyone can report IPs to these feeds,
  so this stops one reporter's netblock from taking the whole budget. The caps and TTLs
  are unchanged.
- **Keyboard-sortable tables** — column headers can be focused with Tab and sorted with
  Enter or Space.
- **New since your last visit** — new CISA KEV entries, ransomware victims, correlated IOCs
  (2+ signals) and UK news headlines get a green NEW badge. A summary at the top of the
  command center ("Since your last visit (3 hr ago): 2 KEV · 14 victims · …") links to each
  tab, and the KEV, Ransomware and Correlated tables get a "New only" filter, which export
  respects. Items are matched by ID, not date, against what was on screen at the end of your
  previous visit. A new visit starts when the page is opened or brought back into view
  after more than 60 minutes without activity; reloads and auto-refresh don't reset it.
  On a first visit nothing is marked new. "Mark all as seen" resets it, and open tabs stay
  in sync. Stored only in this browser's `localStorage` (`ctd-seen`, `ctd-seen-active`,
  about 50 KB); if storage is blocked or full the feature just doesn't appear. The bulk
  URLhaus and Blocklist.de feeds aren't tracked, since they turn over too fast for "new"
  to mean much.
- **KEV vendor / product watchlist** — a "Vendors / products" list on the Watchlist tab (one
  term per line, with suggestions from the current KEV vendors and a few common ones).
  Matching is case-, accent- and whitespace-insensitive and whole-word, against vendor and
  product together: "Exchange" matches "Exchange Server" and "Microsoft Windows" works, but
  "SAP" doesn't match "WhatsApp". `Vendor / Product` (spaces around the slash) must match
  both fields; `/ Exchange` matches the product only. Matching KEV rows are highlighted and
  can be filtered with "Watched only" (export follows it). A "Your vendors in KEV" triage card
  shows the 5 most recent matches, and the "new since" summary reads e.g. "2 KEV (1 watched)".
  Stored only in this browser's `localStorage` (`threatDashboardKevVendors`), up to 200 terms
  of up to 120 characters; a note under the list says how many lines were ignored.
- **Shareable links** — the current view is kept in the URL fragment, so a copied link opens
  the same view for someone else. "Copy link" buttons sit beside the data-deck tabs and in
  the IOC drawer. The fragment carries:

  | Key | Meaning |
  |---|---|
  | `tab=` | data-deck tab: `cisa_kev`, `ransomware_victims`, `uk_news`, `gov_blogs`, `threatfox`, `urlhaus`, `malwarebazaar`, `otx`, `blocklistde`, `geo`, `watchlist` (Correlated is the default and is left out) |
  | `q=` | that tab's search text (up to 200 characters) |
  | `sort=<column>:<asc\|desc>` | that table's sort, left out when it's the default |
  | `uk=1` | UK News "UK stories only", or Gov & NCSC blogs "Cyber posts only" |
  | `ioc=<ip\|domain\|hash>:<value>` | open the IOC drawer on that IOC |
  | `cc=XX` | ransomware country filter |

  For example `#tab=cisa_kev&q=fortinet&sort=date_added:asc` or `#ioc=ip:1.2.3.4`. It uses
  the fragment rather than a query string because the fragment is never sent to the server
  or in the Referer, so IOCs in links stay out of logs. Per-browser state (watchlists, "New
  only", "Watched only", the "new since" baseline) never goes into a link, and opening a link
  with a search or IOC turns those filters off so it shows the same rows for everyone. As you
  work, the address bar tracks only the tab, sort, "UK only" and country filter, without adding
  Back-button history. Search text and the open IOC are left out of it, so internal IPs or
  client domains typed into a search don't end up in browser history or history sync. They
  go into a link only when you click "Copy link". The drawer's "Copy link" shares just that
  IOC (`#ioc=…`), nothing else from your view. Pasting a new fragment applies it without a
  reload, and a link never changes your saved tab. Fragments are treated as untrusted:
  unknown keys, bad values, duplicates and anything over the length caps are ignored, a
  search containing invisible or control characters (zero-width spaces, bidi overrides) is
  dropped, and an IOC that is no longer in the data is dropped instead of opening the
  drawer. A table whose search or filters hide every row says so ("No rows match … (0 of N)").
- **Not frameable** — the page refuses to run inside another site's iframe and shows an
  "Open it directly" link instead, so a hostile page can't frame it, steer its view through
  the fragment and overlay it (clickjacking). GitHub Pages can't send a `frame-ancestors`
  header, so a small script in `index.html`'s `<head>` does this.

## Feature tour (phase 6)

- **Ransomware trends** — a "Trends" area on the Ransomware tab: a 90-day daily-victims bar
  chart with a 7-day average line, the top 8 groups, countries and sectors over 7, 30 or 90
  days with the change against the previous window of the same length (the 90-day view has
  no earlier window, so it shows no deltas), and a "Rising" list. Hover or tap for values;
  "Daily counts as a table" gives a text version. Clicking a group or sector searches the
  recent-victims table. Counts are by ransomware.live's *discovered* date, like the 72h view.
  The window is shareable (`rwt=7|30|90`). `fetch_ransomware_trends.py` (daily) reads
  ransomware.live's month listing (`/v2/victims/YYYY/MM`), so counts are exact rather than
  limited to the 100-victim snapshot. A normal day is one request; the previous month is
  re-counted during the first week of a month, and any gap in the 90-day window refills itself.
  `data/ransomware_trends.json` holds counts only (per day: total, top 15 per dimension plus
  "other"), no per-victim records. The area stays hidden until the file exists.
- **EPSS movers** — a new tab listing the 100 CVEs whose EPSS score rose most over about 7
  days (flagging the ones already in KEV, re-checked against the live KEV list), plus the 50
  highest-scoring CVEs not in KEV. CVE ids link to NVD. A week rather than a day because
  daily changes are small and noisy and the daily cron is sometimes late; if the 7-day file
  is missing it tries 8, 6, then 9 days and records the real window. CVEs that are new since
  the comparison day aren't counted as movers. If EPSS changed model version in between, the
  tab warns, since a new model re-scores everything at once. `fetch_epss_movers.py` downloads
  two ~2.8 MB daily CSVs and commits only `data/epss_movers.json` (~28 KB). EPSS data is
  published by FIRST.org free of charge with a request for attribution, which the tab gives.
- **Tor exit nodes** — a neutral "Tor exit" badge on feed IPs that are current Tor exits, and
  a note in the IOC drawer: blocking such an IP affects every Tor user. Context only, not a
  correlation signal. From the Tor Project's bulk exit list via `fetch_tor_exits.py` (daily,
  `data/tor_exits.json`, ~27 KB).

## Repository structure

```
.github/workflows/
  fetch-feeds.yml        # main cron: all 6 bulk feeds + ransomware.live, every 30 min
  daily-intel.yml        # GreyNoise, geo/ASN, EPSS + movers, Tor exits, InternetDB,
                          # AbuseIPDB, Spamhaus DROP, ransomware trends, trend rollup — once daily
assets/
  world-map.svg           # ISO-tagged world map for the choropleth (CC BY-SA 3.0)
  country-centroids.json  # ISO alpha-2 -> [lat, lng] for globe markers (Google DSPL, CC BY 4.0)
scripts/
  common.py                       # shared write_raw()/load_json() helpers
  lib/
    extract_ips.py                # shared "unique IPs across the bulk feeds" helper
  fetch_threatfox.py
  fetch_urlhaus.py
  fetch_malwarebazaar.py
  fetch_kev.py
  fetch_otx.py
  fetch_blocklistde.py
  fetch_greynoise_enrichment.py   # + usage/quota tracking; uses lib/extract_ips.py
  fetch_geo.py                    # ip-api.com geolocation + ASN, permanent cache; uses lib/extract_ips.py
  fetch_epss.py                   # FIRST.org EPSS scores for every KEV CVE
  fetch_internetdb.py             # Shodan InternetDB per-IP exposure, 30-day TTL cache
  fetch_abuseipdb.py              # AbuseIPDB per-IP abuse reports, 14-day TTL cache
  fetch_spamhaus_drop.py          # Spamhaus DROP netblocks, full refresh daily
  fetch_ransomware_live.py        # ransomware.live recent victims
  fetch_ransomware_trends.py      # ransomware.live month listings -> 90 days of daily counts
  fetch_epss_movers.py            # EPSS full daily CSVs -> biggest 7-day risers + top non-KEV
  fetch_tor_exits.py              # Tor Project bulk exit list
  fetch_uk_news.py                # UK cyber security headlines (RSS), last 48h
  fetch_gov_blogs.py              # latest NCSC blog and GOV.UK blog posts (RSS/Atom)
  build_enrichment_views.py       # slim, current-IPs-only copies of the InternetDB/AbuseIPDB caches for the frontend
  append_trend.py                 # daily per-feed count rollup, capped at 90 entries
  build_snapshot.py               # merges data/raw/*.json -> data/latest.json
data/
  latest.json             # overwritten every main-cron run
  enrichment.json         # overwritten every enrichment run; adds a "usage" block
  geo.json                # permanent IP -> country/ASN cache, grows over time
  geo_summary.json        # aggregated counts for the map, rebuilt every run
  epss.json               # full refresh every run — one entry per KEV CVE
  internetdb.json         # IP -> exposure cache, 30-day TTL
  abuseipdb.json          # IP -> abuse report cache, 14-day TTL
  internetdb_view.json    # what the frontend loads: current IPs + badge fields only
  abuseipdb_view.json     #   (rebuilt daily by build_enrichment_views.py)
  spamhaus_drop.json      # full refresh every run — CIDR ranges + SBL IDs
  ransomware_victims.json # full refresh every run — ~100 most recent victims
  trends.json             # daily per-feed count rollup, capped at 90 entries
  ransomware_trends.json  # 90 days of daily victim counts by group/country/sector (counts only)
  epss_movers.json        # top 100 EPSS risers + top 50 non-KEV CVEs, rebuilt daily
  tor_exits.json          # current Tor exit IPs, rebuilt daily
  raw/                    # per-feed intermediate output, gitignored
index.html / styles.css / app.js  # the dashboard itself
```

## Setup

1. **Add repo secrets** — Settings → Secrets and variables → Actions:
   - `THREATFOX_AUTH_KEY`, `URLHAUS_AUTH_KEY`, `MALWAREBAZAAR_AUTH_KEY` — all three come
     from the same abuse.ch Authentication Portal (`auth.abuse.ch`), free account.
   - `OTX_API_KEY` — free account at otx.alienvault.com, key from account settings.
   - `GREYNOISE_API_KEY` (optional) — free Community key from greynoise.io. If omitted,
     that step no-ops and the dashboard simply shows no GreyNoise badges.
   - `ABUSEIPDB_API_KEY` (optional) — free key from abuseipdb.com. If omitted, that step
     no-ops and the dashboard simply shows no AbuseIPDB badges. EPSS, Shodan InternetDB,
     Spamhaus DROP, and ransomware.live need no key at all.

2. **Subscribe to some OTX pulses.** The default endpoint
   (`/api/v1/pulses/subscribed`) only returns pulses the account is subscribed to. Before
   the feed will show anything, log into OTX and subscribe to 5–10 active pulses (search
   for terms like "ransomware", "phishing", "botnet"). If the subscribed-pulses call ever
   comes back empty, `fetch_otx.py` automatically falls back to the broader
   `/api/v1/pulses/activity` endpoint — but a real subscription list gives more relevant,
   curated results. **Note:** OTX's API has been evolving under LevelBlue's ownership;
   re-check both endpoints still behave as documented if the OTX section ever goes empty.

3. **Enable GitHub Pages** — Settings → Pages → Deploy from branch → `main` / root.

4. **Trigger the first run manually** — Actions tab → "Fetch Threat Intel Feeds" →
   Run workflow (this is the `workflow_dispatch` trigger). This generates the first real
   `data/latest.json` instead of waiting for the next scheduled run.

5. **Verify** — open the Pages URL and confirm real data renders in each section.

## Operational notes / known gotchas

- **CISA KEV 403s.** The primary CISA JSON endpoint has intermittently returned 403 to
  non-browser requests. `fetch_kev.py` sets a realistic User-Agent and automatically
  falls back to the GitHub mirror (`cisagov/kev-data`) CISA itself publishes, with no
  manual intervention needed.
- **Fault isolation.** Each `fetch_*.py` script catches its own exceptions and writes a
  `status: "error"` record rather than crashing. `build_snapshot.py` then carries forward
  the *previous* run's items for any feed that errored, so one broken feed never blanks
  the rest of the dashboard — it just shows a stale/error badge for that section.
- **URLhaus is trimmed to the last 14 days.** The export covers ~30 days (~35k URLs) and
  was most of `data/latest.json`'s download, so `fetch_urlhaus.py` keeps only URLs added in
  the last `KEEP_DAYS` (14) days and drops `urlhaus_link`, which the frontend rebuilds from
  the id. Table, search, correlation, watchlist and export all cover that 14-day window.
- **Polling limits respected.** URLhaus's export regenerates every 5 minutes server-side;
  the 30-minute cron is comfortably within that and every other feed's stated minimum.
- **GitHub throttles the schedules.** Scheduled runs are best-effort. In November 2026 the
  30-minute workflow actually ran only every 5–8 hours, and the 06:00 daily job started
  between 12:30 and 15:30 UTC. The crons were moved off the busy :00/:30 marks (to :07/:37
  and 06:23) to help. The page's stale banner appears only once the snapshot is more than
  12 hours old (`STALE_AFTER_HOURS` in `app.js`), so it signals a real outage rather than
  normal throttling. If runs stay sparse, trigger `workflow_dispatch` from an external cron.
- **Both workflows push to `main`.** Each commit step runs `git pull --rebase` before
  `git push` and retries up to three times. The two workflows write different files, so the
  rebase is always clean. Before this, the daily push was sometimes rejected when the feed
  workflow pushed first, and that day's enrichment was lost.
- **Scheduled workflows auto-disable after 60 days of repo inactivity.** Since successful
  cron runs commit to the repo, this is normally self-sustaining. But if a feed's API
  changes and every fetch starts failing for an extended period with no other commits,
  the schedule can lapse silently — check the Actions tab and re-enable it manually if
  runs seem to have stopped.
- **No client-side keys, ever.** All API keys live only in GitHub Actions secrets and
  are used server-side inside the workflow runs. The shipped frontend (`index.html`,
  `app.js`, `styles.css`) makes no calls to any external threat-intel API (only the
  jsDelivr globe libraries described above).
- **ransomware.live is rate-limited to 1 request/minute per endpoint.** `fetch_ransomware_live.py`
  only calls one endpoint (`/recentvictims`) once per 30-minute run, so this is trivially respected.
  `fetch_ransomware_trends.py` (daily) uses a different endpoint (`/victims/YYYY/MM`) and spaces
  its requests 65 seconds apart; its first run fetches up to 4 months, so it takes about 3.5
  minutes. In November 2026 ransomware.live's TLS certificate expired for a while; both scripts
  then fail cleanly and keep their previous files (TLS verification is never turned off).
- **Ransomware trend sanity checks.** Records are de-duplicated per month (group + victim +
  discovered timestamp). A month is rejected if any day exceeds 1,000 victims or its count is
  outside 0.5×–3× what was stored for the same days. A rejected month keeps its previous days
  without blocking the others; after 3 rejections in a row the next response is accepted with
  a warning, and such months are marked `suspect` and re-fetched even after they end, so bad
  figures can't get locked in.
- **Download limits on the newer daily scripts.** EPSS movers, Tor exits and ransomware trends
  fetch through `fetch_capped()` in `scripts/common.py`: streamed with a size cap, an overall
  wall-clock deadline (so a server trickling bytes can't stall the job), and https only,
  including redirects. EPSS decompression is capped at 200 MB and 1M rows. They write with
  `write_atomic()`, so an interrupted run never commits half a file. EPSS movers also keeps its
  previous file if the KEV list looks truncated (< 1,000 CVEs), the EPSS file is more than 3
  days old, the comparison file's date doesn't match, or there are no movers.
- **Workflow time limits.** `daily-intel.yml` has per-step `timeout-minutes` (about 3× each
  step's slowest recent run) and a 75-minute job limit, so a hung step is cut off while there
  is still time for the commit step.
- **Shodan InternetDB has no documented rate limit**, so `fetch_internetdb.py` self-imposes
  one anyway: 300 new/re-checked IPs per run with a ~200ms delay between requests, out of
  courtesy to a free public service.
- **AbuseIPDB's free tier is 1,000 checks/day**; `fetch_abuseipdb.py` self-caps at 500/day,
  leaving real headroom rather than brushing the ceiling.
- **EPSS chunking.** ~1,700 KEV CVEs would make an unreasonably long URL in one request, so
  `fetch_epss.py` batches in chunks of 100 CVE IDs per call.
- Considered and **excluded**: abuse.ch's Feodo Tracker. Its datasets are currently empty
  (attributed to law-enforcement takedowns — Emotet 2021, Operation Endgame 2024), not
  worth building against right now. If botnet C2 tracking is wanted later, abuse.ch's own
  FAQ points to Spamhaus's Botnet Controller List as the modern replacement.
- Considered and **not added (yet)**: a C2 server tracker. montysecurity/C2-Tracker was
  archived in April 2026 with its data files removed. drb-ra/C2IntelFeeds is active but almost
  all Cobalt Strike and licensed CC BY-NC-SA 4.0, which would need attribution and share-alike
  on the committed JSON; Feodo Tracker is CC0 but tiny and also feeds ThreatFox, so it isn't
  independent corroboration.

## Out of scope (by design)

- **Proactive alerting** (Slack/Discord/email/webhooks) — deferred by request.
- **Any per-user/shared (cross-browser) watchlist** — would require actual backend
  storage, contradicting the no-backend-infrastructure constraint. The watchlist is
  intentionally `localStorage`-only, per browser.
- **Full historical IOC archives** — `data/trends.json` is a deliberate, small exception
  to "no persistence": daily *counts* only (capped at 90 entries, a few KB), not a growing
  database of individual IOCs.
- User accounts/authentication, and writing data back to any feed.
- Feodo Tracker / botnet C2 tracking (dataset currently empty — revisit if abuse.ch or
  Spamhaus's Botnet Controller List becomes relevant later).
- Cross-referencing ransomware.live victim data against the IOC feeds (different data
  shape, not a clean match — see Ransomware Activity above).
- Plotting individual ransomware victims more precisely than country level (ransomware.live
  only gives a country code, and often none).

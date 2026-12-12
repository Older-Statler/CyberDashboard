#!/usr/bin/env python3
"""Per-CVE detail for the CISA KEV pop-up.

Reads the KEV list from data/latest.json and writes one JSON shard per CVE
year to data/kev_details/<year>.json, plus data/kev_details/meta.json. The
page only loads the shard for the CVE you click, so the dashboard's initial
load doesn't grow.

Sources (all open, no key required):

- NVD CVE API 2.0 with `hasKev`: description, CVSS, CWE, affected CPEs,
  references. Every KEV CVE comes back in one or two requests, so this is
  refreshed in full each run. NVD_API_KEY is used if set (higher rate
  limit) but is optional. Unauthenticated, NVD allows 5 requests per 30s.
- CVE Program cvelistV5 (GitHub): the CNA record plus CISA's ADP
  "vulnrichment" container, which carries the SSVC decision points
  (exploitation, automatable, technical impact). One request per CVE, so
  this is cached for CVE_TTL_DAYS and capped per run; new CVEs go first.
  It also fills in for CVEs NVD hasn't processed yet.
- MITRE CTID Mappings Explorer, KEV -> ATT&CK: exploitation technique and
  primary / secondary impact per CVE (a curated subset of KEV).
- MITRE ATT&CK (Enterprise STIX): groups, campaigns and software whose
  description or "uses" relationships cite the CVE.
- MITRE CWE list: CWE names (a built-in table covers the common ones if
  the download fails).

Like every other script here, a failed source is recorded in meta.json
and its previous data is carried forward; nothing here raises.
"""

import csv
import datetime
import io
import json
import os
import re
import sys
import time
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import fetch_capped, load_json, now_iso, write_atomic

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SNAPSHOT = os.path.join(ROOT, "data", "latest.json")
OUT_DIR = os.path.join(ROOT, "data", "kev_details")
META_PATH = os.path.join(OUT_DIR, "meta.json")

UA = {"User-Agent": "CyberThreatDashboard/1.0 (+https://github.com/Older-Statler/cyberdashboard)"}

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage={per}&startIndex={start}"
NVD_PAGE = 2000
NVD_MAX_PAGES = 5

CVELIST_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
CVE_TTL_DAYS = 30
CVE_MAX_PER_RUN = 400
CVE_BUDGET_S = 6 * 60

MAPPINGS_BASE = "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/kev"
# Newest first; the first release that downloads wins.
MAPPINGS_RELEASES = [("16.1", "07.28.2025"), ("15.1", "02.13.2025")]

ATTACK_URLS = [
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
]
CWE_URL = "https://cwe.mitre.org/data/csv/1000.csv.zip"

CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
CVE_FIND = re.compile(r"CVE-\d{4}-\d{4,7}")

MAX_REFS = 25
MAX_PRODUCTS = 20
MAX_DESC = 4000

# Fallback names for the CWEs that make up most of KEV.
CWE_BUILTIN = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-77": "Command Injection",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting (XSS)",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "CWE-120": "Classic Buffer Overflow",
    "CWE-121": "Stack-based Buffer Overflow",
    "CWE-122": "Heap-based Buffer Overflow",
    "CWE-125": "Out-of-bounds Read",
    "CWE-190": "Integer Overflow or Wraparound",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-269": "Improper Privilege Management",
    "CWE-276": "Incorrect Default Permissions",
    "CWE-284": "Improper Access Control",
    "CWE-287": "Improper Authentication",
    "CWE-288": "Authentication Bypass Using an Alternate Path or Channel",
    "CWE-290": "Authentication Bypass by Spoofing",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-362": "Race Condition",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-416": "Use After Free",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-611": "XML External Entity (XXE) Reference",
    "CWE-639": "Authorization Bypass Through User-Controlled Key",
    "CWE-787": "Out-of-bounds Write",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-843": "Type Confusion",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-1321": "Prototype Pollution",
}


def log(msg):
    print(f"[kev_details] {msg}", flush=True)


def en_text(entries, key="value"):
    for e in entries or []:
        if e.get("lang", "en").startswith("en") and e.get(key):
            return str(e[key])[:MAX_DESC]
    return None


def cve_year(cve):
    m = CVE_RE.match(cve or "")
    return m.group(1) if m else None


def cpe_label(match):
    """'cpe:2.3:a:adobe:commerce:2.4.7:...' + version range -> readable text."""
    parts = (match.get("criteria") or "").split(":")
    if len(parts) < 6:
        return None
    vendor, product, version = parts[3], parts[4], parts[5]
    name = f"{vendor} {product}".replace("_", " ").replace("\\", "")
    rng = []
    if match.get("versionStartIncluding"):
        rng.append(f">= {match['versionStartIncluding']}")
    if match.get("versionStartExcluding"):
        rng.append(f"> {match['versionStartExcluding']}")
    if match.get("versionEndIncluding"):
        rng.append(f"<= {match['versionEndIncluding']}")
    if match.get("versionEndExcluding"):
        rng.append(f"< {match['versionEndExcluding']}")
    if rng:
        return f"{name} {', '.join(rng)}"
    if version not in ("*", "-", ""):
        return f"{name} {version.replace(chr(92), '')}"
    return name


def nvd_cvss(metrics):
    out = []
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        rows = metrics.get(key) or []
        if not rows:
            continue
        rows = sorted(rows, key=lambda r: 0 if r.get("type") == "Primary" else 1)
        r = rows[0]
        d = r.get("cvssData") or {}
        out.append(
            {
                "v": ver,
                "score": d.get("baseScore"),
                "sev": d.get("baseSeverity") or r.get("baseSeverity"),
                "vec": d.get("vectorString"),
                "src": r.get("source"),
            }
        )
    return out[:3]


def ref_rank(tags):
    order = ["Vendor Advisory", "Patch", "Mitigation", "Exploit", "US Government Resource", "Third Party Advisory"]
    best = len(order)
    for t in tags or []:
        if t in order:
            best = min(best, order.index(t))
    return best


def slim_refs(refs, tag_key="tags"):
    seen = set()
    out = []
    for r in refs or []:
        url = r.get("url")
        if not url or not url.startswith(("https://", "http://")) or url in seen:
            continue
        seen.add(url)
        out.append({"url": url, "tags": [str(t) for t in (r.get(tag_key) or [])][:4]})
    out.sort(key=lambda r: ref_rank(r["tags"]))
    return out[:MAX_REFS]


def parse_nvd_cve(c):
    cwes = []
    for w in c.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value")
            if v and v.startswith("CWE-") and v not in cwes:
                cwes.append(v)
    products, total = [], 0
    for conf in c.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                label = cpe_label(m)
                if label and label not in products:
                    total += 1
                    if len(products) < MAX_PRODUCTS:
                        products.append(label)
    return {
        "desc": en_text(c.get("descriptions")),
        "cvss": nvd_cvss(c.get("metrics") or {}),
        "cwe": cwes,
        "products": products,
        "products_total": total,
        "refs": slim_refs(c.get("references")),
        "published": (c.get("published") or "")[:10] or None,
        "modified": (c.get("lastModified") or "")[:10] or None,
        "status": c.get("vulnStatus"),
    }


def fetch_nvd():
    """{cve_id: nvd_part} for every KEV CVE, or raises."""
    headers = dict(UA)
    key = os.environ.get("NVD_API_KEY")
    if key:
        headers["apiKey"] = key
    pause = 1 if key else 7
    out, start, total = {}, 0, None
    for page in range(NVD_MAX_PAGES):
        if page:
            time.sleep(pause)
        body = None
        for attempt in range(3):
            try:
                body = fetch_capped(NVD_URL.format(per=NVD_PAGE, start=start), 200 * 1024 * 1024, 180, headers=headers, timeout=60)
                break
            except Exception as e:
                # NVD often answers 503 / 403 under load; back off and retry.
                log(f"NVD page {page} attempt {attempt + 1} failed: {e}")
                if attempt == 2:
                    raise
                time.sleep(pause * (attempt + 2))
        data = json.loads(body)
        total = data.get("totalResults", 0)
        vulns = data.get("vulnerabilities") or []
        for v in vulns:
            c = v.get("cve") or {}
            if c.get("id"):
                out[c["id"]] = parse_nvd_cve(c)
        start += len(vulns)
        if not vulns or start >= total:
            break
    log(f"NVD: {len(out)} CVEs (totalResults {total})")
    return out


def parse_cvelist(doc):
    cont = doc.get("containers") or {}
    cna = cont.get("cna") or {}
    cvss = []
    for m in cna.get("metrics") or []:
        for key, ver in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")):
            d = m.get(key)
            if d:
                cvss.append({"v": ver, "score": d.get("baseScore"), "sev": d.get("baseSeverity"), "vec": d.get("vectorString"), "src": "CNA"})
    cwes = []
    for pt in cna.get("problemTypes") or []:
        for d in pt.get("descriptions") or []:
            if d.get("cweId") and d["cweId"] not in cwes:
                cwes.append(d["cweId"])
    affected = []
    for a in cna.get("affected") or []:
        name = " ".join(x for x in (a.get("vendor"), a.get("product")) if x and x != "n/a")
        vers = []
        for v in a.get("versions") or []:
            if v.get("status") != "affected":
                continue
            if v.get("lessThan"):
                vers.append(f"< {v['lessThan']}")
            elif v.get("lessThanOrEqual"):
                vers.append(f"<= {v['lessThanOrEqual']}")
            elif v.get("version") and v["version"] not in ("0", "n/a", "*"):
                vers.append(v["version"])
        if name:
            label = f"{name} {', '.join(vers[:4])}".strip() + (" …" if len(vers) > 4 else "")
            if label not in affected:
                affected.append(label)
    ssvc = None
    for adp in cont.get("adp") or []:
        for m in adp.get("metrics") or []:
            other = m.get("other") or {}
            if other.get("type") == "ssvc":
                opts = {}
                for o in (other.get("content") or {}).get("options") or []:
                    opts.update({str(k): str(v) for k, v in o.items()})
                ssvc = opts or None
            for key, ver in (("cvssV3_1", "3.1"), ("cvssV4_0", "4.0")):
                d = m.get(key)
                if d and not cvss:
                    cvss.append({"v": ver, "score": d.get("baseScore"), "sev": d.get("baseSeverity"), "vec": d.get("vectorString"), "src": "CISA-ADP"})
        for pt in adp.get("problemTypes") or []:
            for d in pt.get("descriptions") or []:
                if d.get("cweId") and d["cweId"] not in cwes:
                    cwes.append(d["cweId"])
    return {
        "desc": en_text(cna.get("descriptions")),
        "cvss": cvss[:3],
        "cwe": cwes,
        "affected": affected[:MAX_PRODUCTS],
        "refs": slim_refs(cna.get("references")),
        "ssvc": ssvc,
        "published": ((cna.get("datePublic") or (doc.get("cveMetadata") or {}).get("datePublished") or "")[:10]) or None,
        "fetched": now_iso()[:10],
    }


def fetch_cvelist(cve):
    m = CVE_RE.match(cve)
    year, num = m.group(1), int(m.group(2))
    url = CVELIST_URL.format(year=year, bucket=num // 1000, cve=cve)
    return parse_cvelist(json.loads(fetch_capped(url, 5 * 1024 * 1024, 20, headers=UA, timeout=15)))


def fetch_mappings():
    """{cve: [ {id, name, type, comment} ]} from CTID's KEV -> ATT&CK mappings."""
    for attack_ver, kev_ver in MAPPINGS_RELEASES:
        out, ok = {}, False
        for domain in ("enterprise", "mobile"):
            name = f"kev-{kev_ver}_attack-{attack_ver}-{domain}.json"
            url = f"{MAPPINGS_BASE}/attack-{attack_ver}/kev-{kev_ver}/{domain}/{name}"
            try:
                data = json.loads(fetch_capped(url, 30 * 1024 * 1024, 60, headers=UA))
            except Exception as e:
                log(f"mappings {domain} {attack_ver}/{kev_ver}: {e}")
                continue
            ok = True
            for o in data.get("mapping_objects") or []:
                cve, tid = o.get("capability_id"), o.get("attack_object_id")
                if not cve or not tid or o.get("status") not in (None, "complete"):
                    continue
                row = {
                    "id": tid,
                    "name": o.get("attack_object_name"),
                    "type": o.get("mapping_type"),
                    "comment": (o.get("comments") or "")[:600] or None,
                }
                lst = out.setdefault(cve, [])
                if not any(r["id"] == tid and r["type"] == row["type"] for r in lst):
                    lst.append(row)
        if ok:
            log(f"mappings: {len(out)} CVEs (ATT&CK {attack_ver}, KEV {kev_ver})")
            return out, f"ATT&CK {attack_ver} / KEV {kev_ver}"
    raise RuntimeError("no Mappings Explorer KEV release could be downloaded")


def attack_id(obj):
    for r in obj.get("external_references") or []:
        if r.get("source_name") == "mitre-attack" and r.get("external_id"):
            return r["external_id"], r.get("url")
    return None, None


def fetch_actors():
    """{cve: [ {id, name, kind, url} ]} from ATT&CK groups, campaigns, software."""
    data, err = None, None
    for url in ATTACK_URLS:
        try:
            data = json.loads(fetch_capped(url, 200 * 1024 * 1024, 180, headers=UA, timeout=60))
            break
        except Exception as e:
            err = e
            log(f"ATT&CK {url}: {e}")
    if data is None:
        raise RuntimeError(f"ATT&CK STIX unavailable: {err}")
    kinds = {"intrusion-set": "group", "campaign": "campaign", "malware": "software", "tool": "software"}
    objs = [o for o in data.get("objects") or [] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_id = {o["id"]: o for o in objs if o.get("id")}
    attributed = {}  # campaign stix id -> [group stix ids]
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "attributed-to":
            attributed.setdefault(o.get("source_ref"), []).append(o.get("target_ref"))

    out = {}

    def add(cve, stix_id):
        o = by_id.get(stix_id)
        if not o or o.get("type") not in kinds:
            return
        aid, url = attack_id(o)
        row = {"id": aid, "name": o.get("name"), "kind": kinds[o["type"]], "url": url}
        lst = out.setdefault(cve, [])
        if not any(r["name"] == row["name"] for r in lst):
            lst.append(row)

    def hit(cve, stix_id):
        add(cve, stix_id)
        for g in attributed.get(stix_id, []):
            add(cve, g)

    for o in objs:
        t = o.get("type")
        if t in kinds:
            for cve in set(CVE_FIND.findall(o.get("description") or "")):
                hit(cve, o["id"])
        elif t == "relationship" and o.get("relationship_type") == "uses":
            for cve in set(CVE_FIND.findall(o.get("description") or "")):
                hit(cve, o.get("source_ref"))
    log(f"ATT&CK actors: {len(out)} CVEs")
    return out


def fetch_cwe_names():
    raw = fetch_capped(CWE_URL, 50 * 1024 * 1024, 60, headers=UA)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        name = next(n for n in z.namelist() if n.endswith(".csv"))
        text = z.read(name).decode("utf-8", "replace")
    names = {}
    for row in csv.DictReader(io.StringIO(text)):
        cid = (row.get("CWE-ID") or row.get("﻿CWE-ID") or "").strip()
        if cid.isdigit() and row.get("Name"):
            names[f"CWE-{cid}"] = row["Name"].strip()
    if not names:
        raise RuntimeError("CWE CSV had no rows")
    return names


def load_previous():
    prev = {}
    if os.path.isdir(OUT_DIR):
        for fn in os.listdir(OUT_DIR):
            if re.fullmatch(r"\d{4}\.json", fn):
                shard = load_json(os.path.join(OUT_DIR, fn), {}) or {}
                prev.update(shard.get("cves") or {})
    return prev


def main():
    snap = load_json(SNAPSHOT, {}) or {}
    kev = [i for i in ((snap.get("feeds") or {}).get("cisa_kev") or {}).get("items") or [] if CVE_RE.match(i.get("cve_id") or "")]
    if not kev:
        log("no KEV items in data/latest.json; nothing to do")
        return
    kev_ids = [i["cve_id"] for i in kev]
    added = {i["cve_id"]: i.get("date_added") or "" for i in kev}
    prev = load_previous()
    prev_meta = load_json(META_PATH, {}) or {}
    sources = dict(prev_meta.get("sources") or {})

    def mark(name, status, note=None, **extra):
        s = {"status": status, "checked_at": now_iso()}
        if status == "ok":
            s["fetched_at"] = s["checked_at"]
        elif (sources.get(name) or {}).get("fetched_at"):
            s["fetched_at"] = sources[name]["fetched_at"]
        if note:
            s["note"] = str(note)[:300]
        s.update(extra)
        sources[name] = s

    nvd = None
    try:
        nvd = fetch_nvd()
        mark("nvd", "ok", count=len(nvd))
    except Exception as e:
        log(f"NVD failed: {e}")
        mark("nvd", "error", e)

    mappings = None
    try:
        mappings, label = fetch_mappings()
        mark("attack_mappings", "ok", version=label, count=len(mappings))
    except Exception as e:
        mark("attack_mappings", "error", e)

    actors = None
    try:
        actors = fetch_actors()
        mark("attack_actors", "ok", count=len(actors))
    except Exception as e:
        mark("attack_actors", "error", e)

    cwe_names = dict(CWE_BUILTIN)
    cwe_names.update(prev_meta.get("cwe_names") or {})
    try:
        cwe_names.update(fetch_cwe_names())
        mark("cwe", "ok")
    except Exception as e:
        log(f"CWE names: {e}")
        mark("cwe", "error", e)

    records = {}
    for cve in kev_ids:
        old = prev.get(cve) or {}
        rec = {}
        if nvd is not None and cve in nvd:
            rec["nvd"] = nvd[cve]
        elif old.get("nvd"):
            rec["nvd"] = old["nvd"]
        if old.get("cna"):
            rec["cna"] = old["cna"]
        if mappings is not None:
            if mappings.get(cve):
                rec["attack"] = mappings[cve]
        elif old.get("attack"):
            rec["attack"] = old["attack"]
        if actors is not None:
            if actors.get(cve):
                rec["actors"] = actors[cve]
        elif old.get("actors"):
            rec["actors"] = old["actors"]
        records[cve] = rec

    # cvelistV5: CVEs with no CNA record first (newest KEV additions first),
    # then the stalest, within a per-run cap and time budget.
    today = datetime.date.today()

    def age(rec):
        f = (rec.get("cna") or {}).get("fetched")
        try:
            return (today - datetime.date.fromisoformat(f)).days
        except Exception:
            return 10**6

    due = [c for c in kev_ids if age(records[c]) >= CVE_TTL_DAYS]
    # Missing first, newest added first among them; then oldest fetch first.
    missing = sorted([c for c in due if "cna" not in records[c]], key=lambda c: added[c], reverse=True)
    stale = sorted([c for c in due if "cna" in records[c]], key=lambda c: -age(records[c]))
    queue = (missing + stale)[:CVE_MAX_PER_RUN]
    t0, done, failed = time.monotonic(), 0, 0
    for cve in queue:
        if time.monotonic() - t0 > CVE_BUDGET_S:
            break
        try:
            records[cve]["cna"] = fetch_cvelist(cve)
            done += 1
        except Exception as e:
            failed += 1
            if failed <= 5:
                log(f"cvelist {cve}: {e}")
            if failed >= 25 and done == 0:
                break
    with_cna = sum(1 for r in records.values() if r.get("cna"))
    mark(
        "cvelist",
        "ok" if done or not queue else "error",
        None if done or not queue else "no cvelistV5 records could be fetched",
        fetched_this_run=done,
        failed_this_run=failed,
        coverage=with_cna,
    )
    log(f"cvelist: fetched {done}, failed {failed}, coverage {with_cna}/{len(kev_ids)}")

    shards = {}
    for cve, rec in records.items():
        shards.setdefault(cve_year(cve), {})[cve] = rec
    os.makedirs(OUT_DIR, exist_ok=True)
    gen = now_iso()
    for year, cves in shards.items():
        write_atomic(os.path.join(OUT_DIR, f"{year}.json"), json.dumps({"generated_at": gen, "cves": cves}, ensure_ascii=False, separators=(",", ":")))
    for fn in os.listdir(OUT_DIR):
        m = re.fullmatch(r"(\d{4})\.json", fn)
        if m and m.group(1) not in shards:
            os.remove(os.path.join(OUT_DIR, fn))

    used = set()
    for rec in records.values():
        for part in ("nvd", "cna"):
            used.update((rec.get(part) or {}).get("cwe") or [])
    for item in kev:
        used.update(item.get("cwes") or [])
    meta = {
        "generated_at": gen,
        "years": sorted(shards),
        "count": len(records),
        "sources": sources,
        "cwe_names": {k: cwe_names[k] for k in sorted(used) if k in cwe_names},
    }
    write_atomic(META_PATH, json.dumps(meta, ensure_ascii=False, indent=1))
    log(f"wrote {len(records)} CVEs in {len(shards)} shards")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # never fail the workflow step
        log(f"unexpected error: {e}")

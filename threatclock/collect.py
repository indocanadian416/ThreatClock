"""Collect every source, merge it into one JSON file per UTC day, and write the index.

  python -m threatclock.collect --data databranch          # normal run; stops if the saved data is unreadable
  python -m threatclock.collect --data databranch --seed   # first run only: start from seed/seed.json
"""
import argparse
import hashlib
import html
import json
import re
import sys
import time
import unicodedata
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from zoneinfo import ZoneInfo

from . import net

ROOT = Path(__file__).resolve().parent.parent
FEEDS = json.loads((ROOT / "config/feeds.json").read_text("utf-8"))
WORDS = json.loads((ROOT / "config/keywords.json").read_text("utf-8"))

START = datetime(2026, 12, 24, tzinfo=timezone.utc)  # nothing is saved from before the first seeded day
LOOKBACK = timedelta(days=7)      # how far back a run accepts items, so a short outage leaves no hole
MERGE_WINDOW = timedelta(days=3)  # outlets covering one story do so within this time
MAX_CVES = 3                      # an article naming more CVEs than this is not about one of them

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?noRejected&resultsPerPage=2000&pubStartDate={a}&pubEndDate={b}"
PATCHGAP = "https://raw.githubusercontent.com/indocanadian416/PatchGap/data/public/today.json"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
RANSOMLOOK = "https://www.ransomlook.io/api/recent"
# RansomLook stamps posts with its server's local clock and no zone. Checked on 2026-12-26: screenshots of
# posts stamped 21:19 carried "Last-Modified: 20:27 GMT", so the server runs on Central European time.
RANSOMLOOK_TZ = ZoneInfo("Europe/Luxembourg")

SOURCES = [{"id": f["id"], "name": f["name"], "url": f"https://{f['site']}/"} for f in FEEDS] + [
    {"id": "nvd", "name": "NVD", "url": "https://nvd.nist.gov/"},
    {"id": "patchgap", "name": "PatchGap", "url": "https://indocanadian416.github.io/PatchGap/"},
    {"id": "kev", "name": "CISA KEV", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
    {"id": "ransomlook", "name": "RansomLook", "url": "https://www.ransomlook.io/"},
]
CVE_ANY = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
CWE = {
    "CWE-22": "path traversal", "CWE-59": "link following", "CWE-77": "command injection", "CWE-78": "command injection",
    "CWE-79": "cross-site scripting", "CWE-89": "SQL injection", "CWE-94": "code injection", "CWE-95": "eval injection",
    "CWE-119": "memory corruption", "CWE-120": "buffer overflow", "CWE-121": "buffer overflow", "CWE-122": "buffer overflow",
    "CWE-125": "out-of-bounds read", "CWE-190": "integer overflow", "CWE-200": "information exposure",
    "CWE-269": "privilege escalation", "CWE-284": "access control flaw", "CWE-287": "authentication bypass",
    "CWE-288": "authentication bypass", "CWE-295": "certificate check flaw", "CWE-306": "missing authentication",
    "CWE-307": "password brute force", "CWE-321": "hard-coded key", "CWE-347": "signature check bypass",
    "CWE-352": "request forgery", "CWE-416": "use after free", "CWE-434": "unsafe file upload",
    "CWE-502": "unsafe deserialization", "CWE-639": "access to other users' data", "CWE-787": "out-of-bounds write",
    "CWE-798": "hard-coded credentials", "CWE-862": "missing authorization", "CWE-863": "authorization bypass",
    "CWE-918": "server-side request forgery", "CWE-1321": "prototype pollution",
}


# ---------- small helpers ----------

def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def when(s):
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def clean(s, limit=220):
    """Plain one-line text: no tags, entities, control or direction-changing characters."""
    s = html.unescape(re.sub(r"<[^>]*>", " ", html.unescape(str(s or ""))))
    s = "".join(c if unicodedata.category(c)[0] != "C" else " " for c in s)
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:limit - 1].rstrip() + "…"


def https(url, site=None):
    """The link without tracking parts, or None unless it is https (and on the expected site)."""
    try:
        u = urlsplit(str(url or "").strip())
        host = u.hostname or ""
    except ValueError:
        return None
    if u.scheme != "https" or not host or (site and host != site and not host.endswith("." + site)):
        return None
    return urlunsplit(("https", host, u.path, "", ""))


def key(*parts):
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]


def skip(title, creator=""):
    return "sponsored" in creator.lower() or any(re.search(p, title, re.I) for p in WORDS["skip"])


def classify(title):
    best, score = WORDS["default"], 0
    for kind, words in WORDS["types"].items():
        n = sum(bool(re.search(r"(?<![a-z0-9])" + re.escape(w), title, re.I)) for w in words)
        if n > score:
            best, score = kind, n
    return best


# ---------- sources: each returns a list of entries or raises ----------

def read_feed(feed, body):
    if b"<!DOCTYPE" in body or b"<!ENTITY" in body:
        raise net.FeedError(f"{feed['id']}: unexpected DOCTYPE")
    out = []
    items = ET.fromstring(body).findall(".//item")
    for it in items:
        title, link = clean(it.findtext("title")), https(it.findtext("link"), feed["site"])
        creator = it.findtext("{http://purl.org/dc/elements/1.1/}creator") or ""
        try:
            at = parsedate_to_datetime(it.findtext("pubDate"))
        except (TypeError, ValueError):
            continue
        if not title or not link or at.tzinfo is None or skip(title, creator):
            continue
        # The article text is only searched for CVE IDs here; it is never saved.
        cves = sorted({c.upper() for c in CVE_ANY.findall(ET.tostring(it, "unicode"))})
        out.append({"id": key(link), "k": "news", "c": classify(title), "t": title, "at": iso(at),
                    "s": [[feed["name"], link, iso(at)]], "cve": cves if len(cves) <= MAX_CVES else []})
    if not items:
        raise net.FeedError(f"{feed['id']}: no items")
    return out


def get_feed(feed):
    """A site sometimes answers with a web page instead of its feed; wait a little and ask once more."""
    try:
        return read_feed(feed, net.fetch(feed["url"])[0])
    except (ET.ParseError, net.FeedError) as e:
        print(f"{feed['id']}: {e}; trying once more")
        time.sleep(15)
        return read_feed(feed, net.fetch(feed["url"])[0])


def base_score(cve):
    """Highest CVSS v3 score; v4 only when nobody gave a v3 score."""
    for keys in (("cvssMetricV31", "cvssMetricV30"), ("cvssMetricV40",)):
        s = [m["cvssData"]["baseScore"] for k in keys for m in cve.get("metrics", {}).get(k, [])
             if "baseScore" in m.get("cvssData", {})]
        if s:
            return max(s)
    return None


def read_nvd(data):
    out = []
    for v in data["vulnerabilities"]:
        cve = v["cve"]
        score, cid = base_score(cve), cve["id"]
        if not score or score < 9 or not CVE_ANY.fullmatch(cid):
            continue
        names = [clean(p.get("product"), 60) for a in cve.get("affected", []) for p in a.get("affectedData", [])]
        name = next((n for n in names if n and n.lower() not in ("n/a", "unknown")), cid)
        kinds = [d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])]
        kind = next((CWE[k] for k in kinds if k in CWE), "critical vulnerability")
        at, link = iso(when(cve["published"])), f"https://nvd.nist.gov/vuln/detail/{cid}"
        out.append({"id": key(link), "k": "nvd", "c": "vuln", "t": f"{name}: {kind}", "d": f"{cid}. Newly published critical CVE.",
                    "at": at, "s": [["NVD", link, at]], "cve": [cid], "cvss": score})
    return out


def get_nvd(now):
    def page(since, extra):
        url = NVD.format(a=since.strftime("%Y-%m-%dT%H:%M:%S.000Z"), b=now.strftime("%Y-%m-%dT%H:%M:%S.000Z")) + extra
        return read_nvd(net.fetch_json(url)[0])
    out = page(now - LOOKBACK, "&cvssV3Severity=CRITICAL")
    time.sleep(6)  # NVD asks for a pause between requests
    # NVD's severity filter misses CVEs that only have a CVSS v4 score, so also read the last two days unfiltered.
    seen = {e["id"] for e in out}
    return out + [e for e in page(now - timedelta(days=2), "") if e["id"] not in seen]


def kev_entry(cid, name, added, seen):
    link = f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cid}"
    return {"id": f"kev:{cid}", "k": "kev", "c": "vuln", "t": clean(name) or cid, "at": iso(seen), "s": [["CISA KEV", link, iso(seen)]],
            "d": f"{cid}. Added to CISA's known exploited list on {added}. CISA gives only a date, so the time shown is when we first saw it.",
            "cve": [cid], "x": True}


def read_patchgap(data):
    return [kev_entry(e["cve"], data["cves"].get(e["cve"], {}).get("name"), e["date"], when(e["firstSeen"]))
            for e in data["events"] if e.get("source") == "cisa" and CVE_ANY.fullmatch(e["cve"])]


def read_kev(data, now):
    first = max(START, now - LOOKBACK).date().isoformat()
    return [kev_entry(v["cveID"], v["vulnerabilityName"], v["dateAdded"], now)
            for v in data["vulnerabilities"] if v["dateAdded"] >= first and CVE_ANY.fullmatch(v["cveID"])]


def read_ransomlook(posts, now):
    """Counts per group and hour. Victim names, titles and descriptions are never kept."""
    hours = {}
    for p in posts:
        at = datetime.fromisoformat(p["discovered"]).replace(tzinfo=RANSOMLOOK_TZ).astimezone(timezone.utc)
        if at > now + timedelta(minutes=10):
            raise net.FeedError("ransomlook: times are in the future, so its clock zone may have changed")
        group = clean(p["group_name"], 40)
        if group:
            hours.setdefault((group, at.strftime("%Y-%m-%dT%H")), []).append(at)
    return [claim(g, h, len(ts), iso(min(ts))) for (g, h), ts in hours.items()]


def claim(group, hour, n, at):
    return {"id": f"rw:{group}:{hour}", "k": "ransom", "c": "ransom", "t": f"{group} lists {n} new victim{'s' if n > 1 else ''}",
            "d": "Unverified claim by the group. Victims are not named here.", "at": at, "n": n,
            "s": [["RansomLook", "https://www.ransomlook.io/", at]]}


# ---------- merging ----------

STOP = set("a an and are as at by for from how in into is it its may more new of on or over some that the their to up "
           "via was were with after against including could let lets using used than through will has have".split())
GENERIC = set("attack attacker hacker hack flaw vulnerability critical security cyber data breach exploit exploited malware user "
              "million account zero day patch warn warns confirm confirms steal stolen expose exposes code execution remote "
              "server access customer information researcher bug target system microsoft google apple linux window windows "
              "android campaign group threat unpatched active fix fixes release released backdoor update".split())


def tokens(title):
    t = re.sub(r"(?<=\d),(?=\d)", "", title.lower().replace("’s", "").replace("'s", ""))
    out = {w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w for w in re.findall(r"[^\W_]+(?:\.\d+)?", t)}
    return out - STOP


def similar(a, b):
    """Very similar headlines: half of the shorter one is shared, including two words that are not everyday
    security terms; or a third of it, including three such words."""
    a, b = tokens(a), tokens(b)
    if not a or not b:
        return False
    both = a & b
    rare, share = len(both - GENERIC), len(both) / min(len(a), len(b))
    return len(both) >= 4 and (rare >= 2 and share >= 0.5 or rare >= 3 and share >= 0.33)


def same_story(e, new):
    if e["k"] not in ("news", "nvd") or (e["k"] == new["k"] == "nvd"):
        return False
    if abs(when(e["at"]) - when(new["at"])) > MERGE_WINDOW or {s[0] for s in e["s"]} & {s[0] for s in new["s"]}:
        return False
    if set(e.get("cve", [])) & set(new.get("cve", [])):
        return True
    return e["k"] == new["k"] == "news" and similar(e["t"], new["t"])


def add(entries, new):
    """Put one new entry into the list: skip it if known, join it to the same story, or append it."""
    if new["k"] == "ransom":
        old = next((e for e in entries if e["id"] == new["id"]), None)
        if old:  # an hour can only grow; older posts drop out of the source's list
            old.update(claim(*new["id"][3:].rsplit(":", 1), max(old["n"], new["n"]), min(old["at"], new["at"])))
            return
    elif known := next((e for e in entries if e["id"] == new["id"] or new["s"][0][1] in (s[1] for s in e["s"])), None):
        cves = sorted(set(known.get("cve", [])) | set(new.get("cve", [])))
        if len(cves) <= MAX_CVES:  # an article can gain a CVE ID after it was first saved
            known["cve"] = cves
        return
    else:
        for e in entries:
            if same_story(e, new):
                e["s"] = sorted(e["s"] + new["s"], key=lambda s: s[2])
                e["cve"] = sorted(set(e.get("cve", [])) | set(new.get("cve", [])))
                if "cvss" in new:
                    e.setdefault("cvss", new["cvss"])
                if new["at"] < e["at"]:
                    e.pop("d", None)
                    e.update({k: new[k] for k in ("at", "t", "c", "k", "d") if k in new})
                return
    entries.append(new)


def enrich(entries, cves):
    """CVSS, EPSS, exploited tag and CyberDetect hunt from PatchGap."""
    for e in entries:
        found = [cves[c] for c in e.get("cve", []) if c in cves]
        for field in ("cvss", "epss"):
            v = [f[field] for f in found if isinstance(f.get(field), (int, float))]
            if v and not (field == "cvss" and e["k"] == "nvd"):
                e[field] = max(v)
        if any(s.get("confirmed") for f in found for s in f.get("sources", [])):
            e["x"] = True
        hunt = next((h for f in found if (h := https(f.get("hunt"), "github.com"))), None)
        if hunt:
            e["hunt"] = hunt


# ---------- the run ----------

def load(data, now):
    """Index and recent entries. Raises if anything is missing or damaged, so history is never replaced by a guess."""
    index = json.loads((data / "index.json").read_text("utf-8"))
    missing = [d for d in index["days"] if not (data / "days" / f"{d}.json").is_file()]
    if missing or not index["days"]:
        raise ValueError(f"saved days are missing: {missing}")
    first = (now - LOOKBACK - MERGE_WINDOW).date().isoformat()
    recent = [json.loads((data / "days" / f"{d}.json").read_text("utf-8")) for d in index["days"] if d >= first]
    return index, [e for r in recent for e in r["entries"]], first


def save(data, index, entries, first, now, ok):
    (data / "days").mkdir(parents=True, exist_ok=True)
    days = {d: [] for d in index["days"] if d >= first}
    days.setdefault(now.date().isoformat(), [])
    for e in sorted(entries, key=lambda e: (e["at"], e["id"])):
        days.setdefault(e["at"][:10], []).append(e)
    for d, es in days.items():
        text = json.dumps({"schema": 1, "day": d, "entries": es}, ensure_ascii=False, separators=(",", ":"))
        (data / "days" / f"{d}.json").write_text(text + "\n", "utf-8")
    index = {"schema": 1, "updated": iso(now), "days": dict(sorted({**index["days"], **{d: len(es) for d, es in days.items()}}.items())),
             "sources": [{**s, "ok": ok.get(s["id"])} for s in SOURCES]}
    (data / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=1) + "\n", "utf-8")


def run(data, seed=False, now=None):
    now = now or datetime.now(timezone.utc)
    if seed:
        index, entries, first = {"days": {}, "sources": []}, json.loads((ROOT / "seed/seed.json").read_text("utf-8")), "0"
    else:
        index, entries, first = load(data, now)
    ok = {s["id"]: s.get("ok") for s in index["sources"]}

    def attempt(sid, job):
        """Run one source. A failure is logged and leaves its saved entries as they were."""
        try:
            got = job()
            ok[sid] = iso(now)
            print(f"{sid}: ok ({len(got)})")
            return got
        except Exception as e:  # any surprise in one source must not stop the others
            print(f"::warning::{sid}: {type(e).__name__}: {e}")
            return []

    new, cves = [], {}
    for f in FEEDS:
        new += attempt(f["id"], lambda: get_feed(f))
    new += attempt("nvd", lambda: get_nvd(now))
    new += attempt("ransomlook", lambda: read_ransomlook(net.fetch_json(RANSOMLOOK)[0], now))

    def patchgap():
        d = net.fetch_json(PATCHGAP)[0]
        cves.update(d["cves"])
        if now - when(d["generatedAt"]) > timedelta(hours=6):
            raise net.FeedError("its data is more than 6 hours old")
        return read_patchgap(d)

    before = ok.get("patchgap")
    kev = attempt("patchgap", patchgap)
    if ok.get("patchgap") == before:
        kev = attempt("kev", lambda: read_kev(net.fetch_json(KEV)[0], now))
    else:
        ok["kev"] = iso(now)  # PatchGap carries the CISA list
    oldest = max(START, now - LOOKBACK)
    for e in sorted(new + kev, key=lambda e: e["at"]):
        if oldest <= when(e["at"]) <= now + timedelta(minutes=10):
            add(entries, e)
    enrich(entries, cves)
    save(data, index, entries, first, now, ok)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--seed", action="store_true")
    a = ap.parse_args()
    if a.seed and (a.data / "index.json").exists():
        sys.exit("Refusing to seed over saved data.")
    run(a.data, a.seed)

"""Cyber alerts: checks CISA KEV, NVD and security news feeds, then pushes new items to your phone via ntfy.

Standard library only, so it runs anywhere Python 3.10+ does. Run on a schedule (see .github/workflows).

Environment:
  NTFY_TOPIC    required. Your private ntfy topic name (treat it like a password).
  NTFY_SERVER   optional. Defaults to https://ntfy.sh
  NTFY_TOKEN    optional. Access token if you use a protected ntfy server/topic.
  NVD_API_KEY   optional. Raises NVD's rate limit; not needed at this polling rate.
  DRY_RUN=1     print what would be sent instead of sending (state is not saved).
"""

from __future__ import annotations

import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).parent
STATE_FILE = ROOT / "state.json"
CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "cyber-alerts/1.0 (+https://github.com)"

DRY_RUN = os.environ.get("DRY_RUN") == "1"
NOW = datetime.now(timezone.utc)
KEEP_DAYS = 30          # how long to remember sent items
DEDUPE_DAYS = 3         # how far back to look for "same story, different outlet"
NEWS_MAX_AGE = timedelta(hours=36)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
STOPWORDS = set("""a an the and or of to in on for with by from at as is are was were be been it its this that
new over after into via how why what who your you their they has have had not but than more most up out about
says said report reports amid could may might will can just now""".split())


# ---------------------------------------------------------------- helpers

def fetch(url: str, timeout: int = 25, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def word_pattern(words: list[str]) -> re.Pattern:
    """Case-insensitive match on whole words/phrases, so 'RCE' doesn't hit 'source'."""
    parts = [r"(?<![\w-])" + re.escape(w) + r"(?![\w])" for w in sorted(words, key=len, reverse=True)]
    return re.compile("|".join(parts), re.I)


VENDOR_RE = word_pattern(CONFIG["vendors"])
TARGET_RE = word_pattern(CONFIG["high_value_targets"])
BIG_RE = word_pattern(CONFIG["big_news_keywords"])
URGENT_RE = word_pattern(CONFIG["urgent_keywords"])
IGNORE_RE = word_pattern(CONFIG["ignore_keywords"])
NVD_IGNORE_RE = word_pattern(CONFIG["nvd_ignore_phrases"]) if CONFIG.get("nvd_ignore_phrases") else re.compile(r"(?!x)x")


def strip_html(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def shorten(text: str, limit: int = 280) -> str:
    return text if len(text) <= limit else text[: limit - 1].rsplit(" ", 1)[0] + "…"


def title_tokens(title: str) -> set[str]:
    words = re.findall(r"[a-z0-9][a-z0-9\-\.]+", title.lower())
    # Light stemming so "breach"/"breaches" and "confirm"/"confirms" count as the same word.
    return {re.sub(r"(es|s)$", "", w) if len(w) > 4 else w for w in words if w not in STOPWORDS and len(w) > 2}


def similar(a: set[str], b: set[str]) -> bool:
    if not a or not b:
        return False
    overlap = len(a & b)
    return overlap >= 3 and overlap / min(len(a), len(b)) >= 0.3


def vendors_in(text: str) -> list[str]:
    seen: list[str] = []
    for m in VENDOR_RE.finditer(text):
        name = m.group(0)
        if name.lower() not in (s.lower() for s in seen):
            seen.append(name)
    return seen


# ---------------------------------------------------------------- state

def load_state() -> dict:
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    return {"initialized": False, "kev_ids": [], "sent": {}, "recent_titles": []}


def save_state(state: dict) -> None:
    cutoff = (NOW - timedelta(days=KEEP_DAYS)).isoformat()
    state["sent"] = {k: v for k, v in state["sent"].items() if v >= cutoff}
    title_cutoff = (NOW - timedelta(days=DEDUPE_DAYS)).isoformat()
    state["recent_titles"] = [t for t in state["recent_titles"] if t["at"] >= title_cutoff]
    STATE_FILE.write_text(json.dumps(state, indent=1, sort_keys=True), encoding="utf-8")


# ---------------------------------------------------------------- sources

def check_kev(state: dict) -> list[dict]:
    data = json.loads(fetch(KEV_URL))
    vulns = data.get("vulnerabilities", [])
    known = set(state["kev_ids"])
    alerts = []
    if state["initialized"]:
        for v in vulns:
            if v["cveID"] in known:
                continue
            name = f'{v.get("vendorProject", "")} {v.get("product", "")}'.strip()
            ransomware = v.get("knownRansomwareCampaignUse", "").lower() == "known"
            body = shorten(v.get("shortDescription", ""), 300)
            body += f'\nPatch by: {v.get("dueDate", "?")} (federal deadline)'
            if ransomware:
                body += "\nUsed in ransomware campaigns."
            alerts.append({
                "key": f'kev:{v["cveID"]}',
                "cves": [v["cveID"]],
                "title": f'Actively exploited: {v["cveID"]} {name}',
                "message": f'{v.get("vulnerabilityName", "")}\n{body}',
                "priority": 5,
                "tags": ["rotating_light", "kev"],
                "click": f'https://nvd.nist.gov/vuln/detail/{v["cveID"]}',
            })
    state["kev_ids"] = sorted({v["cveID"] for v in vulns})
    return alerts


def nvd_score(cve: dict) -> tuple[float, str]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(key, []):
            d = m.get("cvssData", {})
            if "baseScore" in d:
                return float(d["baseScore"]), d.get("version", "")
    return 0.0, ""


def check_nvd(state: dict) -> list[dict]:
    start = (NOW - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S.000")
    end = NOW.strftime("%Y-%m-%dT%H:%M:%S.000")
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    alerts = []
    # NVD publishes CVEs with scores added later, so look at recently *modified* ones too.
    for field in ("pub", "lastMod"):
        params = urllib.parse.urlencode({
            f"{field}StartDate": start, f"{field}EndDate": end, "resultsPerPage": 2000,
        })
        try:
            data = json.loads(fetch(f"{NVD_URL}?{params}", timeout=60, headers=headers))
        except Exception as e:  # NVD is slow/flaky; skip this pass rather than fail the run
            print(f"  NVD {field} query failed: {e}")
            continue
        for item in data.get("vulnerabilities", []):
            cve = item["cve"]
            cid = cve["id"]
            if cve.get("vulnStatus") == "Rejected" or f"nvd:{cid}" in state["sent"]:
                continue
            published = datetime.fromisoformat(cve["published"]).replace(tzinfo=timezone.utc)
            if NOW - published > timedelta(days=14):
                continue  # old CVE that was just re-scored; not "breaking"
            score, version = nvd_score(cve)
            if score < CONFIG["nvd_min_score"]:
                continue
            desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
            if not state["initialized"] or NVD_IGNORE_RE.search(desc):
                state["sent"][f"nvd:{cid}"] = NOW.isoformat()
                continue
            # Only count a vendor named in the first sentence (where the affected product is),
            # so "RealVNC ... on iOS" later in the text doesn't count as an Apple bug.
            vendors = vendors_in(re.split(r"(?<=[.;])\s", desc, maxsplit=1)[0])
            if CONFIG["nvd_only_watched_vendors"] and not vendors:
                continue
            alerts.append({
                "key": f"nvd:{cid}",
                "cves": [cid],
                "title": f"Critical {score} {cid}" + (f" ({', '.join(vendors[:2])})" if vendors else ""),
                "message": shorten(desc, 350),
                # A CVSS score alone isn't proof of attacks; KEV and news cover "exploited now" at 5.
                "priority": 4 if vendors else 3,
                "tags": ["warning", f"cvss{version}"],
                "click": f"https://nvd.nist.gov/vuln/detail/{cid}",
            })
        time.sleep(6)  # stay under NVD's anonymous rate limit
    return alerts


def parse_feed(xml_bytes: bytes) -> list[dict]:
    root = ET.fromstring(xml_bytes)
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    items = []
    for it in root.iter("item"):  # RSS 2.0
        items.append({
            "title": strip_html(it.findtext("title", "")),
            "link": (it.findtext("link") or "").strip(),
            "summary": strip_html(it.findtext("description", "")),
            "date": it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date"),
            "id": it.findtext("guid") or it.findtext("link"),
        })
    for it in root.iter("{http://www.w3.org/2005/Atom}entry"):  # Atom
        link = it.find("atom:link", ns)
        items.append({
            "title": strip_html(it.findtext("atom:title", "", ns)),
            "link": link.get("href", "") if link is not None else "",
            "summary": strip_html(it.findtext("atom:summary", "", ns) or it.findtext("atom:content", "", ns)),
            "date": it.findtext("atom:updated", None, ns) or it.findtext("atom:published", None, ns),
            "id": it.findtext("atom:id", None, ns),
        })
    return items


def parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        d = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        try:
            d = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def check_news(state: dict) -> list[dict]:
    alerts = []
    for source, url in CONFIG["rss_feeds"].items():
        try:
            items = parse_feed(fetch(url))
        except Exception as e:
            print(f"  {source} failed: {e}")
            continue
        for it in items:
            key = f'news:{it["id"] or it["link"]}'
            if key in state["sent"] or not it["title"]:
                continue
            if not state["initialized"]:
                state["sent"][key] = NOW.isoformat()  # first run: remember, don't notify
                continue
            published = parse_date(it["date"])
            if published and NOW - published > NEWS_MAX_AGE:
                state["sent"][key] = NOW.isoformat()
                continue
            text = f'{it["title"]} {it["summary"]}'
            if IGNORE_RE.search(it["title"]):
                state["sent"][key] = NOW.isoformat()
                continue
            big = BIG_RE.findall(text)
            vendors = vendors_in(text)
            is_cisa = source.startswith("CISA")
            if not big and not is_cisa:
                state["sent"][key] = NOW.isoformat()  # not big enough; skip quietly
                continue
            urgent = bool(URGENT_RE.search(it["title"]))  # headline must say it, not just the summary
            vendors = vendors_in(it["title"])
            # Attacks on government, military and critical infrastructure are big news even
            # when no watched vendor is named (e.g. "US Air Force cloud platform hacked").
            target = bool(TARGET_RE.search(it["title"]))
            priority = 5 if urgent else 4 if vendors or target or is_cisa else 3
            tags = ["newspaper"] + (["fire"] if urgent else []) + (["classical_building"] if target else [])
            alerts.append({
                "key": key,
                "cves": sorted({c.upper() for c in CVE_RE.findall(text)}),
                "title": it["title"],
                "message": f"{source}: {shorten(it['summary'], 260)}",
                "priority": priority,
                "tags": tags,
                "click": it["link"],
            })
    return alerts


# ---------------------------------------------------------------- dedupe + send

def dedupe(alerts: list[dict], state: dict) -> list[dict]:
    """Drop alerts already sent, or the same story from another outlet / same CVE."""
    sent_cves = {c for k in state["sent"] for c in CVE_RE.findall(k)}
    recent = [set(t["tokens"]) for t in state["recent_titles"]]
    kept = []
    rank = {"kev": 0, "news": 1, "nvd": 2}
    for a in sorted(alerts, key=lambda a: (-a["priority"], rank.get(a["key"].split(":")[0], 3))):
        if a["key"] in state["sent"]:
            continue
        toks = title_tokens(a["title"])
        same_cve = a["key"].startswith(("news:", "nvd:")) and any(c in sent_cves for c in a["cves"])
        if same_cve or any(similar(toks, r) for r in recent):
            state["sent"][a["key"]] = NOW.isoformat()
            continue
        kept.append(a)
        recent.append(toks)
        sent_cves.update(a["cves"])
    return kept


def notify(alert: dict) -> None:
    server = os.environ.get("NTFY_SERVER", "https://ntfy.sh").rstrip("/")
    payload = {
        "topic": os.environ.get("NTFY_TOPIC", "dry-run"),
        "title": shorten(alert["title"], 150),
        "message": alert["message"] or alert["title"],
        "priority": alert["priority"],
        "tags": alert["tags"],
    }
    if alert.get("click"):
        payload["click"] = alert["click"]
    if DRY_RUN:
        print(f"  [DRY RUN] p{payload['priority']} {payload['title']}\n            {payload['message'][:120]!r}")
        return
    headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
    if os.environ.get("NTFY_TOKEN"):
        headers["Authorization"] = f'Bearer {os.environ["NTFY_TOKEN"]}'
    req = urllib.request.Request(server, data=json.dumps(payload).encode(), headers=headers, method="POST")
    urllib.request.urlopen(req, timeout=20).read()


def main() -> int:
    if not os.environ.get("NTFY_TOPIC") and not DRY_RUN:
        print("NTFY_TOPIC is not set. Add it as a repository secret.")
        return 1
    state = load_state()
    first_run = not state["initialized"]
    alerts: list[dict] = []
    for name, check in (("CISA KEV", check_kev), ("NVD", check_nvd), ("News", check_news)):
        print(f"Checking {name}…")
        try:
            found = check(state)
            print(f"  {len(found)} candidate(s)")
            alerts += found
        except Exception as e:
            print(f"  {name} failed: {e}")

    alerts = dedupe(alerts, state)
    limit = CONFIG["max_alerts_per_run"]
    to_send, overflow = alerts[:limit], alerts[limit:]

    if first_run:
        state["initialized"] = True
        to_send = [{
            "title": "Cyber alerts are set up",
            "message": "You'll get a push when something big breaks: new actively exploited vulns (CISA KEV), "
                       "critical CVEs, and major attacks or zero-days in the news.",
            "priority": 3, "tags": ["white_check_mark"], "click": "", "key": "setup", "cves": [],
        }]

    for a in to_send:
        try:
            notify(a)
        except urllib.error.URLError as e:
            print(f"  send failed, will retry next run: {e}")
            continue
        state["sent"][a["key"]] = NOW.isoformat()
        state["recent_titles"].append({"tokens": sorted(title_tokens(a["title"])), "at": NOW.isoformat()})
        print(f"  sent p{a['priority']}: {a['title']}")

    if overflow:
        names = "\n".join(f"• {shorten(a['title'], 90)}" for a in overflow[:10])
        try:
            notify({"title": f"+{len(overflow)} more security alerts", "message": names,
                    "priority": 3, "tags": ["inbox_tray"], "click": ""})
        except urllib.error.URLError:
            pass
        for a in overflow:
            state["sent"][a["key"]] = NOW.isoformat()

    if not DRY_RUN:
        save_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main())

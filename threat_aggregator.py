#!/usr/bin/env python3
"""
Threat Intel Aggregator v2
- Aggregates feeds (AlienVault OTX, FeodoTracker, AbuseIPDB)
- Validates, deduplicates and geolocates indicators
- Keeps a rolling CSV with first/last seen dates and every source that listed each one
- Produces an interactive map highlighting the top 10 countries
- Sends Slack and email alerts when new indicators appear
- Logs runs to logs/
"""

import argparse
import csv
import html
import ipaddress
import logging
import os
import re
import smtplib
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.parse import urlsplit

import folium
import requests
import schedule
from dotenv import load_dotenv

# -------------------- Files & folders --------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CSV_FILE = os.path.join(BASE_DIR, "threat_feed.csv")
MAP_FILE = os.path.join(BASE_DIR, "visuals", "threat_map_top10.html")
LOG_DIR = os.path.join(BASE_DIR, "logs")

# -------------------- Environment --------------------
load_dotenv(os.path.join(BASE_DIR, ".env"))
OTX_KEY = os.getenv("OTX_KEY")
ABUSE_KEY = os.getenv("ABUSEIPDB_KEY")
IPINFO_KEY = os.getenv("IPINFO_KEY")
EMAIL_USER = os.getenv("EMAIL_USER")
EMAIL_PASS = os.getenv("EMAIL_PASS")
SLACK_WEBHOOK = os.getenv("SLACK_WEBHOOK")

# -------------------- Settings --------------------
CSV_COLUMNS = ["indicator", "type", "source", "country", "latitude", "longitude",
               "first_seen", "last_seen"]
RETENTION_DAYS = 30       # drop indicators no feed has listed for this long
MAX_GEO_LOOKUPS = 500     # per run; the rest are picked up by later runs
GEO_WORKERS = 8
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

log = logging.getLogger("threat_aggregator")


class MissingKey(Exception):
    """The feed needs an API key that is not configured."""


class AllFeedsFailed(Exception):
    """No feed could be read, so the saved data was left alone."""


# -------------------- Validation --------------------
# Feeds name the same thing differently: OTX says "IPv4" and "hostname".
TYPE_NAMES = {
    "ip": "IP", "ipv4": "IP", "ipv6": "IP",
    "domain": "Domain", "hostname": "Domain",
    "url": "URL", "uri": "URL",
    "filehash-md5": "Hash", "filehash-sha1": "Hash", "filehash-sha256": "Hash",
}
DOMAIN_RE = re.compile(r"(?=.{4,253}\Z)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
HASH_RE = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")


def normalize(kind, value):
    """Return (type, indicator) in canonical form, or None if it is unusable."""
    kind = TYPE_NAMES.get(str(kind).lower())
    value = str(value or "").strip()
    if kind == "IP":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        # Private, loopback and reserved addresses are feed noise, not threats.
        return (kind, str(ip)) if ip.is_global and not ip.is_multicast else None
    if kind == "Domain":
        value = value.lower().rstrip(".")
        return (kind, value) if DOMAIN_RE.fullmatch(value) else None
    if kind == "Hash":
        value = value.lower()
        return (kind, value) if HASH_RE.fullmatch(value) else None
    if kind == "URL":
        try:
            parts = urlsplit(value)
        except ValueError:
            return None
        ok = parts.scheme in ("http", "https", "ftp") and parts.netloc and not re.search(r"\s", value)
        return (kind, value) if ok else None
    return None


# -------------------- Fetch feeds --------------------
def fetch_alienvault(limit_pulses=30):
    if not OTX_KEY:
        raise MissingKey("OTX_KEY")
    r = requests.get("https://otx.alienvault.com/api/v1/pulses/subscribed",
                     headers={"X-OTX-API-KEY": OTX_KEY},
                     params={"limit": limit_pulses}, timeout=60)
    r.raise_for_status()
    return [(ind.get("type"), ind.get("indicator"))
            for pulse in r.json().get("results", [])[:limit_pulses]
            for ind in pulse.get("indicators", [])]


def fetch_feodotracker():
    r = requests.get("https://feodotracker.abuse.ch/downloads/ipblocklist.csv", timeout=20)
    r.raise_for_status()
    rows = csv.DictReader(line for line in r.text.splitlines()
                          if line.strip() and not line.startswith("#"))
    if "dst_ip" not in (rows.fieldnames or []):
        raise ValueError("unexpected CSV format: no dst_ip column")
    return [("IP", row["dst_ip"]) for row in rows]


def fetch_abuseipdb(limit=50):
    if not ABUSE_KEY:
        raise MissingKey("ABUSEIPDB_KEY")
    r = requests.get("https://api.abuseipdb.com/api/v2/blacklist",
                     headers={"Key": ABUSE_KEY, "Accept": "application/json"},
                     params={"limit": limit}, timeout=20)
    r.raise_for_status()
    return [("IP", entry.get("ipAddress")) for entry in r.json().get("data", [])[:limit]]


def collect():
    """Read every feed. Returns ({indicator: record}, [names of failed feeds])."""
    feeds = {
        "AlienVault": fetch_alienvault,
        "FeodoTracker": fetch_feodotracker,
        "AbuseIPDB": fetch_abuseipdb,
    }
    found, failed, succeeded = {}, [], 0
    for name, fetch in feeds.items():
        try:
            raw = fetch()
        except MissingKey as e:
            log.warning("%s: skipped, %s is not set", name, e)
            continue
        except Exception as e:
            log.warning("%s: fetch failed: %s", name, e)
            failed.append(name)
            continue
        succeeded += 1
        used = 0
        for kind, value in raw:
            clean = normalize(kind, value)
            if clean is None:
                continue
            used += 1
            record = found.setdefault(clean[1], {"indicator": clean[1], "type": clean[0], "source": set()})
            record["source"].add(name)
        log.info("%s: fetched %d indicators, %d usable", name, len(raw), used)
    if not succeeded:
        raise AllFeedsFailed(", ".join(failed))
    return found, failed


# -------------------- Saved feed --------------------
def load_feed():
    """Read the saved CSV as {indicator: record}. Also accepts the v1 format."""
    if not os.path.exists(CSV_FILE):
        return {}
    with open(CSV_FILE, newline="", encoding="utf-8") as f:
        rows = [{c: row.get(c) or "" for c in CSV_COLUMNS} for row in csv.DictReader(f)]
    for row in rows:
        row["source"] = set(filter(None, row["source"].split(";")))
    return {row["indicator"]: row for row in rows if row["indicator"]}


def save_feed(records):
    # Write then swap, so an interrupted run cannot leave half a file behind.
    tmp = CSV_FILE + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, CSV_COLUMNS)
        writer.writeheader()
        for record in records.values():
            writer.writerow({**record, "source": ";".join(sorted(record["source"]))})
    os.replace(tmp, CSV_FILE)
    log.info("Saved %d unique indicators to %s", len(records), CSV_FILE)


def merge(previous, found, now=None):
    """Combine this run with the saved feed. Returns (records, new indicators)."""
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime(TIME_FORMAT)
    cutoff = (now - timedelta(days=RETENTION_DAYS)).strftime(TIME_FORMAT)

    records = {}
    for key, item in found.items():
        old = previous.get(key) or dict.fromkeys(CSV_COLUMNS, "")
        records[key] = {**old, **item,
                        "source": item["source"] | set(old["source"]),
                        "first_seen": old["first_seen"] or stamp,
                        "last_seen": stamp}
    expired = 0
    for key, old in previous.items():
        if key in records:
            continue
        # v1 rows have no dates, so they expire unless a feed still lists them.
        if old["last_seen"] >= cutoff:
            records[key] = old
        else:
            expired += 1
    if expired:
        log.info("Expired %d indicators not listed in the last %d days", expired, RETENTION_DAYS)
    return records, [key for key in found if key not in previous]


# -------------------- Geolocation with ipinfo.io --------------------
def geolocate(records):
    """Fill in country and coordinates for IPs that do not have them yet."""
    pending = [r for r in records.values() if r["type"] == "IP" and not r["latitude"]]
    todo = pending[:MAX_GEO_LOOKUPS]
    if not todo:
        return
    log.info("Geolocating %d IPs (%d left for later runs)...", len(todo), len(pending) - len(todo))
    headers = {"Authorization": f"Bearer {IPINFO_KEY}"} if IPINFO_KEY else {}
    rate_limited = threading.Event()

    def lookup(record):
        if rate_limited.is_set():
            return False
        try:
            r = requests.get(f"https://ipinfo.io/{record['indicator']}/json", headers=headers, timeout=10)
            if r.status_code == 429:
                rate_limited.set()
                return False
            r.raise_for_status()
            data = r.json()
            lat, lon = map(float, data["loc"].split(","))
        except (requests.RequestException, ValueError, KeyError) as e:
            log.debug("Geolocation failed for %s: %s", record["indicator"], e)
            return False
        record.update(country=data.get("country", ""), latitude=lat, longitude=lon)
        return True

    done = 0
    with ThreadPoolExecutor(GEO_WORKERS) as pool:
        for count, ok in enumerate(pool.map(lookup, todo), start=1):
            done += ok
            if count % 25 == 0 or count == len(todo):
                log.info("Geolocation: %d/%d checked", count, len(todo))
    if rate_limited.is_set():
        log.warning("ipinfo.io rate limit reached; set IPINFO_KEY to raise it")
    log.info("Geolocated %d of %d IPs; the rest will be retried next run", done, len(todo))


# -------------------- Map creation --------------------
def top_countries(records, top_n=10):
    return Counter(r["country"] for r in records.values() if r["country"]).most_common(top_n)


def create_map(records):
    top = top_countries(records)
    top_codes = {code for code, _ in top}
    m = folium.Map(location=[20, 0], zoom_start=2)
    for r in records.values():
        if r["latitude"] == "" or r["longitude"] == "":
            continue
        in_top = r["country"] in top_codes
        # folium inserts popups as raw HTML, and this text comes from outside feeds.
        popup = html.escape(f"{r['indicator']} ({', '.join(sorted(r['source']))}, {r['country']})")
        folium.CircleMarker(
            [float(r["latitude"]), float(r["longitude"])],
            radius=6 if in_top else 3,
            color="red" if in_top else "blue",
            fill=True, fill_opacity=0.7, popup=popup,
        ).add_to(m)
    rows = "".join(f"<li>{html.escape(code)}: {count}</li>" for code, count in top)
    m.get_root().html.add_child(folium.Element(
        '<div style="position:fixed;bottom:24px;left:12px;z-index:9999;background:#fff;color:#222;'
        'padding:10px 14px;border:1px solid #999;border-radius:4px;font:13px sans-serif">'
        f'<b>Top countries by malicious IPs</b><ol style="margin:6px 0 0;padding-left:22px">{rows}</ol></div>'))
    os.makedirs(os.path.dirname(MAP_FILE), exist_ok=True)
    m.save(MAP_FILE)
    log.info("Saved interactive map to %s", MAP_FILE)


# -------------------- Notifications --------------------
def defang(indicator):
    """Make an indicator unclickable, so nobody opens it from an alert."""
    return re.sub(r"^http", "hxxp", indicator).replace(".", "[.]")


def build_summary(records, new, failed, now=None):
    now = now or datetime.now(timezone.utc)
    shared = sum(len(r["source"]) > 1 for r in records.values())
    lines = [
        f"Threat Intel Aggregator run at {now.strftime('%Y-%m-%d %H:%M')} UTC",
        f"Total unique indicators: {len(records)} ({shared} listed by more than one source)",
        f"New: {len(new)}",
        "Top countries: " + (", ".join(f"{c} {n}" for c, n in top_countries(records)) or "none"),
    ]
    if failed:
        lines.append("Feeds that failed: " + ", ".join(failed))
    if new:
        lines.append("Sample new indicators: " + ", ".join(defang(i) for i in new[:10]))
    return "\n".join(lines)


def send_slack_alert(text):
    if not SLACK_WEBHOOK:
        log.info("No Slack webhook set; skipping Slack alert.")
        return False
    try:
        r = requests.post(SLACK_WEBHOOK, json={"text": text}, timeout=10)
    except requests.RequestException as e:
        # The exception text contains the webhook URL, which is a secret.
        log.warning("Slack send error: %s", type(e).__name__)
        return False
    if not r.ok:
        log.warning("Slack send error: HTTP %d", r.status_code)
        return False
    log.info("Slack alert sent.")
    return True


def send_email_alert(subject, body):
    if not EMAIL_USER or not EMAIL_PASS:
        log.info("No email creds set; skipping email alert.")
        return False
    msg = EmailMessage()
    msg["From"] = msg["To"] = EMAIL_USER
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
            server.starttls()
            server.login(EMAIL_USER, EMAIL_PASS)
            server.send_message(msg)
    except (smtplib.SMTPException, OSError) as e:
        log.warning("Email send error: %s", e)
        return False
    log.info("Email alert sent.")
    return True


# -------------------- Main aggregator run --------------------
def run_aggregator(alerts=True):
    log.info("Starting aggregator run...")
    found, failed = collect()
    records, new = merge(load_feed(), found)
    geolocate(records)
    save_feed(records)
    create_map(records)
    log.info("New indicators found: %d", len(new))
    if new and alerts:
        summary = build_summary(records, new, failed)
        send_slack_alert(summary)
        send_email_alert("Threat Intel Aggregator Update", summary)
    log.info("Run complete.")
    return {"total": len(records), "new": len(new), "failed": failed}


def run_daily(at_utc, alerts=True):
    def job():
        try:
            run_aggregator(alerts)
        except Exception:
            log.exception("Run failed; trying again at the next scheduled time")

    schedule.every().day.at(at_utc, "UTC").do(job)
    log.info("Scheduled daily run at %s UTC", at_utc)
    while True:
        schedule.run_pending()
        time.sleep(30)


def setup_logging():
    os.makedirs(LOG_DIR, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(os.path.join(LOG_DIR, f"run_{stamp}.log"), encoding="utf-8"),
                  logging.StreamHandler()])


def utc_time(value):
    try:
        return datetime.strptime(value, "%H:%M").strftime("%H:%M")
    except ValueError:
        raise argparse.ArgumentTypeError("use 24-hour HH:MM, for example 09:00") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Collect, map and alert on threat intelligence feeds.")
    parser.add_argument("--daily", metavar="HH:MM", type=utc_time,
                        help="keep running, once a day at this UTC time")
    parser.add_argument("--no-alerts", action="store_true", help="do not send Slack or email alerts")
    args = parser.parse_args(argv)
    setup_logging()
    if args.daily:
        run_daily(args.daily, alerts=not args.no_alerts)
    try:
        run_aggregator(alerts=not args.no_alerts)
    except AllFeedsFailed as e:
        log.error("Every feed failed (%s). The saved feed was not changed.", e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

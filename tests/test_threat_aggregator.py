from datetime import datetime, timedelta, timezone

import pytest
import requests

import threat_aggregator as ta

NOW = datetime(2026, 1, 31, 9, 0, tzinfo=timezone.utc)

FEODO_CSV = '''# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (CSV)          #
"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2022-06-04 21:24:53","162.243.103.246","8080","offline","2026-03-07","Emotet"
"2025-12-30 13:56:31","50.16.16.211","443","online","2026-03-12","QakBot"
# END 2 entries
'''
OTX_JSON = {"results": [{"indicators": [
    {"type": "IPv4", "indicator": "50.16.16.211"},
    {"type": "hostname", "indicator": "Bad.Example.com"},
    {"type": "URL", "indicator": "http://bad.example.com/a,b"},
    {"type": "FileHash-MD5", "indicator": "D41D8CD98F00B204E9800998ECF8427E"},
    {"type": "CVE", "indicator": "CVE-2024-1234"},
]}]}
ABUSE_JSON = {"data": [{"ipAddress": "107.150.97.192"}]}


class Response:
    def __init__(self, text="", data=None, status=200):
        self.text, self.data, self.status_code = text, data, status
        self.ok = status < 400

    def json(self):
        return self.data

    def raise_for_status(self):
        if not self.ok:
            raise requests.HTTPError(f"HTTP {self.status_code}")


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Temp files, fake keys, and no network or alerts unless a test adds them."""
    monkeypatch.setattr(ta, "CSV_FILE", str(tmp_path / "feed.csv"))
    monkeypatch.setattr(ta, "MAP_FILE", str(tmp_path / "visuals" / "map.html"))
    monkeypatch.setattr(ta, "LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(ta, "OTX_KEY", "k")
    monkeypatch.setattr(ta, "ABUSE_KEY", "k")
    for name in ("IPINFO_KEY", "EMAIL_USER", "EMAIL_PASS", "SLACK_WEBHOOK"):
        monkeypatch.setattr(ta, name, None)

    def no_network(*args, **kwargs):
        raise AssertionError("unexpected network call")
    monkeypatch.setattr(ta.requests, "get", no_network)
    monkeypatch.setattr(ta.requests, "post", no_network)


@pytest.fixture
def web(monkeypatch):
    """Fake feeds, keyed by hostname. Tests can replace entries."""
    pages = {
        "otx.alienvault.com": Response(data=OTX_JSON),
        "feodotracker.abuse.ch": Response(text=FEODO_CSV),
        "api.abuseipdb.com": Response(data=ABUSE_JSON),
        "ipinfo.io": Response(data={"country": "US", "loc": "37.5,-122.1"}),
    }
    calls = []

    def get(url, **kwargs):
        calls.append(url)
        page = pages[url.split("/")[2]]
        if isinstance(page, Exception):
            raise page
        return page
    monkeypatch.setattr(ta.requests, "get", get)
    pages["calls"] = calls
    return pages


@pytest.fixture
def alerts(monkeypatch):
    sent = []
    monkeypatch.setattr(ta, "send_slack_alert", sent.append)
    monkeypatch.setattr(ta, "send_email_alert", lambda subject, body: None)
    return sent


def record(indicator="50.16.16.211", **extra):
    return {"indicator": indicator, "type": "IP", "source": {"FeodoTracker"}, "country": "US",
            "latitude": "1.0", "longitude": "2.0", "first_seen": "2026-01-01T00:00:00Z",
            "last_seen": "2026-01-30T00:00:00Z", **extra}


@pytest.mark.parametrize("kind, value, expected", [
    ("IPv4", " 50.16.16.211 ", ("IP", "50.16.16.211")),
    ("IPv6", "2606:4700:0::1111", ("IP", "2606:4700::1111")),
    ("IP", "192.168.1.1", None),
    ("IP", "127.0.0.1", None),
    ("IP", '"2022-06-04","162.243.103.246"', None),
    ("hostname", "Bad.Example.COM.", ("Domain", "bad.example.com")),
    ("domain", "=cmd|calc", None),
    ("URL", "https://x.example/p", ("URL", "https://x.example/p")),
    ("URL", "javascript:alert(1)", None),
    ("URL", "http://[bad", None),
    ("FileHash-SHA1", "A" * 40, ("Hash", "a" * 40)),
    ("FileHash-MD5", "xyz", None),
    ("CVE", "CVE-2024-1234", None),
    ("IP", None, None),
])
def test_normalize(kind, value, expected):
    assert ta.normalize(kind, value) == expected


def test_every_feed_reaches_the_output(web):
    found, failed = ta.collect()
    assert failed == []
    assert {k: v["source"] for k, v in found.items()} == {
        "50.16.16.211": {"AlienVault", "FeodoTracker"},
        "162.243.103.246": {"FeodoTracker"},
        "107.150.97.192": {"AbuseIPDB"},
        "bad.example.com": {"AlienVault"},
        "http://bad.example.com/a,b": {"AlienVault"},
        "d41d8cd98f00b204e9800998ecf8427e": {"AlienVault"},
    }


def test_feodo_format_change_is_an_error(web):
    web["feodotracker.abuse.ch"] = Response(text="<html>maintenance</html>")
    assert ta.collect()[1] == ["FeodoTracker"]


def test_missing_key_is_a_skip_not_a_failure(web, monkeypatch):
    monkeypatch.setattr(ta, "OTX_KEY", None)
    found, failed = ta.collect()
    assert failed == [] and "162.243.103.246" in found


def test_merge_tracks_new_seen_and_expired():
    fresh, stale = record("1.0.0.1"), record("1.0.0.2", last_seen="2025-12-01T00:00:00Z")
    known = record("1.0.0.3")
    legacy = record("1.0.0.4", first_seen="", last_seen="")
    previous = {r["indicator"]: r for r in (fresh, stale, known, legacy)}
    found = {ip: {"indicator": ip, "type": "IP", "source": {"AbuseIPDB"}} for ip in ("1.0.0.3", "1.0.0.5")}

    records, new = ta.merge(previous, found, NOW)

    assert new == ["1.0.0.5"]
    assert set(records) == {"1.0.0.1", "1.0.0.3", "1.0.0.5"}
    assert records["1.0.0.3"]["source"] == {"AbuseIPDB", "FeodoTracker"}
    assert records["1.0.0.3"]["first_seen"] == "2026-01-01T00:00:00Z"
    assert records["1.0.0.3"]["last_seen"] == NOW.strftime(ta.TIME_FORMAT)
    assert records["1.0.0.3"]["country"] == "US"


def test_retention_boundary():
    edge = record(last_seen=(NOW - timedelta(days=ta.RETENTION_DAYS)).strftime(ta.TIME_FORMAT))
    assert ta.merge({"x": edge}, {}, NOW)[0]


def test_feed_round_trip():
    rows = {"http://a.example/x,y": record("http://a.example/x,y", source={"A", "B"})}
    ta.save_feed(rows)
    assert ta.load_feed() == rows


def test_v1_csv_still_loads():
    with open(ta.CSV_FILE, "w") as f:
        f.write("indicator,type,source,country,latitude,longitude\n1.0.0.1,IP,AbuseIPDB,US,1.5,2.5\n")
    row = ta.load_feed()["1.0.0.1"]
    assert row["last_seen"] == "" and row["source"] == {"AbuseIPDB"}


def test_full_run_then_quiet_second_run(web, alerts):
    assert ta.run_aggregator() == {"total": 6, "new": 6, "failed": []}
    assert len(alerts) == 1 and "bad[.]example[.]com" in alerts[0]
    lookups = sum("ipinfo" in url for url in web["calls"])
    assert lookups == 3

    assert ta.run_aggregator()["new"] == 0
    assert len(alerts) == 1, "no alert when nothing is new"
    assert sum("ipinfo" in url for url in web["calls"]) == lookups, "known IPs are not looked up again"


def test_no_alerts_option(web, alerts):
    ta.run_aggregator(alerts=False)
    assert alerts == []


def test_total_outage_keeps_saved_feed(web, alerts):
    ta.save_feed({"1.0.0.1": record("1.0.0.1")})
    before = open(ta.CSV_FILE).read()
    for host in ("otx.alienvault.com", "feodotracker.abuse.ch", "api.abuseipdb.com"):
        web[host] = requests.ConnectionError("down")
    with pytest.raises(ta.AllFeedsFailed):
        ta.run_aggregator()
    assert open(ta.CSV_FILE).read() == before
    assert "8.8.8.8" not in before and alerts == []


def test_partial_outage_is_reported(web, alerts):
    web["api.abuseipdb.com"] = Response(status=429)
    assert ta.run_aggregator()["failed"] == ["AbuseIPDB"]
    assert "Feeds that failed: AbuseIPDB" in alerts[0]


def test_rate_limited_geolocation_is_retried_next_run(web, alerts):
    web["ipinfo.io"] = Response(status=429)
    ta.run_aggregator()
    assert all(r["country"] == "" for r in ta.load_feed().values())
    web["ipinfo.io"] = Response(data={"country": "DE", "loc": "50.1,8.6"})
    ta.run_aggregator()
    assert ta.load_feed()["50.16.16.211"]["country"] == "DE"


def test_map_escapes_feed_text():
    ta.create_map({"x": record("<script>alert(1)</script>", country="<b>US</b>")})
    page = open(ta.MAP_FILE, encoding="utf-8").read()
    assert "<script>alert(1)" not in page and "<b>US</b>" not in page
    assert "&lt;script&gt;alert(1)" in page


def test_top_countries_ignores_unknown():
    rows = {"a": record(country=""), "b": record(country="US"), "c": record(country="US")}
    assert ta.top_countries(rows) == [("US", 2)]


def test_defang():
    assert ta.defang("http://bad.example/x") == "hxxp://bad[.]example/x"


@pytest.mark.parametrize("failure", ["http", "exception"])
def test_slack_errors_do_not_log_the_webhook(monkeypatch, caplog, failure):
    monkeypatch.setattr(ta, "SLACK_WEBHOOK", "https://hooks.slack.example/services/SECRET")

    def post(url, **kwargs):
        if failure == "exception":
            raise requests.ConnectionError(f"failed: {url}")
        return Response(status=404)
    monkeypatch.setattr(ta.requests, "post", post)
    assert ta.send_slack_alert("hi") is False
    assert "Slack send error" in caplog.text and "SECRET" not in caplog.text


def test_daily_time_is_validated():
    with pytest.raises(SystemExit):
        ta.main(["--daily", "25:99"])

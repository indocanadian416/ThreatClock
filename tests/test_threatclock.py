"""Quick checks with made-up data and no network: python -m unittest discover tests"""
import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from threatclock import build, collect, net

NOW = datetime(2026, 12, 26, 20, 0, tzinfo=timezone.utc)
RSS = """<rss xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>
<item><title>Acme Widget Flaw &amp;lt;b&amp;gt;Exploited&amp;lt;/b&amp;gt;</title><link>https://thehackernews.com/a.html?utm=1</link>
<pubDate>Sat, 26 Dec 2026 14:17:44 +0530</pubDate><description>About CVE-2026-1111</description></item>
<item><title>Weekly Recap: everything</title><link>https://thehackernews.com/b.html</link><pubDate>Sat, 26 Dec 2026 10:00:00 +0000</pubDate></item>
<item><title>Bad link</title><link>javascript:alert(1)</link><pubDate>Sat, 26 Dec 2026 10:00:00 +0000</pubDate></item>
<item><title>Paid post</title><link>https://thehackernews.com/c.html</link><dc:creator>Sponsored by X</dc:creator><pubDate>Sat, 26 Dec 2026 10:00:00 +0000</pubDate></item>
</channel></rss>""".encode()


def news(source, title, at="2026-12-26T10:00:00Z", cve=()):
    link = f"https://{source}.example/{abs(hash(title))}"
    return {"id": collect.key(link), "k": "news", "c": "vuln", "t": title, "at": at, "s": [[source, link, at]], "cve": list(cve)}


class Sources(unittest.TestCase):
    def test_feed_keeps_only_safe_wanted_items(self):
        got = collect.read_feed(collect.FEEDS[0], RSS)
        self.assertEqual([(e["t"], e["at"], e["s"][0][1], e["cve"]) for e in got],
                         [("Acme Widget Flaw Exploited", "2026-12-26T08:47:44Z", "https://thehackernews.com/a.html", ["CVE-2026-1111"])])
        self.assertNotIn("About", json.dumps(got))

    def test_ransom_claims_are_utc_counts_without_victims(self):
        posts = [{"discovered": f"2026-12-26 20:1{i}:00.5", "group_name": "grp", "post_title": "VICTIM", "description": "SECRET"} for i in (3, 9)]
        got = collect.read_ransomlook(posts, NOW)
        self.assertEqual([(e["t"], e["at"]) for e in got], [("grp lists 2 new victims", "2026-12-26T19:13:00Z")])
        self.assertNotRegex(json.dumps(got), "VICTIM|SECRET")
        with self.assertRaises(net.FeedError):
            collect.read_ransomlook([{"discovered": "2026-12-26 23:30:00", "group_name": "grp"}], NOW)

    def test_types(self):
        for title, kind in {"KFC Japan warns of data breach affecting up to 17.45 million customers": "breach",
                            "Adminer Fixes Critical Pre-Auth RCE Flaw": "vuln", "New WA Sync Malware Steals WhatsApp Web Sessions": "mal",
                            "INTERPOL-Led Cyber Fraud Operation Seizes $142 Million": "law"}.items():
            self.assertEqual(collect.classify(title), kind, title)


class Merging(unittest.TestCase):
    def merged(self, *items):
        out = []
        for i in items:
            collect.add(out, i)
        return out

    def test_same_story_is_one_entry_at_the_earliest_time(self):
        out = self.merged(news("b", "Nexi Confirms Hackers Stole Card Data in Breach Affecting 42,000 Transactions", "2026-12-26T13:00:00Z"),
                          news("a", "Nexi Breach Exposes Card Data From About 42,000 Transactions", "2026-12-26T08:00:00Z"))
        self.assertEqual((len(out), out[0]["at"], [s[0] for s in out[0]["s"]]), (1, "2026-12-26T08:00:00Z", ["a", "b"]))
        self.assertEqual(len(self.merged(news("a", "One thing", cve=["CVE-2026-1"]), news("b", "Other words", cve=["CVE-2026-1"]))), 1)

    def test_unsure_means_separate(self):
        self.assertEqual(len(self.merged(news("a", "Critical Cisco flaw lets attackers run code on servers"),
                                         news("b", "Critical Fortinet flaw lets attackers run code on servers"))), 2)

    def test_ransom_hour_never_shrinks(self):
        out = self.merged(collect.claim("g", "2026-12-26T10", 3, "2026-12-26T10:01:00Z"), collect.claim("g", "2026-12-26T10", 1, "2026-12-26T10:09:00Z"))
        self.assertEqual([(e["t"], e["at"]) for e in out], [("g lists 3 new victims", "2026-12-26T10:01:00Z")])

    def test_enrich(self):
        e = news("a", "x", cve=["CVE-2026-1"])
        collect.enrich([e], {"CVE-2026-1": {"cvss": 9.8, "epss": 0.5, "sources": [{"confirmed": True}], "hunt": "https://github.com/h"}})
        self.assertEqual((e["cvss"], e["epss"], e["x"], e["hunt"]), (9.8, 0.5, True, "https://github.com/h"))


class Safety(unittest.TestCase):
    def test_all_sources_down_keeps_history_and_damage_stops_the_run(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(net, "fetch", side_effect=net.FeedError("down")), \
                mock.patch.object(collect.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            data = Path(tmp) / "data"
            with self.assertRaises(FileNotFoundError):
                collect.run(data, now=NOW)
            collect.run(data, seed=True, now=NOW)
            before = {p.name: p.read_text() for p in (data / "days").iterdir()}
            collect.run(data, now=NOW + timedelta(minutes=30))
            self.assertEqual(before, {p.name: p.read_text() for p in (data / "days").iterdir()})
            self.assertEqual(len(build.build(data, Path(tmp) / "out")["days"]), 3)
            (data / "days/2026-12-25.json").unlink()
            with self.assertRaises(ValueError):
                collect.run(data, now=NOW)
            with self.assertRaises(ValueError):
                build.check(data)


if __name__ == "__main__":
    unittest.main()

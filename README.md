# ThreatClock

**A clock of what the cyber world reported, hour by hour.**

**Live:** https://indocanadian416.github.io/ThreatClock/

Hover over an hour, or tap it on a phone, to see the breaches, critical vulnerabilities, malware news and ransomware claims reported then. Switch between AM and PM, local time and UTC, filter by type, replay the day, or pick any saved day since December 24, 2026.

> Times are when an item was **reported**, not when the attack happened. Ransomware entries are **unverified claims** by the groups; ThreatClock counts them and never saves or shows victim names.

## Where the data comes from

One GitHub Action collects every 30 minutes. No paid services and no keys.

| Source | What is used |
|---|---|
| [The Hacker News](https://thehackernews.com/), [BleepingComputer](https://www.bleepingcomputer.com/), [Cyber Security News](https://cybersecuritynews.com/), [Security Affairs](https://securityaffairs.com/) | Headline, link, source and time. Sponsored posts and roundups are skipped. Article text is searched for CVE IDs but not saved. |
| [NVD](https://nvd.nist.gov/) | New CVEs with CVSS 9.0 or higher, at their published time. This product uses the NVD API but is not endorsed or certified by the NVD. |
| [PatchGap](https://indocanadian416.github.io/PatchGap/), with [CISA KEV](https://github.com/cisagov/kev-data) as the fallback | Known exploited CVEs, plus CVSS, [EPSS](https://www.first.org/epss/) and [CyberDetect](https://github.com/indocanadian416/CyberDetect) hunt links. CISA gives only a date, so the time is when the entry was first seen, and it says so. |
| [RansomLook](https://www.ransomlook.io/) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) | Number of new victims per group and hour, converted from Central European time to UTC. |

The same story from several outlets is one entry at the earliest time, with the later links under it. Stories are joined on a shared CVE ID or very similar headlines; when unsure they stay separate.

Saved data is on the [`data` branch](https://github.com/indocanadian416/ThreatClock/tree/data): one JSON file per UTC day and an `index.json`.

## Fork and run it

1. Fork this repository (only the `main` branch, unless you also want the saved history).
2. In **Settings → Pages**, set **Source** to **GitHub Actions**.
3. In the **Actions** tab, enable workflows, open **Update** and choose **Run workflow**.

Your copy is then at `https://<you>.github.io/<repository>/` and reads its own data branch.

To try it on your computer you need only Python 3.12 or later:

```sh
python -m unittest discover tests
python -m threatclock.collect --data databranch --seed   # leave out --seed after the first time
python -m threatclock.build --data databranch --out _site
python -m http.server -d _site 8000                      # open http://localhost:8000
```

On Windows, also run `pip install tzdata` once.

## Add a feed

Add one line to [`config/feeds.json`](config/feeds.json):

```json
{"id": "example", "name": "Example News", "url": "https://example.com/feed/", "site": "example.com"}
```

`url` must be an RSS 2.0 feed over https. `site` is the domain its article links must use; other links are dropped. Then credit the source in `site/index.html` and in the table above.

To change how headlines are sorted into types, or which are skipped, edit [`config/keywords.json`](config/keywords.json).

## Licence

MIT © 2026 Pratik. The Barlow Semi Condensed font is under the [SIL Open Font License](site/assets/fonts/OFL.txt). Headlines and linked articles belong to their publishers.

Created by [Pratik](https://github.com/indocanadian416). Independent and not affiliated with any source.

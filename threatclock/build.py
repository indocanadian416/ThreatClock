"""Check the saved data and put the site together: python -m threatclock.build --data databranch --out _site"""
import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TYPES = {"breach", "vuln", "mal", "stealer", "law"}


def check(data):
    """Raise ValueError unless every saved day is complete and well formed."""
    index = json.loads((data / "index.json").read_text("utf-8"))
    files = {p.stem for p in (data / "days").glob("*.json")}
    if not index["days"] or set(index["days"]) != files:
        raise ValueError("the index and the saved days do not match")
    for day, count in index["days"].items():
        entries = json.loads((data / "days" / f"{day}.json").read_text("utf-8"))["entries"]
        if len(entries) != count:
            raise ValueError(f"{day}: wrong number of entries")
        for e in entries:
            links = [s[1] for s in e["s"]] + ([e["hunt"]] if "hunt" in e else [])
            if e["c"] not in TYPES or not e["t"] or e["at"][:10] != day or not e["s"] or not all(u.startswith("https://") for u in links):
                raise ValueError(f"{day}: bad entry {e['id']}")
    if not sum(index["days"].values()):
        raise ValueError("there are no entries at all")
    return index


def build(data, out):
    index = check(data)
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(ROOT / "site", out)
    shutil.copytree(data / "days", out / "data/days")
    shutil.copy(data / "index.json", out / "data/index.json")
    return index


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    try:
        i = build(a.data, a.out)
    except (OSError, ValueError, KeyError, TypeError) as e:
        sys.exit(f"::error::Build stopped, the last good site stays live: {e}")
    print(f"Built {len(i['days'])} days, {sum(i['days'].values())} entries")

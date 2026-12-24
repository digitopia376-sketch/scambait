#!/usr/bin/env python3
"""Scan GitHub for bounty issues, detect scam bait, publish an anonymized dataset.

Privacy: the dataset stores NO author logins, NO raw bodies, NO wallet
addresses. Only: fingerprint, matched pattern names, repo#issue refs,
amounts parsed as numbers.
"""
import datetime
import json
import os
import re
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scambait"))
from engine import analyze  # noqa: E402

API = "https://api.github.com"
QUERIES = [
    'label:bounty state:open',
    'label:"\U0001F48E Bounty" state:open',
    '"bounty" in:title state:open is:issue',
]


def gh(path, params=None):
    q = ""
    if params:
        q = "?" + "&".join(f"{k}={urllib.parse.quote(str(v))}" for k, v in params.items())
    req = urllib.request.Request(API + path + q)
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    req.add_header("User-Agent", "scambait-scanner")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def main():
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    clusters = {}
    seen = set()
    for q in QUERIES:
        try:
            data = gh("/search/issues", {"q": q, "sort": "created", "order": "desc", "per_page": 50})
        except Exception as e:  # noqa: BLE001
            print(f"query failed: {e}", file=sys.stderr)
            continue
        for item in data.get("items", []):
            if item["id"] in seen:
                continue
            seen.add(item["id"])
            body = item.get("body") or ""
            amounts = re.findall(r"\$\s?([0-9][0-9,.]*)", body)
            amount = None
            if amounts:
                try:
                    amount = float(amounts[0].replace(",", ""))
                except ValueError:
                    pass
            v = analyze(
                title=item.get("title", ""),
                body=body,
                amount=amount,
                author_association=item.get("author_association", ""),
            )
            if v["verdict"] == "clean":
                continue
            repo = item["repository_url"].split("/repos/")[-1]
            key = v["fingerprint"]
            c = clusters.setdefault(key, {
                "fingerprint": key,
                "patterns": sorted(set(v["patterns"])),
                "repos": [],
                "count": 0,
                "max_amount": None,
                "first_seen": now,
                "last_seen": now,
                "worst_verdict": "suspicious",
            })
            ref = f"{repo}#{item['number']}"
            if ref not in c["repos"] and len(c["repos"]) < 25:
                c["repos"].append(ref)
            c["count"] += 1
            c["last_seen"] = now
            if v["verdict"] == "scam":
                c["worst_verdict"] = "scam"
            if amount is not None and (c["max_amount"] is None or amount > c["max_amount"]):
                c["max_amount"] = amount

    top = sorted(clusters.values(), key=lambda c: (c["worst_verdict"] != "scam", c["count"]), reverse=True)[:20]
    os.makedirs("dataset", exist_ok=True)
    os.makedirs("docs", exist_ok=True)
    with open("dataset/detections.json", "w", encoding="utf-8") as f:
        json.dump({"updated": now, "tracked": len(clusters), "clusters": top}, f, indent=2, ensure_ascii=False)
    with open("docs/data.json", "w", encoding="utf-8") as f:
        json.dump({
            "updated": now,
            "tracked_clusters": len(clusters),
            "flagged_issues": sum(c["count"] for c in clusters.values()),
            "top": top[:5],
        }, f, indent=2, ensure_ascii=False)
    print(f"scanned {len(seen)} issues, flagged {sum(c['count'] for c in clusters.values())} in {len(clusters)} clusters")


if __name__ == "__main__":
    main()

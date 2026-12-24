#!/usr/bin/env python3
"""scambait check <issue-url> — instant scam verdict for any bounty issue.

Usage:  python cli.py https://github.com/owner/repo/issues/123
Optional: GITHUB_TOKEN env var raises API rate limits.
"""
import json
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scambait"))
from engine import analyze  # noqa: E402

API = "https://api.github.com"


def fetch_issue(url):
    m = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)/issues/(\d+)", url.strip())
    if not m:
        sys.exit("not a github issue url")
    owner, repo, num = m.groups()
    req = urllib.request.Request(f"{API}/repos/{owner}/{repo}/issues/{num}")
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    req.add_header("User-Agent", "scambait-cli")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    issue = fetch_issue(sys.argv[1])
    body = issue.get("body") or ""
    amounts = re.findall(r"\$\s?([0-9][0-9,.]*)", body)
    amount = None
    if amounts:
        try:
            amount = float(amounts[0].replace(",", ""))
        except ValueError:
            pass
    v = analyze(
        title=issue.get("title", ""),
        body=body,
        amount=amount,
        author_association=issue.get("author_association", ""),
    )
    print(json.dumps({"url": sys.argv[1], "title": issue.get("title"), **v}, indent=2, ensure_ascii=False))
    sys.exit(2 if v["verdict"] == "scam" else (1 if v["verdict"] == "suspicious" else 0))


if __name__ == "__main__":
    main()

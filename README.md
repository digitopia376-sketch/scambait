# scambait

**Open-source filter for fake GitHub bounties.** Pattern detection, multi-repo
clustering, a 2-second CLI verdict, a reusable GitHub Action, and a live
public counter of bait detected.

Live page: **https://digitopia376-sketch.github.io/scambait/**

## Why

Fake "bounties" flood GitHub: third parties post proposals like
*"we pay $500, no KYC, address shared privately"* across dozens of repos.
Developers waste hours, sometimes send money the wrong way, and maintainers
inherit the mess. scambait flags them before anyone bites — with evidence,
not vibes.

## Quickstart

```bash
git clone https://github.com/digitopia376-sketch/scambait
python cli.py https://github.com/owner/repo/issues/123
```

Exit codes: `0` clean · `1` suspicious · `2` scam. Set `GITHUB_TOKEN` to raise API rate limits.

## Use it in your own repo

```yaml
- uses: digitopia376-sketch/scambait@main
  with:
    url: ${{ github.event.issue.html_url }}
```

## How detection works

1. **Strong patterns** — phrasing observed in the wild ("delivery team",
   "no KYC", "address shared privately", "proposal first — no PR", …).
2. **Stacking signals** — high amount from a non-contributor or young account,
   cross-post templates (4+ issue links in one body), wallets in scam-phrased text.
3. **Clustering** — issue bodies are normalized and hashed; the same template
   reposted across N repos collapses into one cluster. That spread is itself
   the evidence.

Verdicts: `score >= 50` → scam · `>= 25` → suspicious · else clean.
Verdicts are **signals, not accusations** — always confirm payout terms with
the maintainer of the upstream repo.

## Dataset & privacy

`dataset/detections.json` is refreshed by GitHub Actions twice an hour.
It is anonymized **by design**: no author logins, no raw issue bodies, no
wallet addresses — only fingerprints, matched pattern names, `repo#issue`
references and parsed amounts.

## Limitations

- Heuristics, not truth: a clever scammer adapts; patterns ship with every PR.
- Search-API based: brand-new issues can take up to an hour to appear.
- Amounts are parsed from text; a scammer can omit them.

## Contributing

New scam pattern = one regex + one test case. Pull requests welcome.

## License

MIT — see [LICENSE](LICENSE).

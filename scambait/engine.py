"""scambait — bounty scam detection engine. Python stdlib only."""
from __future__ import annotations

import hashlib
import re

PATTERNS = [
    ("delivery-team", r"delivery\s+team"),
    ("no-kyc", r"no\s?-?\s?kyc"),
    ("private-address", r"(address|payout|payment)[^.]{0,80}(privately|in private|via dm|on dm|private message)"),
    ("proposal-first", r"proposal first\s*[—\u2013\-:]\s*no pr"),
    ("fixed-paid-after-merge", r"fixed\s+(paid|price|fee)[^.]{0,60}after\s+merge"),
    ("crypto-no-bank", r"(usdc|usdt|solana)[^.]{0,120}no\s?(kyc|bank|paypal)"),
    ("kyc-free-cash", r"no\s?(kyc|bank|paypal)[^.]{0,80}(required|needed|asked)"),
]

LINK_RX = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+/issues/\d+")
WALLET_RX = re.compile(r"\b0x[a-fA-F0-9]{40}\b")


def fingerprint(body: str) -> str:
    text = (body or "").lower()
    text = re.sub(r"https?://\S+", " ", text)
    text = re.sub(r"\b0x[a-fA-F0-9]{6,}\b", " ", text)
    text = re.sub(r"[\d]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return hashlib.sha256(text[:600].encode("utf-8", "ignore")).hexdigest()[:16]


def analyze(title: str = "", body: str = "", amount=None,
            author_association: str = "", account_age_days=None,
            extra_patterns=()) -> dict:
    text = f"{title or ''}\n{body or ''}"
    reasons = []
    score = 0

    patterns = list(PATTERNS)
    for p in extra_patterns:
        patterns.append(("custom", p))
    matched = []
    for name, rx in patterns:
        try:
            if re.search(rx, text, re.I):
                matched.append(name)
                if name != "custom":
                    score += 35
                    reasons.append(f"pattern: {name}")
        except re.error:
            continue

    links = LINK_RX.findall(body or "")
    if len(links) >= 4:
        score += 25
        reasons.append("cross-post template (4+ issue links in body)")

    try:
        amt = float(amount) if amount is not None else None
    except (TypeError, ValueError):
        amt = None
    if amt is not None and amt >= 1000 and str(author_association).upper() == "NONE":
        score += 20
        reasons.append("high amount from a non-contributor account")
    if amt is not None and amt >= 500 and account_age_days is not None and account_age_days < 90:
        score += 15
        reasons.append("high amount from a young account")
    if WALLET_RX.search(body or "") and matched:
        score += 10
        reasons.append("wallet address in a scam-phrased proposal")

    score = min(score, 100)
    verdict = "scam" if score >= 50 else ("suspicious" if score >= 25 else "clean")
    return {
        "score": score,
        "verdict": verdict,
        "patterns": matched,
        "reasons": reasons,
        "fingerprint": fingerprint(body),
        "amount": amt,
    }

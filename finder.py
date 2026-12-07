#!/usr/bin/env python3
"""Monitor public Windscribe promotions. Never collect or test account credentials."""
from __future__ import annotations

import hashlib
import html
import json
import re
import sys
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlparse

import feedparser
import requests
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parent
SOURCES_PATH = ROOT / "sources.json"
DATA_DIR = ROOT / "data"
OFFERS_PATH = DATA_DIR / "offers.json"
README_PATH = ROOT / "README.md"

HEADERS = {"User-Agent": "WindscribeProFinder/1.0 (public-offer-monitor)"}
KEYWORDS = (
    "windscribe", "windscribe pro", "free pro", "giveaway", "give away",
    "contest", "promo code", "voucher", "referral", "refer a friend",
    "free data", "free plan",
)
EXPIRED_MARKERS = (
    "promotion has ended", "offer has ended", "sale is over", "expired",
    "no longer available", "contest is over", "giveaway has ended",
)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
CREDENTIAL_RE = re.compile(
    r"(?i)\b(password|passwd|pass)\s*[:=]\s*\S+|"
    r"\b(username|login|email)\s*[:=]\s*\S+@\S+"
)
CODE_RE = re.compile(
    r"(?i)\\b(?:promo(?:tion)?|voucher|coupon)\\s+codes?\\s*"
    r"(?:[:：\\-–—]\\s*|👉\\s*)?([A-Z0-9][A-Z0-9_-]{3,24})\\b"
)
USE_CODE_RE = re.compile(
    r"(?i)\\buse\\s+(?:the\\s+)?(?:promo\\s+)?code\\s*[:：-]?\\s*"
    r"([A-Z0-9][A-Z0-9_-]{3,24})\\b"
)
EXPIRY_RE = re.compile(
    r"(?i)(?:expires?|valid\s+until|ends?\s+on|until)\s*[:：-]?\s*"
    r"(\d{4}-\d{1,2}-\d{1,2})"
)


def clean(value: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(value or "")).strip()


def contains_credentials(value: str) -> bool:
    # Skip a whole item if it appears to expose account credentials.
    return bool(CREDENTIAL_RE.search(value or ""))


def published_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return parsedate_to_datetime(value).date()
    except (TypeError, ValueError, OverflowError):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
        except ValueError:
            return None


def classify(title: str, url: str, text: str) -> list[str]:
    title_low = title.lower()
    url_low = url.lower()
    focus = (title + " " + url + " " + (text or "")[:1200]).lower()
    labels = []
    if any(x in focus for x in ("giveaway", "give away", "contest", "sweepstakes")):
        labels.append("pro_giveaway")
    if "referafriend" in url_low or "referral" in title_low or "refer a friend" in title_low:
        labels.append("referral_reward")
    if any(x in title_low for x in ("promo code", "promo codes", "voucher")) or "promo-codes" in url_low:
        labels.append("promo_code")
    if "use-for-free" in url_low or "free plan" in focus or "free vpn" in title_low:
        labels.append("free_plan")
    return labels or ["windscribe_related"]


def extract_codes(value: str) -> list[str]:
    found = []
    for pattern in (CODE_RE, USE_CODE_RE):
        for code in pattern.findall(value or ""):
            code = code.strip(" .,:;()[]{}")
            # Promo codes are normally uppercase; this avoids treating ordinary headings as codes.
            if 4 <= len(code) <= 25 and any(ch.isalpha() for ch in code) and code == code.upper():
                if code.lower() not in {"windscribe", "available", "expired", "codes", "code"} and code not in found:
                    found.append(code)
    return found[:10]


def expiry_date(value: str) -> date | None:
    match = EXPIRY_RE.search(value or "")
    if not match:
        return None
    try:
        return date.fromisoformat(match.group(1))
    except ValueError:
        return None


def status_for(value: str, expiry: date | None, published: str | None, source_kind: str) -> str:
    if expiry:
        return "active_until_date" if expiry >= date.today() else "expired_or_ended"
    pub_date = published_date(published)
    if pub_date and (date.today() - pub_date).days > 90:
        return "stale_needs_review"
    # Historical expired-sale wording on official overview pages is not enough to mark
    # every promotion on that page as expired. Only apply this heuristic to community posts.
    if source_kind == "community_rss":
        low = (value or "").lower()
        if any(x in low for x in ("giveaway has ended", "contest is over", "offer has ended")):
            return "expired_or_ended"
    return "needs_manual_verification"


def fetch_source(source: dict) -> list[dict]:
    url = source["url"]
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Only public HTTPS sources are allowed: {url}")

    if source.get("type") == "rss":
        feed = feedparser.parse(url, request_headers=HEADERS)
        results = []
        for entry in feed.entries[:40]:
            title = clean(entry.get("title", "Windscribe community post"))
            summary = clean(BeautifulSoup(entry.get("summary", ""), "html.parser").get_text(" "))
            combined = title + " " + summary
            if contains_credentials(combined):
                continue
            if not any(word in combined.lower() for word in KEYWORDS):
                continue
            results.append({
                "title": title,
                "text": summary,
                "url": entry.get("link", url),
                "published": entry.get("published"),
                "source_url": url,
                "trusted_source": bool(source.get("trusted")),
                "source_kind": "community_rss",
            })
        return results

    response = requests.get(url, headers=HEADERS, timeout=25)
    response.raise_for_status()
    soup = BeautifulSoup(response.text, "html.parser")
    for node in soup(["script", "style", "noscript", "svg"]):
        node.decompose()
    title = clean(soup.title.get_text(" ", strip=True) if soup.title else url)
    main = soup.find("main") or soup.find("article") or soup.body or soup
    body = "\\n".join(line.strip() for line in main.get_text("\\n", strip=True).splitlines() if line.strip())
    combined = title + " " + body
    if contains_credentials(combined):
        return []
    if not any(word in combined.lower() for word in KEYWORDS):
        return []
    return [{
        "title": title,
        "text": body,
        "url": response.url,
        "published": None,
        "source_url": url,
        "trusted_source": bool(source.get("trusted")),
        "source_kind": "official_page" if source.get("trusted") else "public_page",
    }]


def offer_from(item: dict, checked_at: str) -> dict:
    full_text = clean(item["title"] + " " + item["text"])
    safe_text = EMAIL_RE.sub("[email redacted]", full_text)
    expiry = expiry_date(full_text)
    identity = hashlib.sha256(
        (item["url"] + "|" + item["title"]).encode("utf-8")
    ).hexdigest()[:14]
    return {
        "id": identity,
        "title": item["title"][:180],
        "category": classify(item["title"], item["url"], item["text"]),
        "codes": extract_codes(item["text"]),
        "status": status_for(full_text, expiry, item.get("published"), item.get("source_kind", "")),
        "expiry_date": expiry.isoformat() if expiry else None,
        "published": item.get("published"),
        "source_kind": item.get("source_kind"),
        "trusted_source": item.get("trusted_source", False),
        "source_url": item.get("source_url"),
        "url": item["url"],
        "summary": safe_text[:420],
        "last_checked_utc": checked_at,
        "verification_note": (
            "منبع رسمی؛ شرایط و اعتبار پیشنهاد را در صفحه اصلی بررسی کن."
            if item.get("trusted_source")
            else "منبع عمومی/انجمنی؛ اصالت و اعتبار فعلی را دستی بررسی کن."
        ),
    }


def load_existing() -> dict:
    if not OFFERS_PATH.exists():
        return {}
    try:
        data = json.loads(OFFERS_PATH.read_text(encoding="utf-8"))
        return {x["id"]: x for x in data.get("offers", []) if "id" in x}
    except (OSError, json.JSONDecodeError):
        return {}


def write_results(offers: list[dict], checked_at: str, errors: list[str]) -> None:
    DATA_DIR.mkdir(exist_ok=True)
    payload = {
        "project": "Windscribe Pro Finder",
        "last_scan_utc": checked_at,
        "scope": "Public promotions and free-plan information only. No account credentials.",
        "offers": offers,
        "scan_errors": errors,
    }
    OFFERS_PATH.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    rows = []
    for item in sorted(offers, key=lambda x: (x["status"], x["title"].lower())):
        categories = ", ".join(item["category"])
        codes = ", ".join(item["codes"]) or "—"
        kind = "رسمی" if item["trusted_source"] else "عمومی/انجمنی"
        title = item["title"].replace("|", "/")
        rows.append(
            f"| [{title}]({item['url']}) | {categories} | "
            f"{item['status']} | {codes} | {kind} |"
        )
    table = "\n".join(rows) or "| هنوز پیشنهاد منطبقی پیدا نشده است | — | — | — | — |"
    error_text = "\n".join(f"- {e}" for e in errors) or "- بدون خطا"
    readme = f"""# Windscribe Pro Finder

پایش پیشنهادهای عمومی Windscribe؛ شامل Giveaway، مسابقه، کد تخفیف، Referral و طرح رایگان.

**آخرین اسکن UTC:** {checked_at}

> این ابزار اطلاعات ورود، ایمیل، رمز عبور، کوکی یا توکن حساب‌ها را جمع‌آوری و منتشر نمی‌کند. وارد حساب نمی‌شود، کد را Redeem نمی‌کند و فرمی ارسال نمی‌کند. پست‌های انجمن صرفاً سرنخ هستند.

## نتایج

| پیشنهاد / منبع | دسته‌بندی | وضعیت | کد عمومی | نوع منبع |
|---|---|---|---|---|
{table}

## معنی وضعیت‌ها
- active_until_date: تاریخ انقضای صریح و آینده پیدا شده؛ شرایط را در منبع تأیید کن.
- needs_manual_verification: مرتبط است اما فعال بودن پیشنهاد قطعی نیست.
- stale_needs_review: پست عمومی بیش از ۹۰ روز قدمت دارد.
- expired_or_ended: پیشنهاد پایان یافته یا تاریخ انقضایش گذشته است.

## منابع رسمی
- [طرح رایگان Windscribe](https://windscribe.com/features/use-for-free)
- [برنامه Referral](https://windscribe.com/referafriend)
- [کدهای تخفیف](https://windscribe.com/blog/windscribe-promo-codes/)
- [انجمن Windscribe](https://www.reddit.com/r/Windscribe/)

## خطاهای اسکن
{error_text}

## اجرا
python -m pip install -r requirements.txt
python finder.py

برای افزودن منابع عمومی HTTPS یا RSS، فایل sources.json را ویرایش کن.
"""
    README_PATH.write_text(readme, encoding="utf-8")


def main() -> int:
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    offers = load_existing()
    errors = []

    config = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    for source in config.get("sources", []):
        try:
            for item in fetch_source(source):
                offer = offer_from(item, checked_at)
                previous = offers.get(offer["id"], {})
                offer["first_seen_utc"] = previous.get("first_seen_utc", checked_at)
                offers[offer["id"]] = offer
            print("[OK] " + source.get("name", source["url"]))
        except Exception as exc:
            message = f"{source.get('name', source['url'])}: {type(exc).__name__}: {exc}"
            errors.append(message)
            print("[WARN] " + message, file=sys.stderr)

    result = list(offers.values())
    result.sort(key=lambda x: (x["category"][0], x["title"].lower()))
    write_results(result, checked_at, errors)
    print(f"Saved {len(result)} public offer records; {len(errors)} source errors.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

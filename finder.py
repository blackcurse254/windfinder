#!/usr/bin/env python3
"""Monitor public, legitimate premium-access offers across VPN providers; never log into accounts or test shared credentials."""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import sys
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import feedparser
import requests
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parent
SOURCES_PATH = ROOT / "sources.json"
DATA_DIR = ROOT / "data"
OFFERS_PATH = DATA_DIR / "offers.json"
HEALTH_PATH = DATA_DIR / "source_health.json"
ALERT_STATE_PATH = DATA_DIR / "alert_state.json"
README_PATH = ROOT / "README.md"

HEADERS = {"User-Agent": "MultiVPNPremiumFinder/7.0 (public-offer-monitor; no-login)"}
MAX_ITEMS_PER_SOURCE = 50
STALE_AFTER_DAYS = 90

KEYWORDS = (
    "windscribe", "windscribe pro", "free pro", "pro account", "pro subscription",
    "pro upgrade", "upgrade to pro", "free upgrade", "pro access", "pro membership",
    "pro trial", "free trial", "free month", "free year", "pro credit",
    "giveaway", "give away", "contest", "sweepstakes", "promo code", "voucher",
    "coupon", "referral", "refer a friend", "referral reward", "free data",
    "free plan", "lifetime pro", "win pro", "complimentary", "free subscription",
)
PROVIDER_ALIASES = {
    "Windscribe": ("windscribe",),
    "Proton VPN": ("proton vpn", "protonvpn"),
    "PrivadoVPN": ("privadovpn", "privado vpn"),
    "hide.me": ("hide.me", "hideme"),
    "TunnelBear": ("tunnelbear", "tunnel bear"),
    "NordVPN": ("nordvpn", "nord vpn"),
    "Surfshark": ("surfshark",),
    "CyberGhost": ("cyberghost", "cyberghost vpn"),
    "ExpressVPN": ("expressvpn", "express vpn"),
    "RobinGood VPN": ("robingood vpn", "robingoodvpn", "rgvpn"),
}
PROVIDER_PREMIUM_TERMS = {
    "Windscribe": ("windscribe pro", "lifetime pro", "pro voucher", "free pro", "pro account", "pro subscription", "pro upgrade", "upgrade to pro", "pro access", "pro membership", "pro credit", "premium windscribe", "pro for free", "get pro for free"),
    "Proton VPN": ("proton vpn plus", "proton plus", "proton unlimited", "vpn plus", "proton vpn premium"),
    "PrivadoVPN": ("privadovpn premium", "privado vpn premium", "privado premium", "premium plan", "premium subscription"),
    "hide.me": ("hide.me premium", "hideme premium", "premium plan", "premium subscription"),
    "TunnelBear": ("tunnelbear unlimited", "unlimited plan", "paid tunnelbear", "tunnelbear paid"),
    "NordVPN": ("nordvpn", "nordvpn prime", "nordvpn ultimate", "nordvpn complete", "nordvpn plus", "nordvpn premium", "prime plan", "ultimate max", "complete max", "premium plan"),
    "Surfshark": ("surfshark", "surfshark one", "surfshark starter", "surfshark one+", "surfshark premium", "premium plan"),
    "CyberGhost": ("cyberghost vpn", "cyberghost premium", "premium plan", "free trial", "free access"),
    "ExpressVPN": ("expressvpn", "express vpn", "premium plan", "free trial", "free access"),
    "RobinGood VPN": ("robingood vpn", "vpn service", "subscription", "premium plan"),
}
GENERIC_PREMIUM_TERMS = (
    "premium account", "premium subscription", "premium plan", "paid plan",
    "plus plan", "unlimited plan", "premium access", "premium membership",
)
FREE_ENTITLEMENT_TERMS = (
    "free premium", "premium for free", "get premium free", "free pro",
    "pro for free", "free upgrade", "upgrade for free", "free trial",
    "free month", "free year", "complimentary", "at no cost", "no cost",
    "$0", "free voucher", "free coupon", "free promo code", "voucher for free",
    "coupon for free", "promo code for free", "complimentary code", "giveaway", "give away",
    "contest", "sweepstakes", "win premium", "win pro", "free subscription",
    "free membership", "100% off", "100 percent off", "referral reward",
    "free access", "free gift", "gifted subscription", "free for 30 days",
    "30-day free trial", "30 day free trial", "one month free", "one year free",
    "for free", "free of charge", "as a gift", "months free", "month free",
    "meses gratis", "mes gratis", "gratis", "free months",
)

EXPIRED_MARKERS = (
    "giveaway has ended", "contest is over", "offer has ended",
    "promotion has ended", "entries are now closed", "giveaway is closed",
    "contest has ended", "winners have been announced",
)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
CREDENTIAL_RE = re.compile(
    r"(?i)\b(password|passwd|pass)\s*[:=]\s*\S+|"
    r"\b(username|user|login|email)\s*[:=]\s*\S+|"
    r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\s*[:|/]\s*\S+|"
    r"\b(?:windscribe|vpn)\b.{0,90}\b(?:password|passwd|username|login)\s*[:=]"
)
UNAUTHORIZED_ACCOUNT_RE = re.compile(
    r"(?i)\b(?:shared|leaked|stolen|cracked|dumped|borrowed)\s+"
    r"(?:windscribe\s+)?(?:pro\s+)?(?:accounts?|logins?|credentials?)\b|"
    r"\b(?:account sharing|shared login|shared credentials|credential dump|login details)\b"
)
CODE_PATTERNS = (
    re.compile(
        r"(?i)\b(?:promo(?:tion)?|voucher|coupon)\s+codes?\s*"
        r"(?:[:：\-–—]\s*|👉\s*)?([A-Z0-9][A-Z0-9_-]{3,24})\b"
    ),
    re.compile(
        r"(?i)\buse\s+(?:the\s+)?(?:promo\s+)?code\s*[:：-]?\s*"
        r"([A-Z0-9][A-Z0-9_-]{3,24})\b"
    ),
)
EXPIRY_RE = re.compile(
    r"(?i)(?:expires?|valid\s+until|ends?(?:\s+on)?|deadline(?:\s+is)?|until)"
    r"\s*[:：\-]?\s*"
    r"(\d{4}-\d{1,2}-\d{1,2}|[A-Z][a-z]+\s+\d{1,2},?\s+\d{4}|"
    r"\d{1,2}\s+[A-Z][a-z]+\s+\d{4})"
)
TRACKING_KEYS = {"fbclid", "gclid", "mc_cid", "mc_eid", "ref", "ref_src"}


def clean(value: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(value or "")).strip()


def contains_credentials(value: str) -> bool:
    """Reject exposed credentials and shared/leaked account offers."""
    text = value or ""
    return bool(CREDENTIAL_RE.search(text) or UNAUTHORIZED_ACCOUNT_RE.search(text))


def redact_personal_data(value: str) -> str:
    value = EMAIL_RE.sub("[email redacted]", value or "")
    value = re.sub(
        r"(?i)\b(password|passwd|pass)\s*[:=]\s*\S+",
        r"\1: [redacted]",
        value,
    )
    return value


def parse_published_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return parsedate_to_datetime(value).date()
    except (TypeError, ValueError, OverflowError):
        pass
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def parse_expiry_date(value: str) -> date | None:
    match = EXPIRY_RE.search(value or "")
    if not match:
        return None
    raw = match.group(1).strip()
    for fmt in (
        "%Y-%m-%d", "%B %d, %Y", "%B %d %Y",
        "%b %d, %Y", "%b %d %Y", "%d %B %Y", "%d %b %Y",
    ):
        try:
            return datetime.strptime(raw, fmt).date()
        except ValueError:
            continue
    return None


def normalize_url(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        return url.strip()
    query = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        low = key.lower()
        if low.startswith("utm_") or low in TRACKING_KEYS:
            continue
        query.append((key, value))
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, urlencode(query), ""))


def normalize_title(title: str) -> str:
    value = (title or "").lower()
    value = re.sub(r"\s*[|–—-]\s*(windscribe|youtube|reddit).*$", "", value)
    value = re.sub(r"https?://\S+", " ", value)
    value = re.sub(r"[^a-z0-9]+", " ", value)
    return " ".join(value.split())


def detect_provider(value: str, explicit: str | None = None) -> str:
    """Return a known VPN brand from source metadata or public post text."""
    if explicit and explicit not in {"multiple", "unknown", "Unknown VPN"}:
        return explicit
    low = (value or "").lower()
    for provider, aliases in PROVIDER_ALIASES.items():
        if any(alias in low for alias in aliases):
            return provider
    return explicit if explicit and explicit != "multiple" else "Unknown VPN"


def classify(title: str, url: str, text: str, provider: str | None = None) -> list[str]:
    title_low = title.lower()
    url_low = url.lower()
    focus = (title + " " + url + " " + (text or "")[:3000]).lower()
    provider_name = detect_provider(focus, provider)
    labels = []
    event_signal = any(
        word in focus for word in ("giveaway", "give away", "contest", "sweepstakes")
    )
    referral_signal = any(
        term in focus for term in (
            "referafriend", "refer a friend", "referral reward",
            "invite a friend", "invite friends", "friend referral",
        )
    )
    premium_terms = PROVIDER_PREMIUM_TERMS.get(provider_name, GENERIC_PREMIUM_TERMS)
    premium_signal = any(term in focus for term in premium_terms)
    if provider_name != "Unknown VPN":
        premium_signal = premium_signal or any(term in focus for term in GENERIC_PREMIUM_TERMS)

    free_access_signal = any(term in focus for term in FREE_ENTITLEMENT_TERMS)
    # "Free plan" alone is not a premium promotion. A premium entitlement
    # must be explicit, e.g. a trial, voucher, gift, contest, or free upgrade.

    if provider_name == "Windscribe":
        if event_signal and premium_signal:
            labels.append("pro_giveaway")
        if referral_signal:
            labels.append("referral_reward")
            if premium_signal:
                labels.append("pro_referral_reward")
        if premium_signal and free_access_signal:
            labels.append("free_pro_access")
        if "lifetime" in focus and "pro" in focus:
            labels.append("lifetime_pro")
    else:
        if event_signal and premium_signal:
            labels.append("premium_giveaway")
        if referral_signal and premium_signal and free_access_signal:
            labels.append("premium_referral_reward")
        if premium_signal and free_access_signal:
            labels.append("free_premium_access")

    if any(x in title_low for x in ("promo code", "promo codes", "voucher", "coupon")) or "promo-codes" in url_low:
        labels.append("promo_code")
    if "use-for-free" in url_low or "free plan" in title_low or "free vpn" in title_low:
        labels.append("free_plan")
    paid_signals = (
        "black friday", "cyber monday", "discount", "off our regular",
        "buy windscribe", "sale", "price", "$",
    )
    if "promo_code" in labels and any(signal in focus for signal in paid_signals):
        labels.append("paid_discount")
    return labels or (["windscribe_related"] if provider_name == "Windscribe" else ["vpn_related"])


def classify_offer_type(categories: list[str], role: str = "offer") -> str:
    if role in {"reference", "hub"}:
        if "referral_reward" in categories:
            return "referral_reference"
        if "lifetime_pro" in categories:
            return "lifetime_pro_reference"
        if "free_plan" in categories:
            return "free_plan_reference"
        return "reference"
    if "paid_discount" in categories:
        return "paid_discount_code"
    if "premium_referral_reward" in categories:
        return "free_premium_referral"
    if "premium_giveaway" in categories:
        return "free_premium_giveaway"
    if "free_premium_access" in categories:
        return "free_premium_opportunity"
    if "pro_referral_reward" in categories:
        return "free_pro_referral"
    if "pro_giveaway" in categories or "lifetime_pro" in categories:
        return "free_pro_giveaway"
    if "free_pro_access" in categories:
        return "free_pro_opportunity"
    if "referral_reward" in categories:
        return "referral_reward"
    if "free_plan" in categories:
        return "free_plan"
    return "reference_or_other"



def is_alert_candidate(offer: dict) -> bool:
    """Alert on credible public free-premium offers across supported VPN brands."""
    categories = set(offer.get("category") or [])
    eligible_types = {
        "free_pro_giveaway", "free_pro_opportunity", "free_pro_referral",
        "free_premium_giveaway", "free_premium_opportunity", "free_premium_referral",
    }
    eligible_categories = {
        "pro_giveaway", "lifetime_pro", "free_pro_access", "pro_referral_reward",
        "premium_giveaway", "free_premium_access", "premium_referral_reward",
    }
    return (
        offer.get("offer_type") in eligible_types
        and bool(categories & eligible_categories)
        and "paid_discount" not in categories
        and detect_provider(offer.get("title", ""), offer.get("provider")) != "Unknown VPN"
        and offer.get("role", "offer") not in {"reference", "hub"}
        and offer.get("status") in {"active_until_date", "needs_manual_verification"}
        and int(offer.get("source_trust_score", 0)) >= 70
    )


def alert_fingerprint(offer: dict) -> str:
    # Stable across repeated scans even when a feed updates its published timestamp.
    parts = (
        str(offer.get("id", "")),
        str(offer.get("url", "")),
    )
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def build_telegram_message(offer: dict) -> str:
    trust = int(offer.get("source_trust_score", 0))
    trust_label = source_trust_label(trust)
    status = (
        "تاریخ پایان مشخص شده؛ شرایط را در منبع بررسی کن"
        if offer.get("status") == "active_until_date"
        else "نیازمند بررسی دستی"
    )
    title = clean(offer.get("title", "Windscribe Lifetime Pro giveaway"))[:180]
    summary = clean(offer.get("summary", ""))[:650]
    source_names = ", ".join(offer.get("source_names") or [offer.get("source_name", "Public source")])
    offer_type = offer.get("offer_type", "free_pro_opportunity")
    type_labels = {
        "free_pro_giveaway": "مسابقه / Giveaway",
        "free_pro_opportunity": "پیشنهاد دسترسی رایگان Pro",
        "free_pro_referral": "پاداش Referral منتهی به Pro",
        "free_premium_giveaway": "مسابقه دسترسی رایگان Premium",
        "free_premium_opportunity": "پیشنهاد دسترسی رایگان Premium",
        "free_premium_referral": "پاداش Referral منتهی به Premium",
    }
    codes = ", ".join(offer.get("codes") or [])
    provider = offer.get("provider") or detect_provider(title)
    lines = [
        "🎉 VPN PREMIUM ACCESS OPPORTUNITY",
        f"سرویس: {provider if provider != 'Unknown VPN' else 'VPN provider'}",
        title,
        "",
        f"نوع فرصت: {type_labels.get(offer_type, 'پیشنهاد Premium')}",
        f"اعتبار منبع: {trust}/100 ({trust_label})",
        f"وضعیت: {status}",
        f"منبع: {source_names}",
    ]
    if codes:
        lines.append(f"کد عمومی پیدا شده: {codes}")
    if offer.get("published"):
        lines.append(f"تاریخ انتشار: {offer['published']}")
    if offer.get("expiry_date"):
        lines.append(f"تاریخ پایان: {offer['expiry_date']}")
    if offer.get("trial_durations"):
        lines.append("مدت دوره آزمایشی: " + "، ".join(offer["trial_durations"]))
    elif offer.get("trial_hours"):
        lines.append(f"مدت دوره آزمایشی: {offer['trial_hours']} ساعت")
    elif offer.get("trial_days"):
        lines.append(f"مدت دوره آزمایشی: {offer['trial_days']} روز")
    if offer.get("trial_payment_note"):
        lines.append("⚠️ " + offer["trial_payment_note"])
    elif offer.get("trial_requires_payment_method"):
        lines.append("⚠️ شروع دوره به کارت بانکی یا PayPal نیاز دارد.")
    if offer.get("trial_auto_renews"):
        lines.append("⚠️ پس از پایان دوره، اگر لغو نشود، اشتراک به‌صورت خودکار پولی می‌شود.")
    if summary:
        lines.extend(["", summary])
    lines.extend([
        "",
        "لینک مستقیم:",
        str(offer.get("url", "")),
        "",
        "این اعلان فقط یک فرصت عمومی را معرفی می‌کند؛ ورود به حساب دیگران، تست رمز عبور یا Redeem خودکار انجام نمی‌شود. شرایط و اعتبار را در منبع اصلی بررسی کن.",
    ])
    return "\n".join(lines)[:3900]


def load_alert_state() -> dict:
    try:
        state = json.loads(ALERT_STATE_PATH.read_text(encoding="utf-8"))
        if isinstance(state, dict) and isinstance(state.get("sent"), dict):
            # Migrate older fingerprints and collapse duplicate notifications
            # that differed only because an RSS published timestamp changed.
            normalized = {}
            for old_key, record in state["sent"].items():
                if isinstance(record, dict) and record.get("offer_id") and record.get("url"):
                    stable_key = hashlib.sha256(
                        (str(record["offer_id"]) + "|" + str(record["url"])).encode("utf-8")
                    ).hexdigest()
                    normalized[stable_key] = record
                else:
                    normalized[old_key] = record
            state["sent"] = normalized
            return state
    except (OSError, json.JSONDecodeError):
        pass
    return {"sent": {}}


def send_telegram_alerts(offers: list[dict], checked_at: str) -> int:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        print("[INFO] Telegram notifications skipped; configure TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID.")
        return 0

    state = load_alert_state()
    sent = state.setdefault("sent", {})
    sent_count = 0

    candidates = sorted(
        (offer for offer in offers if is_alert_candidate(offer)),
        key=lambda offer: (offer.get("published") or "", offer.get("title", "")),
    )
    for offer in candidates:
        fingerprint = alert_fingerprint(offer)
        if fingerprint in sent:
            continue
        try:
            response = requests.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={
                    "chat_id": chat_id,
                    "text": build_telegram_message(offer),
                    "link_preview_options": {"is_disabled": True},
                },
                timeout=20,
            )
            response.raise_for_status()
            payload = response.json()
            if not payload.get("ok"):
                raise RuntimeError("Telegram API returned ok=false")
            sent[fingerprint] = {
                "sent_at_utc": checked_at,
                "offer_id": offer.get("id"),
                "url": offer.get("url"),
            }
            sent_count += 1
            print("[ALERT] Telegram notification sent for: " + clean(offer.get("title", ""))[:120])
        except Exception as exc:
            # Never print the exception text: request URLs contain the bot token.
            print(f"[WARN] Telegram notification failed ({type(exc).__name__}).", file=sys.stderr)

    if sent_count:
        state["sent"] = dict(list(sent.items())[-500:])
        ALERT_STATE_PATH.parent.mkdir(exist_ok=True)
        ALERT_STATE_PATH.write_text(
            json.dumps(state, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    print(f"[INFO] Telegram alerts sent: {sent_count}")
    return sent_count


def extract_codes(value: str) -> list[str]:
    found = []
    for pattern in CODE_PATTERNS:
        for code in pattern.findall(value or ""):
            code = code.strip(" .,:;()[]{}")
            if (
                4 <= len(code) <= 25
                and any(ch.isalpha() for ch in code)
                and code == code.upper()
                and code.lower() not in {"windscribe", "available", "expired", "codes", "code"}
                and code not in found
            ):
                found.append(code)
    return found[:10]


def source_trust_label(score: int) -> str:
    if score >= 90:
        return "official"
    if score >= 80:
        return "high"
    if score >= 65:
        return "medium"
    return "low"


def status_for(
    value: str,
    expiry: date | None,
    published: str | None,
    source_kind: str,
    role: str = "offer",
) -> str:
    if role in {"reference", "hub"}:
        return "reference_only"
    if expiry:
        return "active_until_date" if expiry >= date.today() else "expired_or_ended"
    low = (value or "").lower()
    if source_kind in {
        "community_rss", "official_youtube", "x_api", "discord_api",
        "telegram_public_channel", "official_telegram_channel",
    } and any(
        marker in low for marker in EXPIRED_MARKERS
    ):
        return "expired_or_ended"
    pub_date = parse_published_date(published)
    if pub_date and (date.today() - pub_date).days > STALE_AFTER_DAYS:
        return "stale_needs_review"
    return "needs_manual_verification"


def dedupe_key(
    title: str,
    codes: list[str],
    categories: list[str],
    provider: str | None = None,
) -> str:
    provider_key = (provider or "unknown").lower().replace(" ", "_")
    if codes:
        # A code is unique within a provider; never merge identical codes across brands.
        return f"code:{provider_key}:" + ",".join(sorted(c.upper() for c in codes))
    normalized = normalize_title(title)
    return f"title:{provider_key}:{normalized}" if normalized else f"title:{provider_key}:unknown"


def stable_id(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:14]


def relevant_snippet(text: str, limit: int = 650) -> str:
    lines = [clean(line) for line in (text or "").splitlines()]
    lines = [line for line in lines if line]
    markers = KEYWORDS + ("expires", "valid until", "ends on", "deadline", "code:")
    selected = [line for line in lines if any(m in line.lower() for m in markers)]
    candidate = " | ".join(selected[:8]) if selected else " ".join(lines[:5])
    return redact_personal_data(candidate[:limit])


def is_relevant(source: dict, title: str, text: str) -> bool:
    custom = source.get("match_any") or KEYWORDS
    if source.get("match_title_only"):
        combined = (title or "").lower()
    else:
        combined = (title + " " + text).lower()
    required = source.get("match_all") or []
    return (
        all(str(word).lower() in combined for word in required)
        and any(str(word).lower() in combined for word in custom)
    )



def parse_discord_channel_ids(value: str) -> list[str]:
    """Parse only explicitly configured Discord guild channel IDs."""
    raw_ids = re.split(r"[,;\s]+", value or "")
    channel_ids = []
    for channel_id in raw_ids:
        channel_id = channel_id.strip()
        if not channel_id:
            continue
        if not channel_id.isdigit():
            raise ValueError("DISCORD_CHANNEL_IDS must contain numeric channel IDs separated by commas.")
        if channel_id not in channel_ids:
            channel_ids.append(channel_id)
    return channel_ids[:20]


def source_configuration_error(source: dict) -> str | None:
    source_type = source.get("type")
    if source_type == "x_api" and not os.environ.get("X_BEARER_TOKEN", "").strip():
        return "برای پایش X، Secret با نام X_BEARER_TOKEN تنظیم نشده است."
    if source_type == "discord_api":
        if not os.environ.get("DISCORD_BOT_TOKEN", "").strip():
            return "Secret با نام DISCORD_BOT_TOKEN تنظیم نشده است."
        if not os.environ.get("DISCORD_CHANNEL_IDS", "").strip():
            return "Secret با نام DISCORD_CHANNEL_IDS تنظیم نشده است."
    return None


def social_item(
    source: dict,
    title: str,
    text: str,
    url: str,
    published: str | None,
    source_url: str,
    source_name: str | None = None,
) -> dict | None:
    safe_title = redact_personal_data(clean(title))
    safe_text = redact_personal_data(clean(text))
    combined = safe_title + " " + safe_text
    if not combined.strip() or contains_credentials(combined):
        return None
    if not is_relevant(source, safe_title, safe_text):
        return None
    return {
        "title": safe_title[:180],
        "text": safe_text[:5000],
        "url": normalize_url(url),
        "published": published,
        "source_url": source_url,
        "source_name": source_name or source["name"],
        "source_kind": source.get("source_kind", source.get("type", "community_social")),
        "provider": source.get("provider", detect_provider(safe_title + " " + safe_text)),
        "role": source.get("role", "offer"),
        "trust_score": int(source.get("trust_score", 50)),
    }


def x_post_to_item(post: dict, users: dict[str, dict], source: dict) -> dict | None:
    post_text = clean(post.get("text", ""))
    post_id = str(post.get("id", "")).strip()
    if not post_id or not post_text:
        return None
    author = users.get(str(post.get("author_id", "")), {})
    username = str(author.get("username", "")).strip()
    post_url = (
        f"https://x.com/{username}/status/{post_id}"
        if username
        else f"https://x.com/i/web/status/{post_id}"
    )
    source_page = source.get("source_page", "https://x.com/search?q=Windscribe")
    return social_item(
        source=source,
        title=post_text[:180],
        text=post_text,
        url=post_url,
        published=post.get("created_at"),
        source_url=source_page,
        source_name=source.get("name", "X public search"),
    )


def discord_message_to_item(
    message: dict,
    channel: dict,
    source: dict,
) -> dict | None:
    # Only public guild text/announcement channels and public threads are supported.
    if not channel.get("guild_id") or int(channel.get("type", -1)) not in {0, 5, 10, 11}:
        return None
    message_id = str(message.get("id", "")).strip()
    channel_id = str(channel.get("id", message.get("channel_id", ""))).strip()
    if not message_id or not channel_id:
        return None

    text_parts = [clean(message.get("content", ""))]
    for embed in message.get("embeds", []) or []:
        if isinstance(embed, dict):
            text_parts.extend([clean(embed.get("title", "")), clean(embed.get("description", ""))])
    message_text = " ".join(part for part in text_parts if part)
    if not message_text:
        return None

    guild_id = str(channel["guild_id"])
    channel_name = clean(channel.get("name", "public-channel"))
    message_url = f"https://discord.com/channels/{guild_id}/{channel_id}/{message_id}"
    channel_url = f"https://discord.com/channels/{guild_id}/{channel_id}"
    return social_item(
        source=source,
        title=message_text[:180],
        text=message_text,
        url=message_url,
        published=message.get("timestamp"),
        source_url=channel_url,
        source_name=f"{source.get('name', 'Discord public channel')} · #{channel_name}",
    )


def fetch_x_posts(source: dict) -> list[dict]:
    token = os.environ.get("X_BEARER_TOKEN", "").strip()
    if not token:
        return []
    endpoint = source["url"]
    if urlsplit(endpoint).netloc not in {"api.x.com", "api.twitter.com"}:
        raise ValueError("X API source must use the official api.x.com or api.twitter.com host.")
    response = requests.get(
        endpoint,
        headers={**HEADERS, "Authorization": f"Bearer {token}"},
        params={
            "query": source["query"],
            "max_results": min(max(int(source.get("max_results", 50)), 10), 100),
            "tweet.fields": "created_at,author_id",
            "expansions": "author_id",
            "user.fields": "username,name",
        },
        timeout=25,
    )
    response.raise_for_status()
    payload = response.json()
    users = {
        str(user.get("id")): user
        for user in (payload.get("includes", {}).get("users", []) or [])
        if user.get("id")
    }
    results = []
    for post in (payload.get("data", []) or [])[:MAX_ITEMS_PER_SOURCE]:
        item = x_post_to_item(post, users, source)
        if item:
            results.append(item)
    return results


def fetch_discord_messages(source: dict) -> list[dict]:
    token = os.environ.get("DISCORD_BOT_TOKEN", "").strip()
    channel_ids = parse_discord_channel_ids(os.environ.get("DISCORD_CHANNEL_IDS", ""))
    if not token or not channel_ids:
        return []

    api_base = "https://discord.com/api/v10"
    headers = {**HEADERS, "Authorization": f"Bot {token}"}
    results = []
    for channel_id in channel_ids:
        channel_response = requests.get(
            f"{api_base}/channels/{channel_id}",
            headers=headers,
            timeout=20,
        )
        channel_response.raise_for_status()
        channel = channel_response.json()
        if not channel.get("guild_id") or int(channel.get("type", -1)) not in {0, 5, 10, 11}:
            print(f"[SKIP] Discord channel {channel_id} is not a public guild text channel.")
            continue

        response = requests.get(
            f"{api_base}/channels/{channel_id}/messages",
            headers=headers,
            params={"limit": 50},
            timeout=25,
        )
        response.raise_for_status()
        messages = response.json()
        if messages and all(not clean(message.get("content", "")) and not message.get("embeds") for message in messages):
            raise RuntimeError(
                "Discord returned message objects without readable content. Check Message Content Intent and channel permissions."
            )
        for message in messages[:MAX_ITEMS_PER_SOURCE]:
            item = discord_message_to_item(message, channel, source)
            if item:
                results.append(item)
    return results


TELEGRAM_CONFIG_RE = re.compile(
    r"(?i)\b(?:vless|vmess|trojan|ss|ssr|wireguard)://|"
    r"(?:^|\s)(?:server|port|secret|password)\s*[:=]"
)


def telegram_channel_username(url: str) -> str:
    """Accept only Telegram's public web-preview URL form."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc.lower() not in {"t.me", "www.t.me"}:
        raise ValueError("Telegram sources must use https://t.me/s/<public_channel>.")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) != 2 or parts[0].lower() != "s":
        raise ValueError("Telegram sources must use the public preview path /s/<channel>.")
    channel = parts[1]
    if not re.fullmatch(r"[A-Za-z0-9_]{5,32}", channel):
        raise ValueError("Invalid public Telegram channel username.")
    return channel


def telegram_public_items(source: dict, html_text: str, channel: str) -> list[dict]:
    """Parse only readable posts from a public t.me/s channel preview."""
    soup = BeautifulSoup(html_text or "", "html.parser")
    wrappers = soup.select(".tgme_widget_message_wrap")
    if not wrappers:
        wrappers = soup.select(".tgme_widget_message")

    results = []
    for wrapper in wrappers[-MAX_ITEMS_PER_SOURCE:]:
        message = wrapper.select_one(".tgme_widget_message") or wrapper
        text_node = message.select_one(".tgme_widget_message_text")
        if not text_node:
            continue

        post_text = clean(text_node.get_text(" ", strip=True))
        if not post_text or TELEGRAM_CONFIG_RE.search(post_text):
            continue

        external_links = []
        for anchor in text_node.select("a[href]"):
            href = str(anchor.get("href", "")).strip()
            link = urlsplit(href)
            if link.scheme in {"http", "https"} and link.netloc.lower() not in {"t.me", "www.t.me"}:
                normalized = normalize_url(href)
                if normalized not in external_links:
                    external_links.append(normalized)
        if external_links:
            post_text += " | links: " + " ".join(external_links[:5])

        post_key = str(message.get("data-post", "")).strip()
        date_link = message.select_one("a.tgme_widget_message_date[href]")
        post_url = (
            "https://t.me/" + post_key
            if re.fullmatch(r"[A-Za-z0-9_]+/\d+", post_key)
            else (date_link.get("href") if date_link else source["url"])
        )
        time_node = message.select_one("time[datetime]")
        published = time_node.get("datetime") if time_node else None

        item = social_item(
            source=source,
            title=post_text[:180],
            text=post_text,
            url=post_url,
            published=published,
            source_url=source["url"],
            source_name=f"{source['name']} · @{channel}",
        )
        if item:
            results.append(item)
    return results


def fetch_telegram_public(source: dict) -> list[dict]:
    """Fetch recent posts from a public Telegram HTML preview; no login or bot token."""
    channel = telegram_channel_username(source["url"])
    response = requests.get(source["url"], headers=HEADERS, timeout=25)
    response.raise_for_status()
    return telegram_public_items(source, response.text, channel)


def fetch_source(source: dict) -> list[dict]:
    url = source["url"]
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Only public HTTPS sources are allowed: {url}")

    source_type = source.get("type", "html")
    role = source.get("role", "offer")
    if source_type == "hub":
        # Public directory/invite only; no private messages are accessed.
        return []

    if source_type == "x_api":
        return fetch_x_posts(source)

    if source_type == "discord_api":
        return fetch_discord_messages(source)

    if source_type == "telegram_public":
        return fetch_telegram_public(source)

    if source_type == "rss":
        feed = feedparser.parse(url, request_headers=HEADERS)
        results = []
        for entry in feed.entries[:MAX_ITEMS_PER_SOURCE]:
            title = clean(entry.get("title", "Windscribe community post"))
            raw_summary = entry.get("summary", entry.get("description", ""))
            summary = clean(BeautifulSoup(raw_summary, "html.parser").get_text(" "))
            combined = title + " " + summary
            if contains_credentials(combined) or not is_relevant(source, title, summary):
                continue
            entry_url = normalize_url(entry.get("link", url))
            published = entry.get("published") or entry.get("updated")
            results.append({
                "title": title,
                "text": summary,
                "url": entry_url,
                "published": published,
                "source_url": url,
                "source_name": source["name"],
                "provider": source.get("provider", detect_provider(combined)),
                "source_kind": source.get("source_kind", "community_rss"),
                "provider": source.get("provider", detect_provider(combined)),
                "role": role,
                "trust_score": int(source.get("trust_score", 50)),
            })
        return results

    if source_type != "html":
        raise ValueError(f"Unsupported source type: {source_type}")

    response = requests.get(url, headers=HEADERS, timeout=25)
    response.raise_for_status()
    soup = BeautifulSoup(response.text, "html.parser")
    for node in soup(["script", "style", "noscript", "svg"]):
        node.decompose()
    title = clean(soup.title.get_text(" ", strip=True) if soup.title else url)
    main = soup.find("main") or soup.find("article") or soup.body or soup
    body = "\n".join(
        line.strip()
        for line in main.get_text("\n", strip=True).splitlines()
        if line.strip()
    )
    combined = title + " " + body
    if contains_credentials(combined) or not is_relevant(source, title, body):
        return []
    return [{
        "title": title,
        "text": body,
        "url": normalize_url(response.url),
        "published": None,
        "source_url": url,
        "source_name": source["name"],
        "provider": source.get("provider", detect_provider(combined)),
        "source_kind": source.get("source_kind", "official_page"),
        "provider": source.get("provider", detect_provider(combined)),
        "role": role,
        "trust_score": int(source.get("trust_score", 50)),
    }]


def parse_trial_days(value: str) -> int | None:
    """Extract a stated free-trial duration without guessing."""
    match = re.search(
        r"(?i)\b(?:(\d+)[ -]?day(?:s)?(?:\s+(?:free|vpn|android|ios|desktop|windows|macos|mobile))*\s+trial|free trial for (\d+) days|free\s+(\d+)[ -]?day(?:s)?(?:\s+(?:vpn|android|ios|desktop|windows|macos|mobile))?\s+trial)\b",
        value or "",
    )
    if not match:
        return None
    return int(next(group for group in match.groups() if group))


def parse_trial_hours(value: str) -> int | None:
    """Extract an explicitly stated trial duration in hours."""
    match = re.search(
        r"(?i)\b(\d+)[ -]?hours?\b.{0,35}\btrial\b|\btrial\b.{0,35}\b(\d+)[ -]?hours?\b",
        value or "",
    )
    if not match:
        return None
    return int(next(group for group in match.groups() if group))


def parse_trial_duration_summary(value: str) -> list[str]:
    """Extract durations only when the duration is directly tied to a trial phrase."""
    text = value or ""
    found: dict[tuple[str, str], str] = {}
    duration_pattern = re.compile(
        r"(?i)\b(?P<number>\d+)[ -]?(?P<unit>hours?|days?)\b"
        r"(?:\s+(?P<platform_before>desktop|windows|macos|android|ios|mobile))?"
        r"(?:\s+(?:free\s+)?trial)\b"
        r"(?:\s+(?:for|on)\s+(?P<platform_after>desktop|windows|macos|android|ios|mobile))?"
    )
    for match in duration_pattern.finditer(text):
        number = match.group("number")
        unit = "hours" if match.group("unit").lower().startswith("hour") else "days"
        platform = (match.group("platform_before") or match.group("platform_after") or "").lower()
        if not platform:
            prefix = text[max(0, match.start() - 100):match.start()]
            previous_platforms = list(re.finditer(
                r"(?i)\b(desktop|windows|macos|android|ios|mobile)\b",
                prefix,
            ))
            if previous_platforms:
                nearest = previous_platforms[-1]
                if re.search(r"(?i)\btrial\b", prefix[nearest.start():]):
                    platform = nearest.group(1).lower()
        key = (number, unit)
        label = f"{number} {unit}" + (f" ({platform})" if platform else "")
        previous = found.get(key)
        if previous is None or ("(" not in previous and platform):
            found[key] = label

    for match in re.finditer(r"(?i)\bfree trial for (\d+) days\b", text):
        key = (match.group(1), "days")
        found.setdefault(key, f"{match.group(1)} days")
    return list(found.values())[:6]


def trial_requirement_mentioned(value: str, terms: tuple[str, ...], radius: int = 220) -> bool:
    """Only attach billing warnings when the requirement appears near a trial statement."""
    text = value or ""
    for match in re.finditer(r"(?i)\btrial\b", text):
        context = text[max(0, match.start() - radius):min(len(text), match.end() + radius)]
        if any(term in context.lower() for term in terms):
            return True
    return False


def offer_from(item: dict, checked_at: str) -> dict:
    full_text = clean(item["title"] + " " + item["text"])
    safe_text = relevant_snippet(item["text"])
    full_text_low = full_text.lower()
    trial_days = parse_trial_days(full_text)
    trial_hours = parse_trial_hours(full_text)
    trial_durations = parse_trial_duration_summary(full_text)
    has_trial = (
        item.get("role", "offer") not in {"reference", "hub"}
        and (
            bool(trial_days or trial_hours or trial_durations)
            or "free trial" in full_text_low
            or "trial period" in full_text_low
        )
    )
    if not has_trial:
        trial_days = None
        trial_hours = None
        trial_durations = []
    provider = detect_provider(full_text, item.get("provider"))
    categories = classify(item["title"], item["url"], item["text"], provider)
    codes = extract_codes(item["text"])
    expiry = parse_expiry_date(full_text)
    trust = max(0, min(100, int(item.get("trust_score", 50))))
    key = dedupe_key(item["title"], codes, categories, provider)
    offer_type = classify_offer_type(categories, item.get("role", "offer"))
    source_url = item.get("source_url", item["url"])
    status = status_for(
        full_text, expiry, item.get("published"),
        item.get("source_kind", ""), item.get("role", "offer"),
    )
    return {
        "id": stable_id(key),
        "dedupe_key": key,
        "provider": provider,
        "providers": [provider],
        "title": item["title"][:180],
        "category": categories,
        "offer_type": offer_type,
        "codes": codes,
        "status": status,
        "expiry_date": expiry.isoformat() if expiry else None,
        "published": item.get("published"),
        "source_kind": item.get("source_kind"),
        "role": item.get("role", "offer"),
        "source_name": item.get("source_name"),
        "source_names": [item.get("source_name", "unknown")],
        "source_urls": [source_url],
        "source_trust_score": trust,
        "source_trust_label": source_trust_label(trust),
        "trusted_source": trust >= 90,
        "source_url": source_url,
        "url": item["url"],
        "summary": safe_text,
        "first_seen_utc": checked_at,
        "last_checked_utc": checked_at,
        "last_seen_utc": checked_at,
        "trial_days": trial_days,
        "trial_hours": trial_hours,
        "trial_durations": trial_durations,
        "trial_requires_payment_method": (
            has_trial
            and item.get("role", "offer") not in {"reference", "hub"}
            and trial_requirement_mentioned(
                full_text,
                ("payment method", "credit card", "paypal", "payment details", "card details"),
            )
        ),
        "trial_payment_note": (
            "روش پرداخت فقط برای دوره آزمایشی موبایل (Android/iOS) لازم است؛ نسخه دسکتاپ بدون کارت شروع می‌شود."
            if has_trial
            and any(term in full_text_low for term in (
                "payment method needed for mobile",
                "android and ios users require a payment method",
                "mobile users require a payment method",
            ))
            and any(term in full_text_low for term in (
                "windows and macos users don't need payment details",
                "windows and macos users do not need payment details",
                "desktop trial without using your card",
            ))
            else (
                "برای فعال‌سازی دوره آزمایشی، کارت بانکی یا PayPal لازم است."
                if has_trial
                and trial_requirement_mentioned(
                    full_text,
                    ("payment method", "credit card", "paypal", "payment details", "card details"),
                )
                else None
            )
        ),
        "trial_auto_renews": (
            has_trial
            and item.get("role", "offer") not in {"reference", "hub"}
            and trial_requirement_mentioned(
                full_text,
                (
                    "automatically renew", "auto-renew", "automatically charged",
                    "automatically charge", "will begin automatically",
                    "after the 7-day trial, you will be charged",
                    "after the trial, you will be charged",
                    "charged after the trial", "charged when the trial ends",
                    "charged on the last day", "billed at the end of the free trial",
                    "you will be billed", "subscription to continue",
                    "cancel before it ends", "cancel the trial before",
                    "avoid renewal", "auto-renewal",
                ),
            )
        ),
        "verification_note": (
            "منبع رسمی؛ شرایط، محدودیت‌ها و اعتبار پیشنهاد را در صفحه اصلی بررسی کن."
            if trust >= 90
            else "منبع انجمنی/عمومی؛ اصالت و اعتبار فعلی را دستی بررسی کن."
        ),
    }


def merge_offer(existing: dict, incoming: dict) -> dict:
    merged = dict(existing)
    for field in ("category", "codes", "source_names", "source_urls", "providers"):
        merged[field] = sorted(set((existing.get(field) or []) + (incoming.get(field) or [])))
    merged["provider"] = incoming.get("provider", existing.get("provider", "Unknown VPN"))
    merged["source_trust_score"] = max(
        int(existing.get("source_trust_score", 0)),
        int(incoming.get("source_trust_score", 0)),
    )
    merged["source_trust_label"] = source_trust_label(merged["source_trust_score"])
    merged["trusted_source"] = merged["source_trust_score"] >= 90
    merged["source_count"] = len(merged["source_urls"])
    same_offer_url = normalize_url(existing.get("url", "")) == normalize_url(incoming.get("url", ""))
    for field in ("trial_requires_payment_method", "trial_auto_renews"):
        merged[field] = (
            bool(incoming.get(field))
            if same_offer_url
            else bool(existing.get(field) or incoming.get(field))
        )
    merged["trial_days"] = (
        incoming.get("trial_days") if same_offer_url else
        (incoming.get("trial_days") or existing.get("trial_days"))
    )
    merged["trial_hours"] = (
        incoming.get("trial_hours") if same_offer_url else
        (incoming.get("trial_hours") or existing.get("trial_hours"))
    )
    merged["trial_payment_note"] = (
        incoming.get("trial_payment_note") if same_offer_url else
        (incoming.get("trial_payment_note") or existing.get("trial_payment_note"))
    )
    merged["trial_durations"] = (
        list(incoming.get("trial_durations") or [])
        if same_offer_url
        else list(dict.fromkeys(
            (existing.get("trial_durations") or []) + (incoming.get("trial_durations") or [])
        ))
    )
    merged["offer_type"] = incoming.get("offer_type", existing.get("offer_type", "reference_or_other"))

    # Prefer the highest-trust source for the primary title and link.
    if int(incoming.get("source_trust_score", 0)) > int(existing.get("source_trust_score", 0)):
        for field in ("title", "url", "source_url", "source_name", "source_kind", "summary", "verification_note"):
            merged[field] = incoming.get(field, merged.get(field))

    old_expiry = existing.get("expiry_date")
    new_expiry = incoming.get("expiry_date")
    if incoming.get("status") == "reference_only":
        merged["status"] = "reference_only"
        merged["expiry_date"] = None
    elif existing.get("status") == "reference_only":
        merged["status"] = incoming.get("status", "needs_manual_verification")
        merged["expiry_date"] = new_expiry or old_expiry
    elif old_expiry and new_expiry and old_expiry != new_expiry:
        merged["status"] = "needs_manual_verification"
        merged["expiry_date"] = None
        merged["verification_note"] = "منابع مختلف تاریخ‌های متفاوتی اعلام کرده‌اند؛ بررسی دستی لازم است."
    elif new_expiry:
        merged["expiry_date"] = new_expiry
        merged["status"] = incoming["status"]
    elif incoming.get("status") in {"expired_or_ended", "stale_needs_review"}:
        merged["status"] = incoming["status"]
    elif incoming.get("status") == "active_until_date":
        merged["status"] = incoming["status"]

    merged["published"] = incoming.get("published") or existing.get("published")
    merged["last_checked_utc"] = incoming.get("last_checked_utc", existing.get("last_checked_utc"))
    merged["last_seen_utc"] = incoming.get("last_checked_utc", existing.get("last_seen_utc"))
    merged["first_seen_utc"] = existing.get("first_seen_utc", incoming.get("first_seen_utc"))
    merged["source_count"] = len(merged["source_urls"])
    return merged


def load_existing() -> dict[str, dict]:
    if not OFFERS_PATH.exists():
        return {}
    try:
        payload = json.loads(OFFERS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    offers: dict[str, dict] = {}
    for old in payload.get("offers", []):
        title = old.get("title", "Unknown")
        codes = old.get("codes", [])
        provider = detect_provider(title + " " + old.get("summary", ""), old.get("provider"))
        old["provider"] = provider
        old["providers"] = list(dict.fromkeys((old.get("providers") or []) + [provider]))
        categories = classify(title, old.get("url", ""), old.get("summary", ""), provider)
        old["category"] = categories
        old["offer_type"] = classify_offer_type(categories, old.get("role", "offer"))
        key = dedupe_key(title, codes, categories, provider)
        old["dedupe_key"] = key
        old["id"] = stable_id(key)
        old.setdefault("source_urls", [old.get("source_url") or old.get("url", "")])
        old.setdefault("source_names", [old.get("source_name", "legacy")])
        old.setdefault("source_trust_score", 90 if old.get("trusted_source") else 50)
        old.setdefault("source_trust_label", source_trust_label(old["source_trust_score"]))
        old.setdefault("source_count", len(old["source_urls"]))
        old.setdefault("last_seen_utc", old.get("last_checked_utc"))
        if old["id"] in offers:
            offers[old["id"]] = merge_offer(offers[old["id"]], old)
        else:
            offers[old["id"]] = old
    return offers


def load_config() -> dict:
    return json.loads(SOURCES_PATH.read_text(encoding="utf-8"))


def write_outputs(
    offers: list[dict],
    checked_at: str,
    source_health: list[dict],
    errors: list[str],
    config: dict,
) -> None:
    DATA_DIR.mkdir(exist_ok=True)
    payload = {
        "project": "Multi-VPN Premium Finder",
        "version": "7.0",
        "last_scan_utc": checked_at,
        "scope": "Public legitimate free-premium opportunities across Windscribe, Proton VPN, PrivadoVPN, hide.me, TunnelBear, NordVPN, Surfshark, CyberGhost, ExpressVPN, and other clearly identified VPN services. No shared or leaked accounts, credentials, login tests, or redemptions.",
        "offers": offers,
        "scan_errors": errors,
    }
    OFFERS_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    HEALTH_PATH.write_text(
        json.dumps(
            {"last_scan_utc": checked_at, "sources": source_health},
            ensure_ascii=False,
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )

    rows = []
    visible_offers = [
        item for item in offers
        if item.get("last_seen_utc") == checked_at
        and item.get("status") not in {"stale_needs_review", "expired_or_ended", "reference_only"}
    ]
    for item in sorted(
        visible_offers,
        key=lambda x: (
            x.get("status") != "active_until_date",
            -int(x.get("source_trust_score", 0)),
            x.get("title", "").lower(),
        ),
    ):
        categories = ", ".join(item.get("category", []))
        offer_type = item.get("offer_type", "reference_or_other")
        codes = ", ".join(item.get("codes", [])) or "—"
        trust = f'{item.get("source_trust_score", 0)}/100'
        title = item.get("title", "Untitled").replace("|", "/")
        provider = item.get("provider", "Unknown VPN").replace("|", "/")
        rows.append(
            f"| {provider} | [{title}]({item.get('url', '#')}) | {offer_type} | {categories} | "
            f"{item.get('status', 'unknown')} | {codes} | {trust} | "
            f"{item.get('source_count', 1)} |"
        )
    table = "\n".join(rows) or "| — | در اسکن فعلی پیشنهاد قابل نمایش پیدا نشد | — | — | — | — | — | — |"
    free_pro_count = sum(
        x.get("offer_type") in {
            "free_pro_giveaway", "free_pro_opportunity", "free_pro_referral",
            "free_premium_giveaway", "free_premium_opportunity", "free_premium_referral",
        }
        for x in visible_offers
    )
    discount_count = sum(x.get("offer_type") == "paid_discount_code" for x in visible_offers)
    referral_count = sum("referral_reward" in x.get("category", []) and x.get("last_seen_utc") == checked_at for x in offers)
    archived_count = sum(
        x.get("last_seen_utc") != checked_at
        or x.get("status") in {"stale_needs_review", "expired_or_ended"}
        for x in offers
    )
    reference_count = sum(x.get("status") == "reference_only" for x in offers)

    health_rows = []
    for item in source_health:
        label = ("موفق" if item["status"] in {"ok", "link_only"} else "نیازمند تنظیم" if item["status"] == "not_configured" else "خطا")
        health_rows.append(
            f"| {item['name']} | {item['trust_score']}/100 | {label} | {item['items_found']} |"
        )
    health_table = "\n".join(health_rows) or "| منبعی ثبت نشده | — | — | — |"

    hub_rows = []
    for hub in config.get("community_hubs", []):
        hub_rows.append(f"| [{hub['name']}]({hub['url']}) | {hub.get('note', '')} |")
    for channel in config.get("sources", []):
        if channel.get("type") == "telegram_public":
            username = telegram_channel_username(channel["url"])
            note = f"{channel['name']} · اعتبار {channel.get('trust_score', 0)}/100"
            hub_rows.append(f"| [@{username}]({channel['url']}) | {note} |")
    hub_table = "\n".join(hub_rows) or "| — | — |"

    error_text = "\n".join(f"- {e}" for e in errors) or "- بدون خطا"
    readme = f"""# Multi-VPN Premium Finder 7.0

پایش چندمنبعی فرصت‌های عمومی و مجاز دسترسی رایگان به طرح‌های Premium در Windscribe، Proton VPN، PrivadoVPN، hide.me، TunnelBear، NordVPN، Surfshark، CyberGhost و ExpressVPN؛ شامل Giveaway، Voucher، کد ارتقای رایگان، Trial و پاداش Referral. حساب‌های اشتراکی/لو رفته و اطلاعات ورود جمع‌آوری یا آزمایش نمی‌شوند.

**آخرین اسکن UTC:** {checked_at}

> این ابزار اطلاعات ورود، رمز عبور، کوکی یا توکن حساب‌ها را جمع‌آوری یا منتشر نمی‌کند. وارد حساب نمی‌شود، کد را Redeem نمی‌کند و هیچ فرمی ارسال نمی‌کند. فقط صفحات عمومی HTTPS، فیدهای RSS، پیش‌نمایش عمومی کانال‌های Telegram و انجمن‌های عمومی را می‌خواند. X فقط لینک دستی است و هیچ API پولی فراخوانی نمی‌شود؛ Discord نیز بدون دسترسی مجاز ربات، فقط لینک مراجعه دستی است.

## پیشنهادها

| سرویس | پیشنهاد / منبع | نوع فرصت | دسته‌بندی | وضعیت | کد عمومی | اعتبار منبع | تعداد منابع |
|---|---|---|---|---|---|---:|---:|
{table}

## خلاصه پایگاه داده
- فرصت‌های عمومی دسترسی رایگان Pro/Premium در اسکن اخیر: {free_pro_count}
- صفحات رسمی توضیح‌دهنده Referral: {referral_count}
- کدهای تخفیف پولی در اسکن اخیر: {discount_count}
- موارد قدیمی/منقضی یا دیده‌نشده در آرشیو: {archived_count}
- صفحات مرجع رسمی: {reference_count}

## معنی وضعیت‌ها
- active_until_date: تاریخ انقضای صریح و آینده در منبع پیدا شده؛ شرایط را در صفحه منبع تأیید کن.
- needs_manual_verification: مرتبط است اما فعال بودن پیشنهاد قطعی نیست.
- stale_needs_review: پست بیش از {STALE_AFTER_DAYS} روز قدمت دارد.
- expired_or_ended: منبع می‌گوید پیشنهاد پایان یافته یا تاریخ انقضایش گذشته است.
- reference_only: صفحه راهنما یا مرجع دائمی است، نه یک جایزه فعال.

## امتیاز اعتبار منبع
- 90 تا 100: وب‌سایت یا کانال رسمی ارائه‌دهنده VPN.
- 80 تا 89: صفحه معرفی یا جامعه‌ای که به منبع رسمی متصل است.
- 65 تا 79: انجمن عمومی مرتبط؛ محتوا باید دستی راستی‌آزمایی شود.
- کمتر از 65: منبع کم‌اعتبار و صرفاً سرنخ.

امتیاز اعتبار، اعتبار ناشر را نشان می‌دهد؛ فعال بودن جایزه را تضمین نمی‌کند.

## وضعیت منابع

| منبع | اعتبار | وضعیت | موارد پیدا شده |
|---|---:|---|---:|
{health_table}

## انجمن‌ها و کانال‌های عمومی

| کانال | توضیح |
|---|---|
{hub_table}

## خطاهای اسکن
{error_text}

## اتصال‌ها و اعلان‌ها
### Telegram
دو Secret با نام‌های TELEGRAM_BOT_TOKEN و TELEGRAM_CHAT_ID لازم است. اعلان‌ها برای هر فرصت عمومی دسترسی رایگان به Pro/Premium در ارائه‌دهندگان پشتیبانی‌شده (Giveaway، Voucher، Trial، Referral یا ارتقای رایگان) با اعتبار منبع حداقل 70 و وضعیت غیرمنقضی ارسال می‌شوند. اطلاعات ورود و حساب‌های اشتراکی حذف می‌شوند و هیچ ورود یا Redeem خودکاری انجام نمی‌شود. وضعیت اعلان‌های ارسال‌شده در data/alert_state.json نگهداری می‌شود.

### X (بدون هزینه)
برای جلوگیری از هرگونه هزینه API، جست‌وجوی خودکار X غیرفعال است. لینک حساب رسمی Windscribe و جست‌وجوی عمومی X در فهرست منابع باقی می‌ماند تا در صورت نیاز دستی بررسی شود. هیچ Bearer Token یا اعتبار X لازم نیست و پروژه هیچ درخواست API به X ارسال نمی‌کند.

### Discord (بدون اتصال ربات)
لینک عمومی سرور Discord فقط برای مراجعه دستی نگه داشته شده است. چون دسترسی مدیریتی برای افزودن Bot به سرور Windscribe نداریم، هیچ پیام Discord به‌صورت خودکار خوانده نمی‌شود. پروژه برای Discord هیچ توکن یا Secret لازم ندارد و تلاش نمی‌کند به کانال‌های خصوصی یا پیام‌های کاربران دسترسی پیدا کند.

### ارائه‌دهندگان پشتیبانی‌شده
- Windscribe
- Proton VPN
- PrivadoVPN
- hide.me
- TunnelBear
- NordVPN
- Surfshark
- CyberGhost
- ExpressVPN
- RobinGood VPN

### منابع عمومی
- جست‌وجوی عمومی Reddit و انجمن‌های VPN
- Google News RSS برای خبرها و مسابقات عمومی مرتبط
- صفحات رسمی طرح‌ها و شرایط هر ارائه‌دهنده
- پیش‌نمایش عمومی کانال‌های Telegram در t.me/s (بدون ورود یا Bot Token)
- کانال‌های عمومی YouTube و شبکه‌های اجتماعی (در صورت دسترسی مجاز)

نتایج اجتماعی صرفاً سرنخ هستند؛ لینک اصلی، تاریخ و شرایط هر پیشنهاد باید پیش از استفاده دستی بررسی شود. هیچ پرداختی برای X یا Discord لازم نیست.

## اجرای محلی
1. نصب وابستگی‌ها: python -m pip install -r requirements.txt
2. اجرای آزمون‌ها: python -m unittest discover -s tests -v
3. اجرای اسکن: python finder.py
4. برای اعلان محلی، متغیرهای محیطی TELEGRAM_BOT_TOKEN و TELEGRAM_CHAT_ID را تنظیم کن.

## منابع رسمی شروع
- [طرح رایگان Windscribe](https://windscribe.com/features/use-for-free)
- [طرح‌ها و امکانات Proton VPN](https://protonvpn.com/support/proton-vpn-plans)
- [طرح رایگان PrivadoVPN](https://www.privadovpn.com/pricing/)
- [تفاوت طرح رایگان و Premium در hide.me](https://hide.me/en/help/what-is-the-difference-between-free-and-paid-account/)
- [تفاوت حساب رایگان و پولی TunnelBear](https://help.tunnelbear.com/hc/en-us/articles/360059027431-What-is-the-difference-between-a-free-and-paid-TunnelBear-account)
- [برنامه Referral](https://windscribe.com/referafriend)
- [راهنمای Lifetime Pro و مسابقات](https://windscribe.com/knowledge-base/articles/do-you-offer-lifetime-accounts)
- [راهنمای تبلیغات و تخفیف‌ها](https://windscribe.com/knowledge-base/articles/does-windscribe-have-any-promotions)
- [کدهای تخفیف](https://windscribe.com/blog/windscribe-promo-codes/)
- [دوره آزمایشی رسمی CyberGhost](https://www.cyberghostvpn.com/vpn-free-trial)
- [ضمانت بازگشت وجه CyberGhost](https://www.cyberghostvpn.com/features/money-back-guarantee)
- [امکانات و دوره آزمایشی ExpressVPN](https://www.expressvpn.com/features)
- [ضمانت بازگشت وجه ExpressVPN](https://www.expressvpn.com/features/money-back-guarantee)

برای افزودن منابع عمومی HTTPS یا RSS، فایل sources.json را ویرایش کن. برای Telegram فقط از URL عمومی https://t.me/s/<channel> استفاده کن؛ صفحات ورود، کانال‌های خصوصی، تنظیمات Proxy/VLESS و منابع حاوی اطلاعات حساب را اضافه نکن.
"""
    README_PATH.write_text(readme, encoding="utf-8")


def main() -> int:
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    offers = load_existing()
    errors: list[str] = []
    source_health: list[dict] = []
    config = load_config()

    for source in config.get("sources", []):
        health = {
            "name": source["name"],
            "url": source["url"],
            "trust_score": int(source.get("trust_score", 50)),
            "status": "pending",
            "items_found": 0,
            "last_checked_utc": checked_at,
            "error": None,
        }
        missing_config = source_configuration_error(source)
        if missing_config:
            health["status"] = "not_configured"
            health["error"] = missing_config
            source_health.append(health)
            print("[SKIP] " + source["name"] + ": " + missing_config)
            continue

        try:
            items = fetch_source(source)
            health["items_found"] = len(items)
            health["status"] = "link_only" if source.get("type") == "hub" else "ok"
            for item in items:
                incoming = offer_from(item, checked_at)
                offer_id = incoming["id"]
                if offer_id in offers:
                    offers[offer_id] = merge_offer(offers[offer_id], incoming)
                else:
                    incoming["source_count"] = len(incoming["source_urls"])
                    offers[offer_id] = incoming
            print("[OK] " + source["name"])
        except Exception as exc:
            message = f"{source.get('name', source['url'])}: {type(exc).__name__}: {exc}"
            errors.append(message)
            health["status"] = "error"
            health["error"] = message
            print("[WARN] " + message, file=sys.stderr)
        source_health.append(health)

    result = list(offers.values())
    result.sort(key=lambda x: (x.get("category", [""])[0], x.get("title", "").lower()))
    write_outputs(result, checked_at, source_health, errors, config)
    alerts_sent = send_telegram_alerts(result, checked_at)
    print(f"[INFO] Telegram alert count: {alerts_sent}")
    print(
        f"Saved {len(result)} deduplicated public records; "
        f"{sum(x['status'] == 'error' for x in source_health)} source errors."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

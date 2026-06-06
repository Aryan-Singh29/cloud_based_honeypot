"""
BankSecure — Shared Utils  ★ v5
Common helpers used across both APIs.
"""

import urllib.request
import json as _json
from datetime import datetime, timezone


def now():
    return datetime.now(timezone.utc)


def normalize_timestamp(dt):
    if isinstance(dt, datetime) and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def to_utc_iso(dt):
    dt = normalize_timestamp(dt)
    if not isinstance(dt, datetime):
        return None
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def geoip(ip: str) -> str:
    try:
        if ip in ("127.0.0.1", "::1") or ip.startswith(("192.168.", "10.", "172.")):
            return "Local"
        with urllib.request.urlopen(
            f"http://ip-api.com/json/{ip}?fields=country,city", timeout=2
        ) as r:
            d       = _json.loads(r.read())
            city    = d.get("city", "")
            country = d.get("country", "Unknown")
            return f"{city}, {country}" if city else country
    except:
        return "Unknown"


def parse_platform(ua: str) -> str:
    ua_l = ua.lower()
    if "windows" in ua_l:  return "Windows"
    if "macintosh" in ua_l or "mac os" in ua_l: return "macOS"
    if "linux" in ua_l:    return "Linux"
    if "android" in ua_l:  return "Android"
    if "iphone" in ua_l or "ipad" in ua_l: return "iOS"
    return "Unknown"


def parse_browser(ua: str) -> str:
    ua_l = ua.lower()
    if "edg/"    in ua_l: return "Edge"
    if "chrome/" in ua_l: return "Chrome"
    if "firefox/" in ua_l: return "Firefox"
    if "safari/" in ua_l: return "Safari"
    if "curl"    in ua_l: return "curl"
    if "python"  in ua_l: return "Python"
    if "wget"    in ua_l: return "wget"
    return ua.split("/")[0][:20] if ua else "Unknown"

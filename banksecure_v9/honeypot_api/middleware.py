

import time
import random
import hashlib
import threading
from collections import defaultdict
from flask import request, g
from shared.config import (
    RATE_MAX_REQUESTS, RATE_WINDOW_SECONDS, FINGERPRINT_WINDOW_H,
)
from shared.db import atk_sessions, attempts, session_events
from shared.utils import now, parse_platform, parse_browser
from shared.risk_engine import make_fingerprint
from honeypot_api.decoy_backend import build_decoy_response
from datetime import timedelta

_fp_rate   = defaultdict(list)
_rate_lock = threading.Lock()


def _log_shadow_interception(ip: str, fp: str, session_id: str, path: str, req):
    """
    ★ FIX: Log every attempt that middleware intercepts for a SHADOW session.
    These never reach the login route, so without this they are completely
    invisible to the admin. The admin needs to see ALL attacker activity,
    especially post-SHADOW persistence behaviour.
    """
    try:
        d        = req.get_json(silent=True) or {}
        username = d.get("username", "")
        password = d.get("password", "")
        ua       = req.headers.get("User-Agent", "")
        lang     = req.headers.get("Accept-Language", "")

        from shared.classifiers import classify
        pattern = classify(username, password) if (username or password) else "shadow_probe"

        # Update session last_seen so ThreatOps shows recent activity
        atk_sessions.update_one(
            {"session_id": session_id},
            {"$set": {"last_seen": now()},
             "$inc": {"shadow_hit_count": 1}}
        )

        attempts.insert_one({
            "ip":                  ip,
            "username":            username,
            "password":            hashlib.sha256(password.encode()).hexdigest(),
            "password_raw_length": len(password),
            "user_agent":          ua,
            "accept_language":     lang,
            "platform":            parse_platform(ua),
            "browser":             parse_browser(ua),
            "pattern":             pattern,
            "attempt_no":          -1,          # -1 signals "shadow intercept"
            "timestamp":           now(),
            "country":             "Unknown",   # no geo lookup in middleware
            "session_id":          session_id or "unknown",
            "risk_score":          100,
            "session_tag":         "SHADOW",
            "action_taken":        "Decoy Served",
            "session_triggered":   False,       # block already triggered earlier
            "is_high_rate":        False,
            "fingerprint":         fp[:16],
            "intercepted_by":      "middleware",  # ★ distinguishes from route logs
        })

        session_events.insert_one({
            "session_id": session_id or "unknown",
            "fingerprint": fp[:16],
            "event":       "shadow_continued_attempt",
            "detail":      f"Post-SHADOW attempt intercepted by middleware — pattern: {pattern} — path: {path}",
            "timestamp":   now(),
            "in_decoy_mode": True,
            "risk_at_event": 100,
        })
    except Exception as exc:
        print(f"[MIDDLEWARE] Failed to log shadow interception: {exc}")

# Routes NEVER intercepted by SHADOW gate
SHADOW_EXEMPT_PREFIXES = (
    "/api/admin/",
    "/api/threat-intel/",
    "/api/honeypot/stats",
    "/api/honeypot/attempts",
    "/api/honeypot/hits",
    "/api/honeypot/decoy/",   # decoy routes must reach their handlers
    "/api/health",
)

# Routes where SHADOW decoy IS applied
SHADOW_TARGET_PREFIXES = (
    "/api/honeypot/login",
    "/api/honeypot/scan",
)


def get_ip() -> str:
    x = request.headers.get("X-Forwarded-For", "")
    return x.split(",")[0].strip() if x else request.remote_addr


def check_session_rate(fp: str) -> bool:
    epoch_now = time.time()
    with _rate_lock:
        ts = [t for t in _fp_rate[fp] if epoch_now - t < RATE_WINDOW_SECONDS]
        _fp_rate[fp] = ts
        is_fast = len(ts) >= RATE_MAX_REQUESTS
        _fp_rate[fp].append(epoch_now)
    return is_fast


def get_attacker_session_tag(fp: str) -> tuple:
    """
    ★ FIX: Look for ANY session with this fingerprint in the window,
    regardless of active flag. This is critical for SHADOW sessions:
    when SHADOW triggers, active is set to False — but the attacker
    is still the same person. We must keep them in the shadow world
    on every subsequent request, not let them start a fresh session.
    """
    window = now() - timedelta(hours=FINGERPRINT_WINDOW_H)
    # First try: active session (LEGIT / MONITORED / THROTTLED)
    sess = atk_sessions.find_one({
        "fingerprint": fp,
        "active":      True,
        "last_seen":   {"$gte": window},
    })
    if sess:
        return sess.get("session_tag", "LEGIT"), sess.get("session_id")
    # Second try: inactive SHADOW session — keep them trapped
    shadow_sess = atk_sessions.find_one({
        "fingerprint":  fp,
        "session_tag":  "SHADOW",
        "last_seen":    {"$gte": window},
    })
    if shadow_sess:
        return "SHADOW", shadow_sess.get("session_id")
    return "LEGIT", None


def is_shadow_exempt(path: str) -> bool:
    return path.startswith(SHADOW_EXEMPT_PREFIXES)


def is_shadow_target(path: str) -> bool:
    return path.startswith(SHADOW_TARGET_PREFIXES)


def register_middleware(app):

    @app.before_request
    def session_gate():
        path = request.path
        ua   = request.headers.get("User-Agent", "")
        lang = request.headers.get("Accept-Language", "")

        g.ip           = get_ip()
        g.fp           = make_fingerprint(ua, lang)
        g.is_high_rate = False
        g.session_tag  = "LEGIT"
        g.session_id   = None

        # Exempt admin / ThreatOps / decoy / health routes
        if is_shadow_exempt(path):
            return

        # Rate check + session lookup
        g.is_high_rate             = check_session_rate(g.fp)
        g.session_tag, g.session_id = get_attacker_session_tag(g.fp)

        # SHADOW — intercept attacker login/scan routes only
        if g.session_tag == "SHADOW" and is_shadow_target(path):
            # ★ FIX: Log every SHADOW-intercepted attempt so admin sees
            # ALL attacks, not just the 3 that built up to SHADOW.
            # Without this, attack #4, #5, #6... are invisible in ThreatOps.
            _log_shadow_interception(g.ip, g.fp, g.session_id, path, request)
            resp = build_decoy_response(
                g.session_id or "unknown", path, request
            )
            if isinstance(resp, tuple):
                return resp[0], resp[1]
            return resp

        # THROTTLED — jitter delay
        if g.session_tag == "THROTTLED":
            time.sleep(random.uniform(1.5, 4.0))

    @app.after_request
    def log_response(response):
        tag = getattr(g, "session_tag", "LEGIT")
        sid = getattr(g, "session_id", None)
        if tag in ("MONITORED", "THROTTLED", "SHADOW") and sid and is_shadow_target(request.path):
            try:
                from shared.db import session_events
                session_events.find_one_and_update(
                    {"session_id": sid, "event": "login_attempt"},
                    {"$set": {"response_code": response.status_code}},
                    sort=[("timestamp", -1)]
                )
            except:
                pass
        return response
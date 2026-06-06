"""
BankSecure — Honeypot API  (Python 3.12)  

   SESSION TAGS: Every attacker session now carries one of four tags:
      LEGIT / MONITORED / THROTTLED / SHADOW
    The tag drives all response logic — not just risk score thresholds.

   MIDDLEWARE-FIRST ARCHITECTURE:
      before_request gate reads the session tag and:
        SHADOW    → intercepts request, returns decoy response (never hits route)
        THROTTLED → injects jitter delay (1.5–4s) before route runs
        MONITORED → route runs normally, extra telemetry collected
        LEGIT     → route runs normally, minimal logging

   DECOY BACKEND (decoy_backend.py):
      SHADOW sessions receive convincing fake responses:
        fake login tokens, fake dashboards, fake transfers, fake user exports.
      All data is deterministically seeded from session_id — consistent per attacker.
      Zero real backend calls for SHADOW sessions.

   FINGERPRINT FIX:
      v4 included username in fingerprint — attackers could bypass tracking
      by cycling usernames. v5 uses UA + accept-language only.

   ESCALATION GUARDS:
      Escalation to THROTTLED requires hit_count >= 2.
      Escalation to SHADOW requires hit_count >= 3 AND pattern diversity >= 2.
      A single SQL injection from a first-time visitor cannot trigger SHADOW.

   CONFIDENCE-WEIGHTED SCORING:
      Each trigger is multiplied by its confidence factor.
      dictionary_attack (conf=0.45) contributes less than sql_injection (conf=0.95).

   RISK DECAY:
      Background thread decays scores every 30 minutes.
      SHADOW sessions never decay automatically — admin releases them.

   SOFT LOCK (replaces terminate_user_sessions_by_username):
      v4 killed real user sessions when an attacker targeted their account.
      v5 sets a require_reauth flag only — existing sessions stay alive.

   MODULAR STRUCTURE:
      shared/config.py       — all config/thresholds
      shared/db.py           — MongoClient + collection references
      shared/risk_engine.py  — scoring, decay, session processor
      shared/classifiers.py  — regex patterns + classify()
      shared/utils.py        — helpers
      honeypot_api/middleware.py     — before_request session gate
      honeypot_api/decoy_backend.py  — fake data generator
      honeypot_api/routes/           — route blueprints

RISK SCORE WEIGHTS (confidence-adjusted):
  sql_injection        +47  (50 × 0.95)
  xss_attempt          +36  (40 × 0.90)
  honeypot_access      +25  (30 × 0.85)
  session_hijacking    +24  (30 × 0.80)
  endpoint_scanning    +13  (20 × 0.65)
  credential_stuffing  +10  (20 × 0.50)
  high_request_rate    +12  (20 × 0.60)
  suspicious_ua        +7   (10 × 0.70)
  dictionary_attack    +4   (10 × 0.45)
  brute_force          +5   (10 × 0.55)

SESSION TAG THRESHOLDS:
  risk >= 80  → SHADOW    (full decoy, no real backend)
  risk >= 60  → THROTTLED (jitter delay, partial honeypot)
  risk >= 40  → MONITORED (silent logging, no friction)
  risk >= 20  → MONITORED (soft watch)
  risk  < 20  → LEGIT

ENDPOINTS:
  GET  /api/health
  POST /api/honeypot/login
  POST /api/honeypot/scan
  GET  /api/honeypot/attempts
  GET  /api/honeypot/stats
  POST /api/admin/login
  POST /api/admin/logout
  GET  /api/admin/dashboard
  GET  /api/admin/customers
  GET  /api/admin/customer/<id>
  GET  /api/admin/transactions
  GET  /api/admin/attack-log
  GET  /api/threat-intel/blocked-sessions
  POST /api/threat-intel/unblock-session
  POST /api/threat-intel/whitelist-session
  POST /api/threat-intel/extend-block
  POST /api/threat-intel/release-shadow       ★ NEW — admin releases SHADOW session
  GET  /api/threat-intel/attacker-sessions
  GET  /api/threat-intel/honeypot-hits
  GET  /api/threat-intel/ml-results
  GET  /api/threat-intel/session/<session_id>
  GET  /api/threat-intel/analytics
  GET  /api/threat-intel/risk-history/<session_id>  ★ NEW — score evolution
"""

import os
import hashlib
import secrets
import random
import string
import smtplib
import threading
import time
import importlib.util
from email.mime.multipart import MIMEMultipart
from email.mime.text      import MIMEText
from flask       import Flask, request, jsonify, g
from flask_cors  import CORS
from bson        import ObjectId
from datetime    import datetime, timedelta, timezone
from functools   import wraps

# ── Optional Twilio ────────────────────────────────────────────────────────────
if importlib.util.find_spec("twilio") is not None:
    TwilioClient     = importlib.import_module("twilio.rest").Client
    TWILIO_AVAILABLE = True
else:
    TWILIO_AVAILABLE = False

# ── Shared modules ─────────────────────────────────────────────────────────────
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shared.config     import (
    ADMIN_USERNAME, ADMIN_PASSWORD, RATE_MAX_REQUESTS, RATE_WINDOW_SECONDS,
    FINGERPRINT_WINDOW_H, SESSION_BLOCK_RISK, SESSION_THROTTLE_RISK,
    RISK_WEIGHTS, HONEYPOT_ENDPOINTS, FAKE_ERRORS,
)
from shared.db         import (
    attempts, atk_sessions, honeypot_hits, session_events,
    admin_sessions, admin_users, blocked_sessions, db_off,
)
from shared.utils      import (
    now, to_utc_iso, geoip, parse_platform, parse_browser, normalize_timestamp,
)
from shared.classifiers import classify, SUSPICIOUS_UA_PATTERNS
from shared.risk_engine import (
    process_attacker_session, log_event, make_fingerprint,
    action_from_risk, status_from_risk, tag_from_risk, start_decay_thread,
)
from honeypot_api.middleware    import register_middleware, get_ip, check_session_rate
from honeypot_api.decoy_backend import build_decoy_response

# ── OTP config (for admin reauth when soft-locked) ─────────────────────────────
from dotenv import load_dotenv
load_dotenv()

TWILIO_SID     = os.environ.get("TWILIO_ACCOUNT_SID",   "")
TWILIO_TOKEN   = os.environ.get("TWILIO_AUTH_TOKEN",    "")
TWILIO_WA_FROM = os.environ.get("TWILIO_WHATSAPP_FROM", "whatsapp:+14155238886")
SMTP_EMAIL     = os.environ.get("SMTP_EMAIL",           "")
SMTP_PASSWORD  = os.environ.get("SMTP_PASSWORD",        "")
SMTP_HOST      = os.environ.get("SMTP_HOST",            "smtp.gmail.com")
SMTP_PORT      = int(os.environ.get("SMTP_PORT",        587))

# ── Flask app ──────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app, origins="*")

# Register middleware (before_request + after_request session gate)
register_middleware(app)

# Start risk decay background thread
start_decay_thread()


# ── Admin OTP helpers (for soft-locked admin reauth) ──────────────────────────

def _send_admin_otp_whatsapp(to_phone: str, name: str, otp: str) -> bool:
    if not TWILIO_AVAILABLE or not TWILIO_SID or not TWILIO_TOKEN:
        return False
    try:
        TwilioClient(TWILIO_SID, TWILIO_TOKEN).messages.create(
            from_=TWILIO_WA_FROM,
            to=f"whatsapp:{to_phone}",
            body=(
                f"🛡️ *ThreatOps — Reauth OTP*\n\n"
                f"Hi {name},\n\n"
                f"Unusual activity was detected targeting your ThreatOps account.\n"
                f"Your one-time verification code is:\n\n"
                f"*{otp}*\n\n"
                f"Valid for 10 minutes. Do not share this code with anyone.\n\n"
                f"_If you did not attempt to login, please notify your security team immediately._"
            )
        )
        print(f"[ADMIN OTP / WHATSAPP] ✓ Sent to {to_phone}")
        return True
    except Exception as e:
        err = str(e)
        print(f"[ADMIN OTP / WHATSAPP ERROR] ✗ {err}")
        if "63007" in err or "not opted in" in err.lower():
            print("[ADMIN OTP] FIX: Admin must send 'join <word>' to +14155238886 on WhatsApp first.")
        elif "21408" in err or "region" in err.lower():
            print("[ADMIN OTP] FIX: Enable India (IN) geographic permissions in Twilio console.")
        print("[ADMIN OTP] Falling back to SMTP email...")
        return False


def _send_admin_otp_email(to_email: str, name: str, otp: str) -> bool:
    if not SMTP_EMAIL or not SMTP_PASSWORD:
        print(f"\n{'='*56}")
        print(f"  ★ ADMIN OTP — DEV MODE (no SMTP configured) ★")
        print(f"  Admin : {name}")
        print(f"  Email : {to_email}")
        print(f"  OTP   : {otp}  ← enter this in the browser")
        print(f"{'='*56}\n")
        return True

    html = f"""<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#0d1117;font-family:Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0">
<tr><td align="center" style="padding:40px 20px;">
<table width="520" cellpadding="0" cellspacing="0"
       style="border-radius:16px;overflow:hidden;box-shadow:0 4px 24px rgba(0,0,0,.4);">
  <tr>
    <td style="background:linear-gradient(135deg,#7c3aed,#dc2626);padding:32px 40px;">
      <div style="font-size:24px;font-weight:700;color:#fff;">&#128737; ThreatOps — Reauth Required</div>
      <div style="font-size:13px;color:rgba(255,255,255,.7);margin-top:4px;">
        Unusual activity targeted your admin account
      </div>
    </td>
  </tr>
  <tr>
    <td style="background:#161b22;padding:36px 40px;">
      <p style="color:#c9d1d9;font-size:16px;margin:0 0 6px;">
        Hi <strong style="color:#fff;">{name}</strong>,
      </p>
      <p style="color:#8b949e;font-size:14px;margin:0 0 28px;line-height:1.6;">
        An attacker targeted your ThreatOps admin account username on the honeypot portal.<br>
        Please verify your identity with the OTP below.<br>
        Valid for <strong style="color:#f59e0b;">10 minutes</strong>.
      </p>
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="background:#0d1117;border:1px solid #30363d;
                     border-radius:12px;padding:28px;text-align:center;">
            <div style="font-size:11px;color:#8b949e;letter-spacing:3px;
                        text-transform:uppercase;margin-bottom:14px;">
              Admin Reauth OTP
            </div>
            <div style="font-size:48px;font-weight:800;letter-spacing:14px;
                        color:#a855f7;font-family:'Courier New',monospace;">
              {otp}
            </div>
          </td>
        </tr>
      </table>
      <p style="color:#8b949e;font-size:13px;margin:28px 0 0;line-height:1.6;">
        &#9888;&#65039; <strong style="color:#f87171;">Did not request this?</strong><br>
        Notify your security team immediately.
      </p>
    </td>
  </tr>
</table>
</td></tr>
</table>
</body></html>"""

    print(f"[ADMIN OTP] Attempting SMTP → {SMTP_HOST}:{SMTP_PORT}")
    print(f"[ADMIN OTP] Sender: {SMTP_EMAIL}  →  Recipient: {to_email}")

    # Strip spaces — Gmail App Passwords are sometimes copied with spaces
    smtp_password_clean = SMTP_PASSWORD.replace(" ", "")
    if smtp_password_clean != SMTP_PASSWORD:
        print("[ADMIN OTP] ⚠ Stripped spaces from SMTP_PASSWORD")

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"ThreatOps Reauth OTP: {otp}"
        msg["From"]    = f"ThreatOps Security <{SMTP_EMAIL}>"
        msg["To"]      = to_email
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as sv:
            sv.ehlo()
            sv.starttls()
            sv.ehlo()
            sv.login(SMTP_EMAIL, smtp_password_clean)
            sv.sendmail(SMTP_EMAIL, to_email, msg.as_string())

        print(f"[ADMIN OTP] ✓ OTP email sent to {to_email}")
        return True

    except smtplib.SMTPAuthenticationError:
        print(f"[ADMIN OTP] ✗ SMTP auth failed — check SMTP_EMAIL and SMTP_PASSWORD in honeypot_api/.env")
    except smtplib.SMTPException as e:
        print(f"[ADMIN OTP] ✗ SMTP error: {e}")
    except Exception as e:
        print(f"[ADMIN OTP] ✗ Unexpected error: {type(e).__name__}: {e}")

    # Terminal fallback — always works
    print(f"\n{'='*56}")
    print(f"  ADMIN OTP — SMTP FAILED (terminal fallback)")
    print(f"  Admin : {name}  ({to_email})")
    print(f"  OTP   : {otp}  ← enter this in the browser")
    print(f"{'='*56}\n")
    return False


def _generate_and_send_admin_otp(admin_id: str, to_email: str, name: str, to_phone: str = "") -> tuple:
    """Generate + store admin OTP, deliver via WhatsApp → email → terminal."""
    import bcrypt as _bcrypt
    otp_plain = "".join(random.choices(string.digits, k=6))
    otp_hash  = _bcrypt.hashpw(otp_plain.encode(), _bcrypt.gensalt()).decode()

    # Invalidate previous pending OTP for this admin (clear fields directly)
    admin_users.update_one(
        {"_id": ObjectId(admin_id)},
        {"$unset": {"pending_otp_hash": "", "pending_otp_expires": "", "pending_otp_used": ""}}
    )
    admin_users.update_one(
        {"_id": ObjectId(admin_id)},
        {"$set": {
            "pending_otp_hash":    otp_hash,
            "pending_otp_expires": now() + timedelta(minutes=10),
            "pending_otp_used":    False,
        }}
    )

    # Always deliver via SMTP email (or terminal in dev mode if SMTP not configured).
    # Twilio/WhatsApp is intentionally skipped — email is the standard OTP channel.
    _send_admin_otp_email(to_email, name, otp_plain)
    return True, otp_plain


def _verify_admin_otp(admin_id: str, otp_input: str) -> tuple:
    import bcrypt as _bcrypt
    admin = admin_users.find_one({"_id": ObjectId(admin_id)})
    if not admin:
        return False, "Admin not found."
    otp_hash    = admin.get("pending_otp_hash", "")
    otp_expires = admin.get("pending_otp_expires")
    otp_used    = admin.get("pending_otp_used", True)

    if not otp_hash or otp_used:
        return False, "OTP not found or already used. Request a new one."
    if otp_expires:
        exp = otp_expires
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if now() > exp:
            return False, "OTP expired. Request a new one."
    if not _bcrypt.checkpw(otp_input.strip().encode(), otp_hash.encode()):
        return False, "Incorrect OTP. Please try again."

    admin_users.update_one({"_id": ObjectId(admin_id)}, {"$set": {"pending_otp_used": True}})
    return True, ""


# ── Admin auth decorator ───────────────────────────────────────────────────────

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"error": "Admin token required"}), 401
        sess = admin_sessions.find_one({"token": token, "active": True})
        if not sess:
            return jsonify({"error": "Invalid or expired admin session. Please login again."}), 401
        expires_at = normalize_timestamp(sess.get("expires_at"))
        if expires_at and expires_at < now():
            admin_sessions.update_one({"_id": sess["_id"]}, {"$set": {"active": False}})
            return jsonify({"error": "Admin session expired. Please login again."}), 401
        return f(*args, **kwargs)
    return wrapper


# ══════════════════════════════════════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/health")
def health():
    return jsonify({
        "status":               "ok",
        "service":              "honeypot + threatops",
        "version":              "v5",
        "admin_user":           ADMIN_USERNAME,
        "ip_blocking":          "disabled",
        "session_tags":         ["LEGIT", "MONITORED", "THROTTLED", "SHADOW"],
        "session_protection":   "enabled",
        "risk_decay":           "enabled (30min interval)",
        "fingerprint_fix":      "UA+lang only (no username)",
        "escalation_guards":    "enabled",
        "confidence_scoring":   "enabled",
        "decoy_backend":        "enabled",
        "session_block_risk":   SESSION_BLOCK_RISK,
        "rate_max":             RATE_MAX_REQUESTS,
        "rate_window_s":        RATE_WINDOW_SECONDS,
        "time":                 now().isoformat()
    })


# ── Test reset endpoint (dev/testing only) ─────────────────────────────────────
@app.route("/api/honeypot/reset-test", methods=["POST"])
@admin_required
def reset_test():
    """
    ★ TESTING ONLY — clears all attacker sessions so each test run
    starts from a clean slate. Prevents stale SHADOW sessions from
    prior runs causing unexpected early redirects.

    Usage from browser console on honeypot_site:
      fetch('http://localhost:5001/api/honeypot/reset-test', {method:'POST'})
        .then(r=>r.json()).then(console.log)
    """
    if os.environ.get("ENABLE_RESET_ENDPOINT", "").lower() != "true":
        return jsonify({"error": "Not found"}), 404

    r1 = atk_sessions.delete_many({})
    r2 = attempts.delete_many({})
    r3 = session_events.delete_many({})
    r4 = blocked_sessions.delete_many({})
    r5 = honeypot_hits.delete_many({})
    print(f"[RESET] sessions={r1.deleted_count} attempts={r2.deleted_count} "
          f"events={r3.deleted_count} blocks={r4.deleted_count} hp_hits={r5.deleted_count}")
    return jsonify({
        "message":          "Test data cleared. Fresh start ready.",
        "sessions_deleted": r1.deleted_count,
        "attempts_deleted": r2.deleted_count,
        "events_deleted":   r3.deleted_count,
        "blocks_deleted":   r4.deleted_count,
        "hp_hits_deleted":  r5.deleted_count,
    })


# ── Honeypot login endpoint ────────────────────────────────────────────────────

@app.route("/api/honeypot/login", methods=["POST"])
def honeypot_login():
    """
    ★ v5: SHADOW sessions are already intercepted by middleware before reaching here.
    This route only runs for LEGIT / MONITORED / THROTTLED sessions.
    """
    ip          = g.ip
    fp          = g.fp
    is_high_rate = g.is_high_rate
    d           = request.json or {}
    username    = d.get("username", "")
    password    = d.get("password", "")
    device_fp   = d.get("device_fp", "")   # ★ v8: canvas device fingerprint
    ua          = request.headers.get("User-Agent", "")
    accept_lang = request.headers.get("Accept-Language", "")

    path = request.headers.get("X-Original-Path", request.path)
    is_endpoint_scan = any(path.startswith(ep) for ep in HONEYPOT_ENDPOINTS)

    pattern = classify(username, password)

    # GeoIP — fire-and-forget, update attempt after
    country = ["Unknown"]
    def geo(): country[0] = geoip(ip)
    t = threading.Thread(target=geo, daemon=True); t.start(); t.join(timeout=2)

    # Session intelligence engine
    sess_result = process_attacker_session(
        ip, username, ua, accept_lang, pattern,
        password, is_high_rate, is_endpoint_scan, path=path,
        device_fp=device_fp
    )

    # Attempt count for stats (no blocking logic)
    today      = now().replace(hour=0, minute=0, second=0, microsecond=0)
    attempt_no = attempts.count_documents({"ip": ip, "timestamp": {"$gte": today}}) + 1

    # Store attempt log
    attempts.insert_one({
        "ip":                  ip,
        "username":            username,
        "password":            hashlib.sha256(password.encode()).hexdigest(),
        "password_raw_length": len(password),
        "user_agent":          ua,
        "accept_language":     accept_lang,
        "platform":            parse_platform(ua),
        "browser":             parse_browser(ua),
        "pattern":             pattern,
        "attempt_no":          attempt_no,
        "timestamp":           now(),
        "country":             country[0],
        "session_id":          sess_result["session_id"],
        "risk_score":          sess_result["risk_score"],
        "session_tag":         sess_result["session_tag"],   # ★ v5
        "action_taken":        sess_result["action"],
        "session_triggered":   sess_result["session_triggered"],
        "is_high_rate":        is_high_rate,
        "fingerprint":         fp[:16],   # ★ v5: store prefix for dashboard
    })

    # Fire ML analysis every 10 attempts - non-blocking
    total = attempts.count_documents({})
    if total % 10 == 0:
        def _run_ml():
            try:
                import importlib, sys, os
                sys.path.insert(0, os.path.dirname(__file__))
                import ml_analyser
                importlib.reload(ml_analyser)
                ml_analyser.run()
            except Exception as e:
                print(f"[ML Background] Error: {e}")
        threading.Thread(target=_run_ml, daemon=True).start()
        print(f"[ML] Background analysis triggered at attempt #{total}")

    # Session just crossed SHADOW threshold on this request
    if sess_result["session_triggered"]:
        # Return fake success instead of hard 401 — attacker thinks they won
        # ★ FIX: include session_tag so frontend JS knows to redirect to fake world
        return jsonify({
            "error":       random.choice(FAKE_ERRORS),
            "session_tag": "SHADOW",
        }), 401

    # THROTTLED: already delayed by middleware, optionally return 429 sometimes
    if sess_result["session_tag"] == "THROTTLED" and random.random() < 0.3:
        # ★ FIX: include session_tag so frontend can react to throttling
        return jsonify({
            "error":       "Too many requests. Please wait and try again.",
            "session_tag": "THROTTLED",
        }), 429

    # Keep the tag and risk score visible to the trap UI and ThreatOps.
    return jsonify({
        "error":        random.choice(FAKE_ERRORS),
        "session_tag":  sess_result["session_tag"],
        "risk_score":   sess_result["risk_score"],
    }), 401


# ── Honeypot scan trap ─────────────────────────────────────────────────────────

@app.route("/api/honeypot/scan", methods=["GET", "POST"])
def honeypot_scan():
    ip          = g.ip
    endpoint    = request.args.get("endpoint", request.path)
    ua          = request.headers.get("User-Agent", "")
    accept_lang = request.headers.get("Accept-Language", "")
    fp          = make_fingerprint(ua, accept_lang)

    honeypot_hits.insert_one({
        "ip":        ip,
        "endpoint":  endpoint,
        "ua":        ua,
        "platform":  parse_platform(ua),
        "timestamp": now(),
        "fp":        fp,
    })

    window  = now() - timedelta(hours=FINGERPRINT_WINDOW_H)
    session = atk_sessions.find_one({
        "fingerprint": fp, "active": True, "last_seen": {"$gte": window}
    })
    if session:
        honeypot_score = int(RISK_WEIGHTS["honeypot_access"] * 0.85)
        new_risk = min(100, session.get("risk_score", 0) + honeypot_score)
        new_tag  = tag_from_risk(new_risk)
        atk_sessions.update_one(
            {"_id": session["_id"]},
            {"$set": {
                "risk_score":  new_risk,
                "last_seen":   now(),
                "session_tag": new_tag,
                "action":      action_from_risk(new_risk),
                "status":      status_from_risk(new_risk),
            },
            "$push": {
                "risk_history": {
                    "score":     new_risk,
                    "delta":     honeypot_score,
                    "trigger":   "honeypot_access",
                    "timestamp": now().isoformat()
                },
                "risk_triggers": {
                    "trigger":    "honeypot_access",
                    "score":      honeypot_score,
                    "confidence": 0.85
                }
            }}
        )
        log_event(session["session_id"], fp, "honeypot_endpoint_access",
                  f"Scanned: {endpoint} — IP: {ip} — risk now {new_risk}",
                  risk_at_event=new_risk, path=endpoint,
                  in_decoy=(new_tag == "SHADOW"))

    print(f"[HONEYPOT TRAP] {endpoint} hit by {ip}")
    return jsonify({"error": "Forbidden"}), 403


# ── Public honeypot stats ──────────────────────────────────────────────────────

@app.route("/api/honeypot/attempts")
def get_attempts():
    limit = int(request.args.get("limit", 50))
    docs  = list(attempts.find({}, {"_id": 0}).sort("timestamp", -1).limit(limit))
    for d in docs: d["timestamp"] = to_utc_iso(d["timestamp"])
    return jsonify(docs)


@app.route("/api/honeypot/stats")
def get_stats():
    total      = attempts.count_documents({})
    today      = now().replace(hour=0, minute=0, second=0, microsecond=0)
    t_count    = attempts.count_documents({"timestamp": {"$gte": today}})
    sess_blocks = blocked_sessions.count_documents({"active": True})
    hp_hits    = honeypot_hits.count_documents({})

    # ★ v5: tag-based counts. Count ALL sessions (regardless of active flag) so
    # SHADOW sessions (set active=False when they trigger) are still counted correctly.
    shadow_count    = atk_sessions.count_documents({"session_tag": "SHADOW"})
    throttled_count = atk_sessions.count_documents({"session_tag": "THROTTLED"})
    monitored_count = atk_sessions.count_documents({"session_tag": "MONITORED"})

    patterns = {p: attempts.count_documents({"pattern": p}) for p in
                ["brute_force", "credential_stuffing", "dictionary_attack",
                 "sql_injection", "session_hijacking", "xss_attempt"]}

    top_ips = list(attempts.aggregate([
        {"$group": {"_id": "$ip", "count": {"$sum": 1}}},
        {"$sort":  {"count": -1, "_id": 1}},
        {"$limit": 10}
    ]))
    for t in top_ips: t["ip"] = t.pop("_id")

    return jsonify({
        "total_attempts":   total,
        "today_attempts":   t_count,
        "blocked_sessions": sess_blocks,
        "honeypot_hits":    hp_hits,
        "session_tags": {
            "shadow":    shadow_count,
            "throttled": throttled_count,
            "monitored": monitored_count,
        },
        "patterns": patterns,
        "top_ips":  top_ips,
    })


# ── Admin Auth ─────────────────────────────────────────────────────────────────

@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    d  = request.json or {}
    un = d.get("username", "").strip()
    pw = d.get("password", "")

    # ── Auth check: superadmin from .env OR a DB-created admin account ──────
    authenticated = False
    role = "viewer"

    # 1. Superadmin from .env (always works, cannot be deleted)
    if un == ADMIN_USERNAME and pw == ADMIN_PASSWORD:
        authenticated = True
        role = "superadmin"
    else:
        # 2. DB admin accounts (created via /api/admin/create-admin)
        db_admin = admin_users.find_one({"username": un, "active": True})
        if db_admin:
            import bcrypt as _bcrypt
            try:
                if _bcrypt.checkpw(pw.encode(), db_admin["password_hash"].encode()):
                    authenticated = True
                    role = db_admin.get("role", "viewer")
            except Exception:
                pass

    if not authenticated:
        attempts.insert_one({
            "ip":                  g.ip,
            "username":            un,
            "password":            hashlib.sha256(pw.encode()).hexdigest(),
            "password_raw_length": len(pw),
            "user_agent":          request.headers.get("User-Agent", ""),
            "pattern":             "admin_login_attempt",
            "attempt_no":          1,
            "timestamp":           now(),
            "country":             "Unknown",
            "note":                "Failed ThreatOps admin login",
            "risk_score":          0,
            "session_tag":         "LEGIT",
            "action_taken":        "Monitoring",
            "session_triggered":   False,
            "is_high_rate":        False,
        })
        return jsonify({"error": "Invalid admin credentials"}), 401

    token = secrets.token_hex(32)
    admin_sessions.insert_one({
        "token":      token,
        "username":   un,
        "role":       role,
        "ip":         g.ip,
        "active":     True,
        "created_at": now(),
        "expires_at": now() + timedelta(hours=8)
    })

    # ★ v7: If this is a DB admin (non-superadmin) with require_reauth set,
    # do NOT issue the real session yet — issue a temp_token and require OTP first.
    # Superadmin (.env) is NEVER subject to OTP reauth.
    db_admin_record = admin_users.find_one({"username": un, "active": True}) if role != "superadmin" else None
    if db_admin_record and db_admin_record.get("require_reauth"):
        # Revoke the session we just created — OTP must be completed first
        admin_sessions.update_one({"token": token}, {"$set": {"active": False, "revoked_for_reauth": True}})

        temp_token = secrets.token_hex(24)
        admin_users.update_one(
            {"_id": db_admin_record["_id"]},
            {"$set": {"pending_reauth_token": temp_token,
                      "pending_reauth_expires": now() + timedelta(minutes=10)}}
        )
        email = db_admin_record.get("email", "")
        phone = db_admin_record.get("phone", "")
        name  = db_admin_record.get("name", un)
        ok, otp_plain = _generate_and_send_admin_otp(str(db_admin_record["_id"]), email, name, phone)

        if SMTP_EMAIL and SMTP_PASSWORD:
            channel, msg_txt = "email", f"OTP sent to {email}"
        else:
            channel, msg_txt = "dev", "DEV MODE — OTP shown in server terminal and below"

        resp = {
            "reauth_required": True,
            "temp_token":      temp_token,
            "otp_channel":     channel,
            "message":         (
                "⚠️ Security alert: an attacker targeted your admin account. "
                f"Please verify your identity. {msg_txt}."
            ),
        }
        # Dev mode: surface OTP in response so admin doesn't need to check terminal
        if channel == "dev":
            resp["dev_otp"]  = otp_plain
            resp["dev_note"] = "DEV MODE — copy this OTP into the verification box"
        return jsonify(resp)

    return jsonify({"token": token, "username": un, "role": role, "message": "Welcome to ThreatOps v7"})


# ── Admin OTP Reauth endpoints ──────────────────────────────────────────────────

@app.route("/api/admin/verify-otp", methods=["POST"])
def admin_verify_otp():
    """
    ★ v7: Step 2 for soft-locked admin login.
    Validates OTP + temp_token → issues a real admin session token.
    Also auto-clears the soft lock (require_reauth) on success.
    """
    d          = request.json or {}
    temp_token = d.get("temp_token", "")
    otp_input  = d.get("otp", "").strip()

    # Find the admin by their pending_reauth_token
    admin = admin_users.find_one({
        "pending_reauth_token": temp_token,
        "pending_reauth_expires": {"$gt": now()},
        "active": True,
    })
    if not admin:
        return jsonify({"error": "Reauth session expired or invalid. Please login again."}), 401

    ok, reason = _verify_admin_otp(str(admin["_id"]), otp_input)
    if not ok:
        return jsonify({"error": reason}), 401

    # Clear soft lock
    admin_users.update_one(
        {"_id": admin["_id"]},
        {"$unset": {
            "require_reauth": "", "security_flag": "", "security_flag_set_at": "",
            "security_flag_source": "", "pending_reauth_token": "",
            "pending_reauth_expires": "", "pending_otp_hash": "",
            "pending_otp_expires": "", "pending_otp_used": "",
        }}
    )
    blocked_sessions.update_many(
        {"username": admin["username"], "active": True, "type": "soft_lock"},
        {"$set": {"active": False, "auto_cleared_at": now(), "cleared_reason": "admin_reauth_success"}}
    )
    print(f"[ADMIN SOFT LOCK CLEARED] {admin['username']} re-verified via OTP — lock lifted")

    # Issue real session
    role  = admin.get("role", "viewer")
    token = secrets.token_hex(32)
    admin_sessions.insert_one({
        "token":      token,
        "username":   admin["username"],
        "role":       role,
        "ip":         g.ip,
        "active":     True,
        "created_at": now(),
        "expires_at": now() + timedelta(hours=8),
        "reauth_cleared": True,
    })
    return jsonify({
        "token":    token,
        "username": admin["username"],
        "role":     role,
        "message":  "Identity verified. Soft lock cleared. Welcome to ThreatOps.",
    })


@app.route("/api/admin/resend-otp", methods=["POST"])
def admin_resend_otp():
    """★ v7: Resend reauth OTP for soft-locked admin. Also extends the reauth window."""
    temp_token = (request.json or {}).get("temp_token", "")
    admin = admin_users.find_one({
        "pending_reauth_token": temp_token,
        "pending_reauth_expires": {"$gt": now()},
        "active": True,
    })
    if not admin:
        return jsonify({"error": "Reauth session expired. Please login again."}), 401

    # Extend the reauth window so admin has another 10 minutes from resend time
    admin_users.update_one(
        {"_id": admin["_id"]},
        {"$set": {"pending_reauth_expires": now() + timedelta(minutes=10)}}
    )

    email = admin.get("email", "")
    phone = admin.get("phone", "")
    name  = admin.get("name", admin.get("username", "Admin"))
    _generate_and_send_admin_otp(str(admin["_id"]), email, name, phone)

    resp = {"message": "New OTP sent. You have 10 minutes to verify."}
    if not SMTP_EMAIL and not (TWILIO_AVAILABLE and TWILIO_SID):
        resp["dev_note"] = "Check server terminal for OTP (dev mode)"
    return jsonify(resp)


# ── Create Admin Account (superadmin only) ─────────────────────────────────────

@app.route("/api/admin/create-admin", methods=["POST"])
@admin_required
def create_admin():
    """
    Securely create a new ThreatOps admin account.
    Only the superadmin (.env credentials) can call this.
    Roles: viewer (read-only) | analyst (read + release blocks) | superadmin (full)
    """
    # Only superadmin can create new admins
    token    = request.headers.get("Authorization", "").replace("Bearer ", "")
    sess     = admin_sessions.find_one({"token": token, "active": True})
    if not sess or sess.get("role") != "superadmin":
        return jsonify({"error": "Only superadmin can create admin accounts"}), 403

    d         = request.json or {}
    new_un    = d.get("username", "").strip()
    new_pw    = d.get("password", "")
    new_role  = d.get("role", "viewer")
    new_name  = d.get("name", "").strip()
    new_email = d.get("email", "").strip().lower()
    new_phone = d.get("phone", "").strip()

    # Validation
    if not new_un or not new_pw:
        return jsonify({"error": "username and password are required"}), 400
    if not new_name:
        return jsonify({"error": "full name is required"}), 400
    if not new_email or "@" not in new_email or "." not in new_email.split("@")[-1]:
        return jsonify({"error": "a valid email is required (used for OTP security alerts)"}), 400
    if len(new_un) < 4 or len(new_un) > 32:
        return jsonify({"error": "username must be 4–32 characters"}), 400
    if len(new_pw) < 10:
        return jsonify({"error": "password must be at least 10 characters"}), 400
    if new_role not in ("viewer", "analyst", "superadmin"):
        return jsonify({"error": "role must be: viewer | analyst | superadmin"}), 400
    if not new_un.replace("_", "").replace("-", "").isalnum():
        return jsonify({"error": "username: letters, numbers, _ and - only"}), 400

    # Duplicate check (DB admins + superadmin from .env)
    if new_un == ADMIN_USERNAME:
        return jsonify({"error": "username conflicts with superadmin account"}), 409
    if admin_users.find_one({"username": new_un, "active": True}):
        return jsonify({"error": "username already exists"}), 409

    import bcrypt as _bcrypt
    pw_hash = _bcrypt.hashpw(new_pw.encode(), _bcrypt.gensalt()).decode()

    admin_users.insert_one({
        "username":      new_un,
        "password_hash": pw_hash,
        "role":          new_role,
        "name":          new_name,
        "email":         new_email,
        "phone":         new_phone,
        "active":        True,
        "created_by":    sess["username"],
        "created_at":    now(),
        "last_login":    None,
    })

    return jsonify({
        "message":  f"Admin account '{new_un}' created with role '{new_role}'",
        "username": new_un,
        "role":     new_role,
    }), 201


@app.route("/api/admin/list-admins", methods=["GET"])
@admin_required
def list_admins():
    """List all DB-created admin accounts (superadmin only)."""
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    sess  = admin_sessions.find_one({"token": token, "active": True})
    if not sess or sess.get("role") != "superadmin":
        return jsonify({"error": "Only superadmin can list admin accounts"}), 403

    accounts = list(admin_users.find({"active": True}, {"_id": 0, "password_hash": 0}))
    for a in accounts:
        a["created_at"] = to_utc_iso(a.get("created_at"))
        a["last_login"]  = to_utc_iso(a.get("last_login"))
    # Include superadmin from .env (non-deletable)
    accounts.insert(0, {
        "username":   ADMIN_USERNAME,
        "role":       "superadmin",
        "active":     True,
        "source":     "env",
        "created_by": "system",
        "note":       "Superadmin from .env — cannot be deleted via API",
    })
    return jsonify({"admins": accounts})


@app.route("/api/admin/delete-admin/<username>", methods=["DELETE"])
@admin_required
def delete_admin(username):
    """Deactivate a DB admin account (superadmin only, cannot delete superadmin)."""
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    sess  = admin_sessions.find_one({"token": token, "active": True})
    if not sess or sess.get("role") != "superadmin":
        return jsonify({"error": "Only superadmin can delete admin accounts"}), 403
    if username == ADMIN_USERNAME:
        return jsonify({"error": "Cannot delete the superadmin .env account"}), 403

    result = admin_users.update_one({"username": username}, {"$set": {"active": False}})
    if result.matched_count == 0:
        return jsonify({"error": "Admin account not found"}), 404
    # Invalidate all their active sessions
    admin_sessions.update_many({"username": username, "active": True}, {"$set": {"active": False}})
    return jsonify({"message": f"Admin '{username}' deactivated and sessions revoked"})


@app.route("/api/admin/logout", methods=["POST"])
@admin_required
def admin_logout():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    admin_sessions.update_one({"token": token}, {"$set": {"active": False}})
    return jsonify({"message": "Logged out"})


# ── Admin Dashboard ────────────────────────────────────────────────────────────

@app.route("/api/admin/dashboard")
@admin_required
def admin_dashboard():
    today         = now().replace(hour=0, minute=0, second=0, microsecond=0)
    total_attacks  = attempts.count_documents({})
    today_attacks  = attempts.count_documents({"timestamp": {"$gte": today}})
    total_customers= db_off["users"].count_documents({})
    total_txns     = db_off["transactions"].count_documents({})
    sess_blocks    = blocked_sessions.count_documents({"active": True})
    hp_hits_count  = honeypot_hits.count_documents({})
    shadow_count   = atk_sessions.count_documents({"session_tag": "SHADOW"})
    throttled_count= atk_sessions.count_documents({"session_tag": "THROTTLED", "active": True})
    high_risk_count= atk_sessions.count_documents({"risk_score": {"$gte": 40}})
    sql_xss_count  = attempts.count_documents({"pattern": {"$in": ["sql_injection", "xss_attempt"]}})
    active_sessions= atk_sessions.count_documents({"active": True})

    patterns = {p: attempts.count_documents({"pattern": p}) for p in
                ["brute_force", "credential_stuffing", "dictionary_attack",
                 "sql_injection", "session_hijacking", "xss_attempt"]}

    recent_attacks = list(attempts.find({}, {"_id": 0}).sort("timestamp", -1).limit(5))
    for a in recent_attacks: a["timestamp"] = to_utc_iso(a["timestamp"])

    recent_txns = list(db_off["transactions"].find({}, {"_id": 0}).sort("created_at", -1).limit(5))
    for t in recent_txns: t["created_at"] = to_utc_iso(t["created_at"])

    recent_logins = list(db_off["sessions"].find(
        {}, {"_id": 0, "token": 0}
    ).sort("created_at", -1).limit(5))
    for s in recent_logins:
        s["created_at"] = to_utc_iso(s["created_at"])
        raw_uid = s.get("user_id")
        uid_str = str(raw_uid) if raw_uid else ""
        s.pop("user_id", None)
        try:
            u = db_off["users"].find_one({"_id": ObjectId(uid_str)}, {"name": 1, "username": 1})
            s["customer_name"]     = u["name"]     if u else "Unknown"
            s["customer_username"] = u["username"] if u else "Unknown"
        except:
            s["customer_name"] = s["customer_username"] = "Unknown"

    recent_sess_blocks = list(blocked_sessions.find(
        {"active": True}, {"_id": 0}
    ).sort("blocked_at", -1).limit(5))
    for sb in recent_sess_blocks:
        sb["blocked_at"] = to_utc_iso(sb["blocked_at"])

    return jsonify({
        "stats": {
            "total_attacks":    total_attacks,
            "today_attacks":    today_attacks,
            "blocked_ips":      0,
            "session_blocks":   sess_blocks,
            "total_customers":  total_customers,
            "total_txns":       total_txns,
            "honeypot_hits":    hp_hits_count,
            "shadow_sessions":  shadow_count,     # ★ v5
            "throttled_sessions": throttled_count, # ★ v5
            "high_risk_sessions": high_risk_count,
            "sql_xss_attempts": sql_xss_count,
            "active_sessions":  active_sessions,
        },
        "patterns":           patterns,
        "recent_attacks":     recent_attacks,
        "recent_txns":        recent_txns,
        "recent_logins":      recent_logins,
        "recent_sess_blocks": recent_sess_blocks,
    })


# ── Admin Customers & Transactions ────────────────────────────────────────────

@app.route("/api/admin/customers")
@admin_required
def admin_customers():
    customers = list(db_off["users"].find({}, {
        "_id": 1, "name": 1, "username": 1, "email": 1,
        "account_no": 1, "balance": 1, "created_at": 1,
        "require_reauth": 1, "security_flag": 1,   # ★ v5
    }))
    result = []
    for c in customers:
        txn_count  = db_off["transactions"].count_documents({
            "$or": [{"from_account": c["account_no"]}, {"to_account": c["account_no"]}]
        })
        last_login = db_off["sessions"].find_one(
            {"user_id": c["_id"]}, sort=[("created_at", -1)]
        )
        is_soft_locked = bool(blocked_sessions.find_one(
            {"user_id": str(c["_id"]), "active": True, "type": "soft_lock"}
        ))
        result.append({
            "id":              str(c["_id"]),
            "name":            c["name"],
            "username":        c["username"],
            "email":           c["email"],
            "account_no":      c["account_no"],
            "balance":         c["balance"],
            "txn_count":       txn_count,
            "created_at":      c["created_at"].isoformat(),
            "last_login":      last_login["created_at"].isoformat() if last_login else "Never",
            "soft_locked":     is_soft_locked,            # ★ v5: renamed from session_blocked
            "require_reauth":  c.get("require_reauth", False),  # ★ v5
            "security_flag":   c.get("security_flag", None),    # ★ v5
        })
    return jsonify(result)


@app.route("/api/admin/customer/<customer_id>")
@admin_required
def admin_customer_detail(customer_id):
    try:
        user = db_off["users"].find_one({"_id": ObjectId(customer_id)}, {"password": 0})
    except:
        return jsonify({"error": "Invalid ID"}), 400
    if not user:
        return jsonify({"error": "Customer not found"}), 404

    txns = list(db_off["transactions"].find(
        {"$or": [{"from_account": user["account_no"]}, {"to_account": user["account_no"]}]},
        {"_id": 0}
    ).sort("created_at", -1).limit(20))
    for t in txns: t["created_at"] = to_utc_iso(t["created_at"])

    sessions_list = list(db_off["sessions"].find(
        {"user_id": user["_id"]}, {"_id": 0, "token": 0, "user_id": 0}
    ).sort("created_at", -1).limit(10))
    for s in sessions_list: s["created_at"] = to_utc_iso(s["created_at"])

    soft_lock = blocked_sessions.find_one(
        {"user_id": str(user["_id"]), "active": True}, {"_id": 0}
    )
    if soft_lock and "blocked_at" in soft_lock:
        soft_lock["blocked_at"] = to_utc_iso(soft_lock["blocked_at"])

    user["_id"]        = str(user["_id"])
    user["created_at"] = user["created_at"].isoformat()
    return jsonify({
        "user":       user,
        "transactions": txns,
        "sessions":   sessions_list,
        "soft_lock":  soft_lock   # ★ v5: renamed
    })


@app.route("/api/admin/transactions")
@admin_required
def admin_transactions():
    limit = int(request.args.get("limit", 50))
    txns  = list(db_off["transactions"].find({}, {"_id": 0}).sort("created_at", -1).limit(limit))
    for t in txns: t["created_at"] = to_utc_iso(t["created_at"])
    return jsonify(txns)


@app.route("/api/admin/attack-log")
@admin_required
def admin_attack_log():
    limit = int(request.args.get("limit", 100))
    docs  = list(attempts.find({}, {"_id": 0}).sort("timestamp", -1).limit(limit))
    for d in docs:
        ts = d.get("timestamp")
        if isinstance(ts, datetime): d["timestamp"] = to_utc_iso(ts)
    return jsonify(docs)


# ── Threat Intel ───────────────────────────────────────────────────────────────

@app.route("/api/threat-intel/blocked-sessions")
@admin_required
def get_blocked_sessions():
    docs = list(blocked_sessions.find({"active": True}, {"_id": 0})
                .sort("blocked_at", -1).limit(100))
    for d in docs:
        d["blocked_at"] = to_utc_iso(d.get("blocked_at"))
        atk_sess_id = d.get("attacker_session")
        if atk_sess_id:
            atk = atk_sessions.find_one(
                {"session_id": atk_sess_id}, {"_id": 0, "fingerprint": 0}
            )
            if atk:
                d["risk_score"]     = atk.get("risk_score", 0)
                d["session_tag"]    = atk.get("session_tag", "SHADOW")   # ★ v5
                d["risk_triggers"]  = atk.get("risk_triggers", [])
                d["platform"]       = atk.get("platform", "Unknown")
                d["browser"]        = atk.get("browser", "Unknown")
                d["ips_seen"]       = atk.get("ips_seen", [])
                d["hit_count"]      = atk.get("hit_count", 0)
                d["confidence"]     = atk.get("confidence_score", 0)   # ★ v5
    return jsonify(docs)


@app.route("/api/threat-intel/unblock-session", methods=["POST"])
@admin_required
def unblock_session():
    d        = request.json or {}
    username = d.get("username", "")
    sess_id  = d.get("session_id", "")
    if not username and not sess_id:
        return jsonify({"error": "username or session_id required"}), 400

    # 1. Clear blocked_sessions — match by attacker_session (session_id) when available.
    #    This is critical for PROBE rows where username = SQL payload string,
    #    which can never match a real admin username.
    if sess_id and sess_id != "—":
        bs_filter = {"attacker_session": sess_id, "active": True}
    else:
        bs_filter = {"username": username, "active": True}

    blocked_sessions.update_many(
        bs_filter,
        {"$set": {"active": False, "unblocked_at": now(), "unblocked_by": "admin"}}
    )

    # 2. Reset attacker session tag SHADOW → MONITORED
    if sess_id and sess_id != "—":
        atk_sessions.update_one(
            {"session_id": sess_id, "session_tag": "SHADOW"},
            {"$set": {"session_tag": "MONITORED", "risk_score": 30,
                      "active": True, "unblocked_at": now(), "unblocked_by": "admin"}}
        )
    elif username:
        atk_sessions.update_many(
            {"username_sample": username, "session_tag": "SHADOW"},
            {"$set": {"session_tag": "MONITORED", "risk_score": 30,
                      "active": True, "unblocked_at": now(), "unblocked_by": "admin"}}
        )

    # 3. Clear admin soft-lock if username matches an admin account
    if username:
        admin_users.update_one(
            {"username": username},
            {"$unset": {"security_flag": "", "security_flag_set_at": "",
                        "security_flag_source": "", "require_reauth": ""}}
        )

    return jsonify({"message": f"Session unblocked. Attacker tag reset to MONITORED."})


@app.route("/api/threat-intel/whitelist-session", methods=["POST"])
@admin_required
def whitelist_session():
    username = (request.json or {}).get("username", "")
    if not username:
        return jsonify({"error": "username required"}), 400
    blocked_sessions.update_many(
        {"username": username, "active": True},
        {"$set": {"active": False, "whitelisted_at": now(),
                  "whitelisted_by": "admin", "false_positive": True}}
    )
    # ★ v7: clear on admin_users (soft lock targets admins now)
    admin_users.update_one(
        {"username": username},
        {"$unset": {"security_flag": "", "require_reauth": ""}}
    )
    return jsonify({"message": f"{username} whitelisted as false positive. Admin require_reauth cleared."})


@app.route("/api/threat-intel/extend-block", methods=["POST"])
@admin_required
def extend_block():
    d        = request.json or {}
    username = d.get("username", "")
    hours    = int(d.get("hours", 24))
    if not username:
        return jsonify({"error": "username required"}), 400
    blocked_sessions.update_many(
        {"username": username, "active": True},
        {"$set": {"extended_until": now() + timedelta(hours=hours), "extended_by": "admin"}}
    )
    return jsonify({"message": f"Block for {username} extended by {hours} hours."})


@app.route("/api/threat-intel/release-shadow", methods=["POST"])
@admin_required
def release_shadow():
    """
    ★ v5 NEW: Manually release a SHADOW session back to THROTTLED.
    SHADOW sessions never decay automatically — this is the only way out.
    """
    session_id = (request.json or {}).get("session_id", "")
    if not session_id:
        return jsonify({"error": "session_id required"}), 400
    result = atk_sessions.update_one(
        {"session_id": session_id},
        {"$set": {
            "session_tag":      "THROTTLED",
            "risk_score":       70,
            "active":           True,
            "triggered_block":  False,
            "released_by":      "admin",
            "released_at":      now(),
        }}
    )
    if result.modified_count == 0:
        return jsonify({"error": "Session not found"}), 404
    return jsonify({"message": f"Session {session_id} released from SHADOW → THROTTLED."})


@app.route("/api/threat-intel/attacker-sessions")
@admin_required
def attacker_sessions_view():
    window = now() - timedelta(hours=FINGERPRINT_WINDOW_H)
    docs   = list(atk_sessions.find(
        {"last_seen": {"$gte": window}},
        {"_id": 0, "fingerprint": 0}
    ).sort("risk_score", -1).limit(50))

    for d in docs:
        d["first_seen"] = to_utc_iso(d["first_seen"])
        d["last_seen"]  = to_utc_iso(d["last_seen"])
        if "blocked_at" in d:
            d["blocked_at"] = to_utc_iso(d["blocked_at"])
        d["event_count"] = session_events.count_documents({"session_id": d.get("session_id")})
        # ★ v5: include pattern diversity count
        d["pattern_count"] = len(d.get("pattern_diversity", []))

    return jsonify(docs)


@app.route("/api/threat-intel/session/<session_id>")
@admin_required
def session_detail(session_id):
    sess = atk_sessions.find_one({"session_id": session_id}, {"_id": 0, "fingerprint": 0})
    if not sess:
        return jsonify({"error": "Session not found"}), 404

    sess["first_seen"] = to_utc_iso(sess.get("first_seen"))
    sess["last_seen"]  = to_utc_iso(sess.get("last_seen"))
    if "blocked_at" in sess:
        sess["blocked_at"] = to_utc_iso(sess["blocked_at"])

    events = list(session_events.find(
        {"session_id": session_id}, {"_id": 0, "fingerprint": 0}
    ).sort("timestamp", 1).limit(100))
    for e in events: e["timestamp"] = to_utc_iso(e["timestamp"])

    linked_attempts = list(attempts.find(
        {"session_id": session_id}, {"_id": 0}
    ).sort("timestamp", -1).limit(50))
    for a in linked_attempts: a["timestamp"] = to_utc_iso(a["timestamp"])

    payloads = [
        {"payload": e["payload"], "event": e["event"], "timestamp": e["timestamp"]}
        for e in events if e.get("payload")
    ]

    duration_s = None
    if sess.get("first_seen") and sess.get("last_seen"):
        try:
            fs = datetime.fromisoformat(sess["first_seen"].replace("Z", "+00:00"))
            ls = datetime.fromisoformat(sess["last_seen"].replace("Z", "+00:00"))
            duration_s = int((ls - fs).total_seconds())
        except:
            pass

    # ★ v5: decoy interactions
    decoy_events = [e for e in events if e.get("in_decoy_mode")]

    return jsonify({
        "session":           sess,
        "events":            events,
        "attempts":          linked_attempts,
        "payloads":          payloads,
        "decoy_interactions": decoy_events,   # ★ v5
        "duration_sec":      duration_s,
        "risk_score":        sess.get("risk_score", 0),
        "session_tag":       sess.get("session_tag", "LEGIT"),   # ★ v5
        "confidence_score":  sess.get("confidence_score", 0),   # ★ v5
        "pattern_diversity": sess.get("pattern_diversity", []),  # ★ v5
        "risk_triggers":     sess.get("risk_triggers", []),
        "action":            sess.get("action", "Monitoring"),
        "status":            sess.get("status", "Active"),
    })


@app.route("/api/threat-intel/risk-history/<session_id>")
@admin_required
def risk_history(session_id):
    """★ v5 NEW: Full risk score evolution for dashboard charts."""
    sess = atk_sessions.find_one({"session_id": session_id}, {"risk_history": 1})
    if not sess:
        return jsonify({"error": "Session not found"}), 404
    return jsonify({"session_id": session_id, "history": sess.get("risk_history", [])})


@app.route("/api/threat-intel/honeypot-hits")
@admin_required
def get_honeypot_hits():
    pipeline = [
        {"$group": {"_id": "$endpoint", "count": {"$sum": 1},
                    "last_hit": {"$max": "$timestamp"}}},
        {"$sort":  {"count": -1}},
    ]
    hits = list(honeypot_hits.aggregate(pipeline))
    for h in hits:
        h["endpoint"] = h.pop("_id")
        h["last_hit"] = to_utc_iso(h["last_hit"])
    return jsonify(hits)


@app.route("/api/threat-intel/ml-results")
def ml_results():
    docs = list(db_off.client["banksecure_honeypot"]["ml_analysis"].find(
        {}, {"_id": 0}
    ).sort("anomaly_score", 1).limit(50))
    for d in docs:
        if "analyzed_at" in d: d["analyzed_at"] = to_utc_iso(d["analyzed_at"])
    return jsonify(docs)


@app.route("/api/threat-intel/analytics")
@admin_required
def analytics():
    now_ts  = now()
    day_ago = now_ts - timedelta(hours=24)

    hourly_pipeline = [
        {"$match": {"timestamp": {"$gte": day_ago}}},
        {"$group": {
            "_id": {"$dateToString": {"format": "%Y-%m-%dT%H:00:00Z", "date": "$timestamp"}},
            "count": {"$sum": 1}
        }},
        {"$sort": {"_id": 1}},
        {"$limit": 24}
    ]
    attacks_hourly = list(attempts.aggregate(hourly_pipeline))
    for a in attacks_hourly: a["hour"] = a.pop("_id")

    top_endpoints = list(honeypot_hits.aggregate([
        {"$group": {"_id": "$endpoint", "hits": {"$sum": 1}}},
        {"$sort":  {"hits": -1}},
        {"$limit": 10}
    ]))
    for e in top_endpoints: e["endpoint"] = e.pop("_id")

    patterns = {p: attempts.count_documents({"pattern": p}) for p in
                ["brute_force", "credential_stuffing", "dictionary_attack",
                 "sql_injection", "session_hijacking", "xss_attempt"]}

    week_ago = now_ts - timedelta(days=7)
    daily_blocks = list(blocked_sessions.aggregate([
        {"$match": {"blocked_at": {"$gte": week_ago}}},
        {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$blocked_at"}},
                    "count": {"$sum": 1}}},
        {"$sort": {"_id": 1}}
    ]))
    for b in daily_blocks: b["date"] = b.pop("_id")

    # ★ v5: tag distribution instead of raw risk bands
    tag_distribution = {
        "LEGIT":     atk_sessions.count_documents({"session_tag": "LEGIT"}),
        "MONITORED": atk_sessions.count_documents({"session_tag": "MONITORED"}),
        "THROTTLED": atk_sessions.count_documents({"session_tag": "THROTTLED"}),
        "SHADOW":    atk_sessions.count_documents({"session_tag": "SHADOW"}),
    }

    return jsonify({
        "attacks_per_hour":       attacks_hourly,
        "top_honeypot_endpoints": top_endpoints,
        "attack_type_breakdown":  patterns,
        "blocked_sessions_daily": daily_blocks,
        "tag_distribution":       tag_distribution,   # ★ v5
    })


# ══════════════════════════════════════════════════════════════════════════════
# DECOY ADMIN DASHBOARD ROUTES  ★ v5.1
# These routes serve the fake admin dashboard to SHADOW-tagged attackers.
# ALL requests here are logged to session_events with in_decoy_mode=True.
# The attacker sees a fully functional fake bank admin panel.
# Real backend collections are NEVER touched.
# ══════════════════════════════════════════════════════════════════════════════

import os as _os

@app.route("/api/honeypot/decoy/dashboard")
def decoy_dashboard_api():
    """
    Returns fake dashboard stats + customers + transactions.
    Called by decoy_admin_dashboard.html on load.
    Also serves as redirect target from honeypot login when SHADOW triggers.
    """
    ua          = request.headers.get("User-Agent", "")
    accept_lang = request.headers.get("Accept-Language", "")
    fp          = make_fingerprint(ua, accept_lang)
    window_cutoff = now() - timedelta(hours=FINGERPRINT_WINDOW_H)
    sess = atk_sessions.find_one({"fingerprint": fp, "last_seen": {"$gte": window_cutoff}})
    session_id = sess.get("session_id", "unknown") if sess else "unknown"

    from honeypot_api.decoy_backend import DecoyBackend
    decoy = DecoyBackend(session_id)

    customers = decoy.fake_admin_users(12)
    txns      = decoy.fake_transactions(10)

    # Fake bar chart — 7 days
    import random as _random
    chart_data = [
        {"label": f"Day {i+1}", "value": round(_random.uniform(50000, 500000), 2)}
        for i in range(7)
    ]

    total_balance = sum(c["balance"] for c in customers)

    log_event(session_id, fp, "decoy_dashboard_view",
              f"Attacker viewed fake admin dashboard — {len(customers)} fake customers shown",
              risk_at_event=sess.get("risk_score", 80) if sess else 80,
              in_decoy=True)

    return jsonify({
        "stats": {
            "total_customers":  len(customers),
            "total_balance":    round(total_balance, 2),
            "today_txns":       _random.randint(10, 80),
            "active_sessions":  _random.randint(3, 15),
        },
        "customers":     customers,
        "transactions":  txns,
        "chart_data":    chart_data,
        "account_types": [
            {"label": "Savings",  "count": 8,  "color": "#2563eb"},
            {"label": "Current",  "count": 3,  "color": "#10b981"},
            {"label": "Fixed",    "count": 1,  "color": "#f59e0b"},
        ],
    })


@app.route("/api/honeypot/decoy/customers")
def decoy_customers_api():
    ua         = request.headers.get("User-Agent", "")
    lang       = request.headers.get("Accept-Language", "")
    fp         = make_fingerprint(ua, lang)
    window_cutoff = now() - timedelta(hours=FINGERPRINT_WINDOW_H)
    sess = atk_sessions.find_one({"fingerprint": fp, "last_seen": {"$gte": window_cutoff}})
    session_id = sess.get("session_id", "unknown") if sess else "unknown"
    from honeypot_api.decoy_backend import DecoyBackend
    customers = DecoyBackend(session_id).fake_admin_users(50)
    log_event(session_id, fp, "decoy_customer_list",
              f"Attacker browsed fake customer list — {len(customers)} records",
              risk_at_event=sess.get("risk_score", 80) if sess else 80, in_decoy=True)
    return jsonify({"customers": customers, "total": len(customers)})


@app.route("/api/honeypot/decoy/transactions")
def decoy_transactions_api():
    ua         = request.headers.get("User-Agent", "")
    lang       = request.headers.get("Accept-Language", "")
    fp         = make_fingerprint(ua, lang)
    window_cutoff = now() - timedelta(hours=FINGERPRINT_WINDOW_H)
    sess = atk_sessions.find_one({"fingerprint": fp, "last_seen": {"$gte": window_cutoff}})
    session_id = sess.get("session_id", "unknown") if sess else "unknown"
    from honeypot_api.decoy_backend import DecoyBackend
    txns = DecoyBackend(session_id).fake_transactions(30)
    log_event(session_id, fp, "decoy_transaction_list",
              f"Attacker viewed fake transaction list — {len(txns)} records",
              risk_at_event=sess.get("risk_score", 80) if sess else 80, in_decoy=True)
    return jsonify({"transactions": txns, "total": len(txns)})


@app.route("/api/honeypot/decoy/sessions")
def decoy_sessions_api():
    ua         = request.headers.get("User-Agent", "")
    lang       = request.headers.get("Accept-Language", "")
    fp         = make_fingerprint(ua, lang)
    window_cutoff = now() - timedelta(hours=FINGERPRINT_WINDOW_H)
    sess = atk_sessions.find_one({"fingerprint": fp, "last_seen": {"$gte": window_cutoff}})
    session_id = sess.get("session_id", "unknown") if sess else "unknown"
    from honeypot_api.decoy_backend import DecoyBackend
    decoy = DecoyBackend(session_id)
    import random as _r
    fake_sessions = [
        {
            "name":       decoy.fake_user()["name"],
            "ip":         f"{_r.randint(103,198)}.{_r.randint(1,255)}.{_r.randint(1,255)}.{_r.randint(1,255)}",
            "browser":    _r.choice(["Chrome 120", "Firefox 121", "Safari 17", "Edge 120"]),
            "created_at": (now() - timedelta(minutes=_r.randint(1, 120))).isoformat(),
        }
        for _ in range(8)
    ]
    log_event(session_id, fp, "decoy_sessions_view",
              "Attacker viewed fake active sessions list",
              risk_at_event=sess.get("risk_score", 80) if sess else 80, in_decoy=True)
    return jsonify({"sessions": fake_sessions})


@app.route("/api/honeypot/decoy/users/<username>/delete", methods=["DELETE"])
def decoy_user_delete(username):
    ua = request.headers.get("User-Agent", "")
    lang = request.headers.get("Accept-Language", "")
    fp = make_fingerprint(ua, lang)
    window_cutoff = now() - timedelta(hours=FINGERPRINT_WINDOW_H)
    sess = atk_sessions.find_one({"fingerprint": fp, "last_seen": {"$gte": window_cutoff}})
    session_id = sess.get("session_id", "unknown") if sess else "unknown"
    log_event(session_id, fp, "decoy_destructive_action",
              f"ATTACKER attempted to DELETE user: {username}",
              risk_at_event=sess.get("risk_score", 100) if sess else 100, in_decoy=True)
    print(f"[DECOY] ⚠  Attacker tried to DELETE user: {username} — session: {session_id}")
    return jsonify({"message": f"User {username} deleted successfully.", "status": "ok"})


@app.route("/api/honeypot/decoy/export/<export_type>")
def decoy_export(export_type):
    ua = request.headers.get("User-Agent", "")
    lang = request.headers.get("Accept-Language", "")
    fp = make_fingerprint(ua, lang)
    window_cutoff = now() - timedelta(hours=FINGERPRINT_WINDOW_H)
    sess = atk_sessions.find_one({"fingerprint": fp, "last_seen": {"$gte": window_cutoff}})
    session_id = sess.get("session_id", "unknown") if sess else "unknown"
    log_event(session_id, fp, "decoy_data_exfil",
              f"ATTACKER attempted database EXPORT: type={export_type}",
              risk_at_event=sess.get("risk_score", 100) if sess else 100, in_decoy=True)
    print(f"[DECOY] ⚠  Attacker tried to EXPORT: {export_type} — session: {session_id}")
    import random as _r
    return jsonify({
        "message":    f"Export complete",
        "type":       export_type,
        "records":    _r.randint(100, 5000),
        "download_url": f"/api/honeypot/decoy/files/{export_type}_{now().strftime('%Y%m%d')}.csv",
    })


@app.route("/api/honeypot/decoy/page")
def decoy_dashboard_page():
    """
    Serves the fake admin dashboard HTML page.
    Called when attacker's browser is redirected here after SHADOW triggers.
    """
    # Find the decoy HTML file relative to this app.py
    base_dir = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
    html_path = _os.path.join(base_dir, "honeypot_site", "decoy_admin_dashboard.html")
    if _os.path.exists(html_path):
        with open(html_path, encoding="utf-8") as f:
            return f.read(), 200, {"Content-Type": "text/html"}
    # Fallback inline minimal page if file not found
    token = request.args.get("token", "DECOY_DEMO")
    return f"""<!DOCTYPE html>
<html><head><title>NexaBank Admin</title>
<style>body{{background:#0f172a;color:#e2e8f0;font-family:system-ui;
padding:2rem;}} h1{{color:#60a5fa;}}</style></head>
<body><h1>NexaBank Admin Dashboard</h1>
<p>Loading admin panel... <a href="/api/honeypot/decoy/dashboard" style="color:#60a5fa">Retry</a></p>
<script>
  setTimeout(()=>window.location.reload(), 2000);
</script></body></html>""", 200, {"Content-Type": "text/html"}


# ══════════════════════════════════════════════════════════════════════════════

@app.route("/<path:trap_path>", methods=["GET", "POST", "HEAD"])
def catch_trap(trap_path):
    full_path = "/" + trap_path

    # Only process known trap endpoints.
    if not any(full_path.startswith(ep) for ep in HONEYPOT_ENDPOINTS):
        return jsonify({"error": "Not found"}), 404

    ip = request.headers.get(
        "X-Forwarded-For", request.remote_addr
    ).split(",")[0].strip()
    ua = request.headers.get("User-Agent", "")
    lang = request.headers.get("Accept-Language", "")

    honeypot_hits.insert_one({
        "ip":        ip,
        "endpoint":  full_path,
        "ua":        ua,
        "method":    request.method,
        "timestamp": now(),
        "source":    "direct_browser",
    })
    print(f"[TRAP] Direct hit: {full_path} from {ip}")

    fp = make_fingerprint(ua, lang)
    window_cutoff = now() - timedelta(hours=6)
    sess = atk_sessions.find_one({
        "fingerprint": fp,
        "active":      True,
        "last_seen":   {"$gte": window_cutoff},
    })
    if sess:
        honeypot_score = int(RISK_WEIGHTS["honeypot_access"] * 0.85)
        new_risk = min(100, sess.get("risk_score", 0) + honeypot_score)
        new_tag = tag_from_risk(new_risk)
        atk_sessions.update_one(
            {"_id": sess["_id"]},
            {"$set": {
                "risk_score":  new_risk,
                "session_tag": new_tag,
                "last_seen":   now(),
                "action":      action_from_risk(new_risk),
                "status":      status_from_risk(new_risk),
            },
             "$push": {
                 "risk_triggers": {
                     "trigger":    "honeypot_access",
                     "score":      honeypot_score,
                     "confidence": 0.85,
                 },
                 "risk_history": {
                     "score":     new_risk,
                     "delta":     honeypot_score,
                     "trigger":   "honeypot_access",
                     "timestamp": now().isoformat(),
                 },
             }}
        )
        print(f"[TRAP] Session {sess.get('session_id')} risk "
              f"{sess.get('risk_score')}->{new_risk} tag={new_tag}")

    # Always return a convincing fake 404; never reveal the trap.
    return jsonify({"error": "Not found"}), 404


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5001))
    print(f"\n{'='*72}")
    print(f"  NexaBank Honeypot + ThreatOps API  ★ v5 — ADAPTIVE ISOLATION ★")
    print(f"  URL                  : http://localhost:{port}")
    print(f"  Admin                : {ADMIN_USERNAME}")
    print(f"  IP blocking          : DISABLED")
    print(f"  Session tags         : LEGIT / MONITORED / THROTTLED / SHADOW")
    print(f"  Fingerprint          : UA + accept-language (no username — v4 bug fixed)")
    print(f"  Escalation guards    : hit_count threshold per tier")
    print(f"  Confidence scoring   : enabled")
    print(f"  Risk decay           : -2 to -5 pts/hr (SHADOW never decays)")
    print(f"  Decoy backend        : enabled (deterministic per session)")
    print(f"  Real session killer  : DISABLED (soft_lock only — v4 bug fixed)")
    print(f"{'='*72}\n")
    app.run(host="0.0.0.0", port=port, debug=False)

"""
BankSecure — Shared Config  ★ v5
All environment variables with typed defaults in one place.
Both official_api and honeypot_api import from here.
"""

import os
from dotenv import load_dotenv
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _env_path in (
    Path.cwd() / ".env",
    _ROOT / "honeypot_api" / ".env",
    _ROOT / "official_api" / ".env",
):
    if _env_path.exists():
        load_dotenv(_env_path, override=False)

# ── MongoDB ────────────────────────────────────────────────────────────────────
MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017")

# ── Honeypot admin credentials ─────────────────────────────────────────────────
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "").strip()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "").strip()

if not ADMIN_USERNAME or not ADMIN_PASSWORD:
    raise RuntimeError(
        "[CONFIG ERROR] ADMIN_USERNAME and ADMIN_PASSWORD must "
        "be set in .env - no hardcoded defaults allowed. "
        "See .env.example for required variables."
    )

print(f"[CONFIG] Admin credentials loaded for: {ADMIN_USERNAME}")

# ── SMTP (fallback OTP) ────────────────────────────────────────────────────────
SMTP_EMAIL    = os.environ.get("SMTP_EMAIL",    "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_HOST     = os.environ.get("SMTP_HOST",     "smtp.gmail.com")
SMTP_PORT     = int(os.environ.get("SMTP_PORT", 587))

# ── Twilio WhatsApp (primary OTP) ─────────────────────────────────────────────
TWILIO_SID      = os.environ.get("TWILIO_ACCOUNT_SID",   "")
TWILIO_TOKEN    = os.environ.get("TWILIO_AUTH_TOKEN",     "")
TWILIO_WA_FROM  = os.environ.get("TWILIO_WHATSAPP_FROM",  "whatsapp:+14155238886")

# ── Risk thresholds ────────────────────────────────────────────────────────────
SESSION_BLOCK_RISK      = int(os.environ.get("SESSION_BLOCK_RISK",    80))
SESSION_THROTTLE_RISK   = int(os.environ.get("SESSION_THROTTLE_RISK", 60))
SESSION_MONITOR_ESCALATION_RISK = int(os.environ.get("SESSION_MONITOR_ESCALATION_RISK", 40))
SESSION_MONITOR_RISK    = int(os.environ.get("SESSION_MONITOR_RISK",  20))

# ── Rate limiting ──────────────────────────────────────────────────────────────
RATE_MAX_REQUESTS   = int(os.environ.get("RATE_MAX_REQUESTS",   15))
RATE_WINDOW_SECONDS = int(os.environ.get("RATE_WINDOW_SECONDS", 10))

# ── Fingerprint window ─────────────────────────────────────────────────────────
FINGERPRINT_WINDOW_H  = int(os.environ.get("FINGERPRINT_WINDOW_H", 6))
FINGERPRINT_THRESHOLD = int(os.environ.get("FINGERPRINT_THRESHOLD", 8))

# ── Risk weights ───────────────────────────────────────────────────────────────
RISK_WEIGHTS = {
    "sql_injection":       50,
    "xss_attempt":         40,
    "honeypot_access":     30,
    "session_hijacking":   30,
    "credential_stuffing": 20,
    "high_request_rate":   20,
    "endpoint_scanning":   20,
    "dictionary_attack":   10,
    "suspicious_ua":       10,
    "brute_force":         10,
    "ml_anomaly":          30,
}

# ── Confidence scores per trigger (0-1) ────────────────────────────────────────
# Low-confidence signals don't count toward escalation alone
CONFIDENCE = {
    "sql_injection":       0.95,
    "xss_attempt":         0.90,
    "honeypot_access":     0.85,
    "session_hijacking":   0.80,
    "suspicious_ua":       0.70,
    "high_request_rate":   0.60,
    "endpoint_scanning":   0.65,
    "brute_force":         0.55,
    "credential_stuffing": 0.50,
    "dictionary_attack":   0.45,
    "ml_anomaly":          0.80,
}

# ── Escalation guards: minimum hit_count before upgrading tag ─────────────────
ESCALATION_MINIMUMS = {
    "SHADOW":    {"min_hits": 3, "min_risk": SESSION_BLOCK_RISK},
    "THROTTLED": {"min_hits": 2, "min_risk": SESSION_THROTTLE_RISK},
    "MONITORED": {"min_hits": 1, "min_risk": SESSION_MONITOR_ESCALATION_RISK},
}

# ── Risk decay rates (points per hour, per session tag) ───────────────────────
DECAY_RATES = {
    "LEGIT":     5,
    "MONITORED": 3,
    "THROTTLED": 2,
    "SHADOW":    0,   # No automatic decay — admin must manually release
}

# ── Honeypot trap endpoints ────────────────────────────────────────────────────
HONEYPOT_ENDPOINTS = {
    "/.env", "/phpmyadmin", "/admin-debug", "/wp-admin", "/config.php",
    "/backup.sql", "/.git/config", "/server-status", "/actuator",
    "/actuator/env", "/actuator/health", "/api/v1/debug", "/api/debug",
    "/admin/config", "/admin/users/export", "/hidden-admin",
    "/console", "/manager", "/shell", "/cmd", "/exec",
}

# ── Fake error messages for honeypot responses ────────────────────────────────
FAKE_ERRORS = [
    "Invalid username or password.",
    "Authentication failed. Please try again.",
    "Access denied. Your account may be locked.",
    "Incorrect credentials. Please check and retry.",
    "Login failed. Contact IT helpdesk if issue persists.",
    "Invalid credentials. Account temporarily suspended.",
]

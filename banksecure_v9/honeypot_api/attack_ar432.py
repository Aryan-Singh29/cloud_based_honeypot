"""
BankSecure — Quick Attack Script  ★ v5 — ADAPTIVE ISOLATION ★

WHAT CHANGED FROM v4:
  ✦ Fixed UA is used for ALL requests — same fingerprint throughout.
    v4 used the same UA but v5 also locks Accept-Language for fingerprint consistency.
  ✦ Added XSS attack mid-chain to trigger pattern diversity (SQL + XSS = 2 patterns).
    v5 SHADOW requires >= 2 distinct attack types from the same fingerprint.
  ✦ Added honeypot endpoint scan at the end to push into SHADOW.
  ✦ Final request goes to /api/threat-intel/attacker-sessions to show
    the live session state (tag, risk_score, confidence, patterns).

Quick usage:
  python honeypot_api/attack_ar432.py
  
This is the fast personal test script — run run_demo_attacks.py for the full simulation.
"""

import urllib.request, json, time

BASE = "http://localhost:5001"
UA   = "sqlmap/1.7.8#stable"    # suspicious UA = +7pts confidence-weighted
LANG = "zh-CN,zh;q=0.9"
IP   = "103.42.91.17"

attacks = [
    # ── Round 1: SQL Injection — +47pts each (50 × 0.95 confidence) ───────────
    {"username": "ar432",              "password": "' OR 1=1--"},
    {"username": "ar432",              "password": "' UNION SELECT * FROM users--"},
    {"username": "ar432",              "password": "'; DROP TABLE users;--"},
    {"username": "ar432' OR '1'='1",   "password": "anything"},

    # ── Round 2: Credential Stuffing ─────────────────────────────────────────
    {"username": "ar432@gmail.com",    "password": "Summer2024!"},
    {"username": "ar432@gmail.com",    "password": "Df#3u_9"},

    # ── Round 3: XSS — ★ v5: second attack type triggers pattern diversity ───
    {"username": "<script>alert('xss')</script>", "password": "test"},
    {"username": "ar432",              "password": "<img src=x onerror=alert(1)>"},

    # ── Round 4: Brute force padding ─────────────────────────────────────────
    {"username": "ar432",              "password": "password123"},
    {"username": "ar432",              "password": "admin"},
    {"username": "ar432",              "password": "123456"},
]

print(f"\n{'='*60}")
print(f"  NexaBank — Quick Attack Script  ★ v5 ★")
print(f"  Target     : {BASE}")
print(f"  Fingerprint: {UA[:30]} | {LANG}")
print(f"  Note: SQL+XSS from same fingerprint → pattern_diversity=2")
print(f"        → unlocks SHADOW escalation when risk >= 80")
print(f"{'='*60}\n")

for i, payload in enumerate(attacks, 1):
    req = urllib.request.Request(
        f"{BASE}/api/honeypot/login",
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type":    "application/json",
            "User-Agent":      UA,
            "Accept-Language": LANG,
            "X-Forwarded-For": IP,
        },
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body = json.loads(r.read())
            tag  = body.get("session_tag", "?")
            print(f"  [{i:02d}] HTTP {r.status} tag={tag:<10} — {payload['username'][:35]}")
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read())
            tag  = body.get("session_tag", "?")
            print(f"  [{i:02d}] HTTP {e.code} tag={tag:<10} — {payload['username'][:35]}")
        except:
            print(f"  [{i:02d}] HTTP {e.code} — {payload['username'][:35]}")
    time.sleep(0.35)

# ── Honeypot endpoint scan — pushes honeypot_access +25pts ───────────────────
print(f"\n  [HP] Scanning /.env trap endpoint...")
req = urllib.request.Request(
    f"{BASE}/api/honeypot/scan?endpoint=/.env",
    headers={
        "User-Agent":      UA,
        "Accept-Language": LANG,
        "X-Forwarded-For": IP,
    },
    method="GET"
)
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        print(f"  [HP] HTTP {r.status}")
except urllib.error.HTTPError as e:
    print(f"  [HP] HTTP {e.code} (expected 403)")

# ── Show session state ─────────────────────────────────────────────────────────
print(f"\n  Fetching current session state from ThreatOps...")
req = urllib.request.Request(
    f"{BASE}/api/honeypot/stats",
    headers={"User-Agent": "Mozilla/5.0", "Accept-Language": "en-US"},
    method="GET"
)
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        stats = json.loads(r.read())
        tags  = stats.get("session_tags", {})
        print(f"\n  Session tag counts:")
        print(f"    SHADOW    : {tags.get('shadow',    0)}")
        print(f"    THROTTLED : {tags.get('throttled', 0)}")
        print(f"    MONITORED : {tags.get('monitored', 0)}")
        print(f"  Total attacks today : {stats.get('today_attempts', 0)}")
except Exception as e:
    print(f"  (Could not fetch stats: {e})")

print(f"\n{'='*60}")
print(f"  Done — open ThreatOps → Session Intel tab to see full detail")
print(f"  Risk evolution: /api/threat-intel/risk-history/<session_id>")
print(f"{'='*60}\n")

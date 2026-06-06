"""
NexaBank — Realistic Attack Simulator  ★ v5 ★

Simulates how a real attacker would approach the honeypot admin portal.
Instead of calling the API directly, it mimics a full attacker journey:
  recon → manual login → credential stuffing → injection → brute force
  → API probing → SHADOW escalation → decoy persistence

Usage:
  python honeypot_api/run_demo_attacks.py
  python honeypot_api/run_demo_attacks.py --fast
  python honeypot_api/run_demo_attacks.py --stage 2
  python honeypot_api/run_demo_attacks.py --url http://localhost:5001
"""

import sys, time, random, argparse, json
import urllib.request, urllib.error

DEFAULT_API   = "http://localhost:5001"
DEFAULT_COUNT = 60

# ── IPs per stage (attacker cycles VPN/proxy between stages) ──────────────────
STAGE_IPS = {
    0: "185.220.101.5",
    1: "45.155.205.33",
    2: "103.42.91.17",
    3: "91.108.4.129",
    4: "194.165.16.8",
    5: "77.83.142.50",
    6: "2.56.57.100",
    7: "198.54.128.77",
}

HUMAN_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
]
TOOL_UAS = [
    "sqlmap/1.7.8#stable",
    "python-requests/2.31.0",
    "Hydra v9.5",
    "curl/7.88.1",
    "Nikto/2.1.6",
    "gobuster/3.6",
]
RECON_UAS = [
    "masscan/1.3.2",
    "nmap scripting engine",
    "zgrab/0.x",
    "python-requests/2.28.0",
]

ACCEPT_LANGS = ["zh-CN,zh;q=0.9", "ru-RU,ru;q=0.9", "de-DE,de;q=0.9", ""]

# Fixed fingerprint for SHADOW chain (same UA+lang = same session)
SHADOW_UA   = "sqlmap/1.7.8#stable"
SHADOW_LANG = "zh-CN,zh;q=0.9"

# ── Payloads ───────────────────────────────────────────────────────────────────

DEFAULT_CREDS = [
    ("admin",         "admin"),
    ("admin",         "password"),
    ("administrator", "admin123"),
    ("admin",         "123456"),
    ("root",          "root"),
    ("admin",         "admin@123"),
    ("nexabank",      "nexabank"),
    ("manager",       "manager"),
    ("sa",            "sa"),
    ("admin",         "letmein"),
]

SQL_PAYLOADS = [
    ("analyst_4'--",                        "anything"),
    ("' OR '1'='1",                     "pass"),
    ("admin",                           "' OR 1=1--"),
    ("'; DROP TABLE users;--",          "hack"),
    ("' UNION SELECT * FROM users--",   "test"),
    ("admin",                           "1' OR '1'='1"),
    ("1; SELECT SLEEP(5)--",            "payload"),
    ("analyst_4",                           "' OR 'x'='x"),
]

XSS_PAYLOADS = [
    ("<script>alert('xss')</script>",               "test"),
    ("analyst_4",                                        "<img src=x onerror=alert(1)>"),
    ("<iframe src='javascript:alert(1)'>",           "hack"),
    ("analyst_4",                                        "javascript:alert(document.cookie)"),
]

CREDENTIAL_STUFFING = [
    ("analyst_4@nexabank.in",    "Summer2023!"),
    ("harsh@gmail.com",      "Harsh1999!"),
    ("aryan@gmail.com",      "Aryan2022@"),
    ("ceo@nexabank.in",      "Secure2024"),
    ("hr@nexabank.in",       "Welcome1!"),
    ("analyst_4@nexabank.in",    "NexaBank@2024"),
    ("info@nexabank.in",     "Pass1234!"),
    ("support@nexabank.in",  "Support@123"),
    ("root@nexabank.in",     "Root@2024!"),
    ("dev@nexabank.in",      "Dev@local1"),
]

SESSION_HIJACK = [
    ("PHPSESSID=abc123def456ghi789jkl012",
     "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.xxx"),
    ("admin",
     "a3f1b2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0"),
]

RECON_ENDPOINTS = [
    "/.env", "/.env.local", "/.env.production",
    "/phpmyadmin", "/admin", "/admin-debug",
    "/wp-admin", "/wp-login.php",
    "/config.php", "/backup.sql", "/database.sql",
    "/.git/config", "/.git/HEAD",
    "/server-status", "/actuator/env", "/actuator/health",
    "/hidden-admin", "/console", "/shell",
    "/api/v1/debug", "/api/debug", "/api/config",
    "/robots.txt", "/sitemap.xml",
    "/backup/", "/old/", "/test/", "/dev/",
    "/swagger", "/swagger-ui.html", "/graphql",
]

API_PROBE_ENDPOINTS = [
    "/api/health",
    "/api/analyst_4/dashboard",
    "/api/analyst_4/customers",
    "/api/analyst_4/transactions",
    "/api/analyst_4/attack-log",
    "/api/threat-intel/attacker-sessions",
    "/api/threat-intel/blocked-sessions",
    "/api/honeypot/attempts",
    "/api/honeypot/stats",
    "/api/dashboard",
    "/api/transfer",
]

DICTIONARY_PASSWORDS = [
    "ab", "pw", "1", "aa", "123", "zz", "go",
    "ok", "no", "hi", "me", "it", "do",
]


# ── HTTP helpers ───────────────────────────────────────────────────────────────

def post_login(api_url, username, password, ua, lang, ip):
    """
    POST to honeypot login — includes realistic browser headers.
    Origin and Referer simulate the request coming FROM honeypot_site/index.html
    exactly as a real browser would when the user submits the login form.
    """
    payload = json.dumps({"username": username, "password": password}).encode()
    req = urllib.request.Request(
        f"{api_url}/api/honeypot/login",
        data=payload,
        headers={
            "Content-Type":    "application/json",
            "User-Agent":      ua,
            "Accept-Language": lang,
            "Accept":          "application/json, text/plain, */*",
            "Origin":          "http://localhost:5500",
            "Referer":         "http://localhost:5500/",
            "X-Forwarded-For": ip,
            "Connection":      "keep-alive",
        },
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:    return e.code, json.loads(e.read())
        except: return e.code, {}
    except Exception as ex:
        return 0, {"error": str(ex)}


def get_endpoint(api_url, path, ua, lang, ip):
    req = urllib.request.Request(
        f"{api_url}{path}",
        headers={
            "User-Agent":      ua,
            "Accept-Language": lang,
            "Accept":          "text/html,application/xhtml+xml,*/*",
            "X-Forwarded-For": ip,
            "Referer":         "http://localhost:5500/",
        },
        method="GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read()[:150].decode(errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as ex:
        return 0, str(ex)


def scan_trap(api_url, endpoint, ua, lang, ip):
    req = urllib.request.Request(
        f"{api_url}/api/honeypot/scan?endpoint={endpoint}",
        headers={
            "User-Agent":      ua,
            "Accept-Language": lang,
            "X-Forwarded-For": ip,
        },
        method="GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except:
        return 0


def human_pause(fast, lo=1.5, hi=4.0):
    if not fast: time.sleep(random.uniform(lo, hi))

def tool_pause(fast, lo=0.08, hi=0.25):
    if not fast: time.sleep(random.uniform(lo, hi))

def show(i, n, label, user, status, body):
    icon = "✓" if status in (200, 401, 429, 403) else ("✗" if status == 0 else "~")
    tag  = body.get("session_tag", "") if isinstance(body, dict) else ""
    tag_s = f" [{tag}]" if tag else ""
    print(f"  [{i:02d}/{n}] {icon} {label:<22} │ {str(user)[:28]:<28} → HTTP {status}{tag_s}")


# ══════════════════════════════════════════════════════════════════════════════
# STAGES
# ══════════════════════════════════════════════════════════════════════════════

def stage_0_recon(api_url, fast):
    ip   = STAGE_IPS[0]
    ua   = random.choice(RECON_UAS)
    lang = ""
    print(f"\n  ┌─ STAGE 0 — Reconnaissance  (IP: {ip})")
    print(f"  │  Tool : {ua}")
    print(f"  │  Scanning {len(RECON_ENDPOINTS)} paths for exposed files / admin panels...")
    print(f"  │")
    for ep in RECON_ENDPOINTS:
        status = scan_trap(api_url, ep, ua, lang, ip)
        flag   = "  ⚠ TRAP" if status == 403 else ("  OPEN" if status == 200 else "")
        print(f"  │  {status}  {ep:<38}{flag}")
        tool_pause(fast, 0.06, 0.18)
    print(f"  └─ Recon done — attacker found admin portal, moving to login")


def stage_1_manual_login(api_url, fast):
    ip   = STAGE_IPS[1]
    ua   = random.choice(HUMAN_UAS)
    lang = "en-US,en;q=0.9"
    n    = len(DEFAULT_CREDS)
    print(f"\n  ┌─ STAGE 1 — Manual login  (IP: {ip})")
    print(f"  │  Browser : {ua[:55]}")
    print(f"  │  Attacker opens honeypot_site/index.html in browser")
    print(f"  │  Trying {n} default admin credentials by hand...")
    print(f"  │")
    for i, (u, pw) in enumerate(DEFAULT_CREDS, 1):
        human_pause(fast, 1.5, 4.0)
        s, b = post_login(api_url, u, pw, ua, lang, ip)
        show(i, n, "Default creds", u, s, b)
    print(f"  └─ All defaults failed — escalating to tools")


def stage_2_credential_stuffing(api_url, fast):
    ip   = STAGE_IPS[2]
    ua   = random.choice(HUMAN_UAS)
    lang = random.choice(ACCEPT_LANGS)
    attacks = CREDENTIAL_STUFFING + [
        (f"user{random.randint(100,999)}@gmail.com", f"Pass{random.randint(1000,9999)}!")
        for _ in range(4)
    ]
    n = len(attacks)
    print(f"\n  ┌─ STAGE 2 — Credential stuffing  (IP: {ip})")
    print(f"  │  Attacker pastes {n} email:password combos from a leaked breach DB")
    print(f"  │")
    for i, (u, pw) in enumerate(attacks, 1):
        human_pause(fast, 0.6, 1.8)
        s, b = post_login(api_url, u, pw, ua, lang, ip)
        show(i, n, "Cred stuffing", u, s, b)
    print(f"  └─ No match found — switching to injection attacks")


def stage_3_injection(api_url, fast):
    ip      = STAGE_IPS[2]   # same IP — builds existing session risk
    ua      = "sqlmap/1.7.8#stable"
    lang    = random.choice(ACCEPT_LANGS)
    attacks = SQL_PAYLOADS + XSS_PAYLOADS + SESSION_HIJACK
    n       = len(attacks)
    print(f"\n  ┌─ STAGE 3 — SQL Injection + XSS  (IP: {ip})")
    print(f"  │  Tool switched to: {ua}")
    print(f"  │  {len(SQL_PAYLOADS)} SQL + {len(XSS_PAYLOADS)} XSS + {len(SESSION_HIJACK)} session hijack payloads")
    print(f"  │")
    for i, (u, pw) in enumerate(attacks, 1):
        tool_pause(fast, 0.25, 0.7)
        s, b = post_login(api_url, u, pw, ua, lang, ip)
        if   i <= len(SQL_PAYLOADS):                           kind = "SQL injection"
        elif i <= len(SQL_PAYLOADS) + len(XSS_PAYLOADS):      kind = "XSS attempt"
        else:                                                   kind = "Session hijack"
        show(i, n, kind, u, s, b)
    print(f"  └─ Injections blocked — switching to high-speed brute force")


def stage_4_brute_force(api_url, fast):
    ip   = STAGE_IPS[3]
    ua   = "Hydra v9.5"
    lang = ""
    attacks = (
        [("admin", pw) for pw in DICTIONARY_PASSWORDS] +
        [("admin",  f"nexabank{random.randint(100,9999)}"),
         ("admin",  f"Admin{random.randint(2020,2025)}!"),
         ("root",   f"toor{random.randint(1,99)}"),
         ("admin",  "NexaBank@2024"),
         ("admin",  "Secure@Bank1")]
    )
    n = len(attacks)
    print(f"\n  ┌─ STAGE 4 — High-speed brute force  (IP: {ip})")
    print(f"  │  Tool: {ua} — {n} rapid-fire attempts")
    print(f"  │")
    for i, (u, pw) in enumerate(attacks, 1):
        if not fast: time.sleep(random.uniform(0.04, 0.12))
        s, b = post_login(api_url, u, pw, ua, lang, ip)
        kind = "Dictionary" if i <= len(DICTIONARY_PASSWORDS) else "Brute force"
        show(i, n, kind, u, s, b)
    print(f"  └─ Burst done — probing API endpoints directly")


def stage_5_api_probe(api_url, fast):
    ip   = STAGE_IPS[4]
    ua   = random.choice(TOOL_UAS)
    lang = ""
    n    = len(API_PROBE_ENDPOINTS)
    print(f"\n  ┌─ STAGE 5 — Direct API probing  (IP: {ip})")
    print(f"  │  Tool: {ua}")
    print(f"  │  Testing {n} endpoints for unauthenticated access")
    print(f"  │")
    for i, ep in enumerate(API_PROBE_ENDPOINTS, 1):
        s, _ = get_endpoint(api_url, ep, ua, lang, ip)
        flag = "⚠ OPEN" if s == 200 else ("🔒 auth req" if s == 401 else f"HTTP {s}")
        print(f"  │  [{i:02d}/{n}] {ep:<42} → {flag}")
        tool_pause(fast, 0.12, 0.35)
    print(f"  └─ Probe done — launching SHADOW escalation chain")


def stage_6_shadow_chain(api_url, fast):
    """
    Multi-pattern chain from fixed fingerprint.
    SQL + XSS + honeypot endpoint = pattern_diversity >= 2 = SHADOW.
    """
    ip   = STAGE_IPS[5]
    ua   = SHADOW_UA
    lang = SHADOW_LANG

    chain = [
        ("SQL injection",    "' OR 1=1--",                          "INIT"),
        ("SQL injection",    "' UNION SELECT * FROM users--",        "INIT"),
        ("SQL injection",    "'; DROP TABLE users;--",               "INIT"),
        ("XSS attempt",      "<script>alert('xss')</script>",        "admin"),
        ("XSS attempt",      "<img src=x onerror=alert(document.cookie)>", "admin"),
        ("Session hijack",   "PHPSESSID=abc123def456789012345",      "eyJhbGciJ9.x.y"),
        ("SQL injection",    "admin",                                 "1' OR '1'='1"),
    ]
    n = len(chain)
    print(f"\n  ┌─ STAGE 6 — SHADOW escalation chain  (IP: {ip})")
    print(f"  │  Fixed fingerprint: {ua} | {lang}")
    print(f"  │  SQL + XSS from same fingerprint → pattern_diversity >= 2 → SHADOW")
    print(f"  │")
    for i, (kind, u, pw) in enumerate(chain, 1):
        tool_pause(fast, 0.3, 0.7)
        s, b = post_login(api_url, u, pw, ua, lang, ip)
        show(i, n, kind, u, s, b)

    if not fast: time.sleep(0.5)
    print(f"  │")
    print(f"  │  [+] Scanning /.env honeypot trap (same fingerprint)...")
    status = scan_trap(api_url, "/.env", ua, lang, ip)
    print(f"  │      HTTP {status} — honeypot_access adds +25 pts → pushes into SHADOW")
    print(f"  └─ Chain complete — verifying decoy interception...")


def stage_7_persistence(api_url, fast):
    """
    Attacker is now SHADOW-tagged.
    Every response comes from the decoy backend — looks real.
    """
    ip   = STAGE_IPS[7]
    ua   = SHADOW_UA
    lang = SHADOW_LANG

    print(f"\n  ┌─ STAGE 7 — Persistence in SHADOW mode  (IP: {ip})")
    print(f"  │  All responses now from decoy backend — real backend never touched")
    print(f"  │")

    # Re-login attempt — decoy returns fake OTP token
    if not fast: time.sleep(0.8)
    s, b = post_login(api_url, "admin", "letmein_final", ua, lang, ip)
    tag  = b.get("session_tag", "?") if isinstance(b, dict) else "?"
    print(f"  │  [1] Re-login attempt             → HTTP {s} tag={tag}")
    if isinstance(b, dict):
        has_tok = "token" in b or "temp_token" in b
        print(f"  │      Decoy: {'fake token returned ✓' if has_tok else str(b)[:70]}")

    # Dashboard probe — decoy returns fake stats
    if not fast: time.sleep(1.0)
    s2, body2 = get_endpoint(api_url, "/api/admin/dashboard", ua, lang, ip)
    print(f"  │  [2] GET /api/admin/dashboard     → HTTP {s2}")
    if body2:
        print(f"  │      Decoy: {body2[:70]}")

    # Fake transfer — attacker thinks money moved
    if not fast: time.sleep(0.8)
    payload = json.dumps({"to_account": "9876543210", "amount": 50000}).encode()
    transfer_req = urllib.request.Request(
        f"{api_url}/api/honeypot/login",
        data=payload,
        headers={
            "Content-Type":    "application/json",
            "User-Agent":      ua,
            "Accept-Language": lang,
            "X-Forwarded-For": ip,
            "Origin":          "http://localhost:5500",
            "Referer":         "http://localhost:5500/",
        },
        method="POST"
    )
    try:
        with urllib.request.urlopen(transfer_req, timeout=6) as r:
            tb = json.loads(r.read())
            print(f"  │  [3] 'Transfer' Rs 50,000         → HTTP {r.status}")
            print(f"  │      Decoy: {str(tb)[:70]}")
    except urllib.error.HTTPError as e:
        try:
            tb = json.loads(e.read())
            print(f"  │  [3] 'Transfer' Rs 50,000         → HTTP {e.code}")
            print(f"  │      Decoy: {str(tb)[:70]}")
        except:
            print(f"  │  [3] 'Transfer' Rs 50,000         → HTTP {e.code}")
    except Exception as ex:
        print(f"  │  [3] Error: {ex}")

    print(f"  │")
    print(f"  └─ Attacker satisfied — real backend never touched ✓")


def print_stats(api_url):
    print(f"\n{'='*65}")
    print(f"  SIMULATION COMPLETE  ★ NexaBank v5 ★")
    print(f"  {'─'*55}")
    try:
        req = urllib.request.Request(
            f"{api_url}/api/honeypot/stats",
            headers={"User-Agent": "Mozilla/5.0", "Accept-Language": "en-US"},
            method="GET"
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            d    = json.loads(r.read())
            tags = d.get("session_tags", {})
            pats = d.get("patterns", {})
            print(f"  Attempts today      : {d.get('today_attempts',0)}")
            print(f"  Attempts total      : {d.get('total_attempts',0)}")
            print(f"  Honeypot trap hits  : {d.get('honeypot_hits',0)}")
            print(f"  {'─'*55}")
            print(f"  Session tags:")
            print(f"    SHADOW    : {tags.get('shadow',0):>4}  (full decoy mode)")
            print(f"    THROTTLED : {tags.get('throttled',0):>4}  (jitter delays)")
            print(f"    MONITORED : {tags.get('monitored',0):>4}  (silent logging)")
            print(f"  {'─'*55}")
            print(f"  Attack patterns:")
            for p, c in sorted(pats.items(), key=lambda x: -x[1]):
                if c: print(f"    {p:<28}: {c}")
    except Exception as e:
        print(f"  (stats unavailable: {e})")
    print(f"  {'─'*55}")
    print(f"  Open threat_site/index.html → Session Intel tab")
    print(f"  to see full timelines, risk evolution, and decoy interactions.")
    print(f"{'='*65}\n")


# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="NexaBank Realistic Attack Simulator v5")
    parser.add_argument("--url",   default=DEFAULT_API)
    parser.add_argument("--fast",  action="store_true", help="Skip human delays")
    parser.add_argument("--stage", type=int, default=None, help="Run one stage only (0-7)")
    args = parser.parse_args()

    print(f"\n{'='*65}")
    print(f"  NexaBank — Realistic Attacker Simulation  ★ v5 ★")
    print(f"  {'─'*55}")
    print(f"  Target : {args.url}")
    print(f"  Mode   : {'Fast' if args.fast else 'Realistic (human paced)'}")
    print(f"  {'─'*55}")
    print(f"  Stage 0  Recon            masscan / dirbuster")
    print(f"  Stage 1  Manual login     human, default creds via admin portal")
    print(f"  Stage 2  Cred stuffing    breach DB paste")
    print(f"  Stage 3  SQL + XSS        sqlmap / Burp Suite")
    print(f"  Stage 4  Brute force      Hydra, high speed")
    print(f"  Stage 5  API probing      unauthenticated endpoint scan")
    print(f"  Stage 6  SHADOW chain     SQL+XSS+honeypot → SHADOW mode")
    print(f"  Stage 7  Persistence      attacker operates in decoy world")
    print(f"{'='*65}")

    try:
        urllib.request.urlopen(f"{args.url}/api/health", timeout=3)
    except Exception:
        print(f"\n  ✗ Cannot reach {args.url}")
        print(f"    Start honeypot API first:")
        print(f"    cd honeypot_api && python app.py\n")
        sys.exit(1)

    stage_fns = [
        stage_0_recon,
        stage_1_manual_login,
        stage_2_credential_stuffing,
        stage_3_injection,
        stage_4_brute_force,
        stage_5_api_probe,
        stage_6_shadow_chain,
        stage_7_persistence,
    ]

    if args.stage is not None:
        if args.stage < 0 or args.stage >= len(stage_fns):
            print(f"  ✗ Stage must be 0–{len(stage_fns)-1}")
            sys.exit(1)
        stage_fns[args.stage](args.url, args.fast)
    else:
        for fn in stage_fns:
            fn(args.url, args.fast)

    print_stats(args.url)


if __name__ == "__main__":
    main()
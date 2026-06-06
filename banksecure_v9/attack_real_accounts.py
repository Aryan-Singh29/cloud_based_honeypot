"""
Simulates a realistic attacker targeting analyst_4-looking accounts on the
honeypot portal — the kind of usernames a real attacker would try first
when they find an analyst_4 login panel.

Targets like "analyst_4", "bankanalyst_4", "threatops" appear in ThreatOps
Session Blocks as "Probe: attacker targeted this username" even if the
account doesn't exist in the bank DB — which is the realistic scenario.
If you seed an account with username "analyst_4" in the official DB, it will
show a genuine soft-lock ( Locked) in the Customers tab.

What this generates in ThreatOps:
  • Session Blocks tab — entries with analyst_4-looking usernames
  • Customers tab —  Locked on any matching seeded accounts
  • Attack Log — brute force → credential stuffing → SQL/XSS escalation chain
  • Multiple attacker fingerprints with different IPs/UAs

Usage:
    python attack_real_accounts.py
    python attack_real_accounts.py --url http://localhost:5001
    python attack_real_accounts.py --url http://your-ec2-ip --fast
    python attack_real_accounts.py --target analyst_4
"""

import sys, time, random, argparse, json
import urllib.request, urllib.error

# ── Honeypot target accounts — analyst_4-looking usernames ────────────────────────
# The honeypot logs these regardless of whether they exist in the real DB.
# If you seed an official_db user with username "analyst_4" or "bankanalyst_4",
# they will show as soft-locked in the Customers tab too.
TARGETS = [
    {"username": "analyst_4",          "email": "analyst_4@nexabank.com"},
    {"username": "bankanalyst_4",      "email": "bankanalyst_4@nexabank.com"},
    {"username": "threatops",      "email": "ops@nexabank.com"},
    {"username": "analyst_4istrator",  "email": "analyst_4istrator@nexabank.com"},
    {"username": "superanalyst_4",     "email": "superanalyst_4@nexabank.com"},
    # ★ Real ThreatOps analyst accounts — attacker probes these too
    # If these usernames exist in analyst_4_users DB, they get soft-locked
    # and must complete OTP reauth on next ThreatOps login.
    {"username": "analyst_4",      "email": "analyst4@nexabank.com"},
]

# ── Simulated attacker fingerprints (UA + Accept-Language pairs) ───────────────
# Each pair = distinct "device" = distinct risk session in ThreatOps
ATTACKER_PROFILES = [
    {
        "name": "Attacker-A (Chrome Windows, likely credential stuffing)",
        "ua":   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
        "lang": "ru-RU,ru;q=0.9",
        "ip":   "45.155.205.99",
    },
    {
        "name": "Attacker-B (sqlmap automated tool)",
        "ua":   "sqlmap/1.7.8#stable",
        "lang": "zh-CN,zh;q=0.9",
        "ip":   "103.42.91.17",
    },
    {
        "name": "Attacker-C (Python script, different VPN)",
        "ua":   "python-requests/2.31.0",
        "lang": "de-DE,de;q=0.9",
        "ip":   "91.108.4.129",
    },
]

# ── Realistic wrong passwords an attacker would guess ─────────────────────────
WRONG_PASSWORDS = [
    "password", "123456", "analyst_4123", "letmein", "qwerty",
    "Demo@123", "Demo@1234", "NexaBank1", "Harsh@1999", "Welcome1",
    "Secure@2024", "Bank@123", "Pass@word1", "analyst_4@2024", "Test1234!",
]

# ── Injection payloads (trigger SHADOW escalation) ────────────────────────────
SQL_PAYLOADS = [
    ("' OR '1'='1",      "anything"),
    ("analyst_4'--",          "guess123"),
    ("' OR 1=1--",        "password"),
    ("'; DROP TABLE users;--", "hack"),
    ("' UNION SELECT username,password FROM users--", "x"),
]
XSS_PAYLOADS = [
    ("<script>alert(document.cookie)</script>", "test"),
    ("<img src=x onerror=alert(1)>",            "analyst_4"),
]


# ── HTTP helper ────────────────────────────────────────────────────────────────
def post_login(url, username, password, ua, lang, ip):
    payload = json.dumps({"username": username, "password": password}).encode()
    req = urllib.request.Request(
        f"{url}/api/honeypot/login",
        data=payload,
        headers={
            "Content-Type":    "application/json",
            "User-Agent":      ua,
            "Accept-Language": lang,
            "Accept":          "application/json, */*",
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


def bar(risk):
    filled = int(min(risk, 100) / 5)
    color  = "\033[91m" if risk >= 80 else "\033[93m" if risk >= 60 else "\033[94m" if risk >= 40 else "\033[92m"
    return f"{color}{'█' * filled}{'░' * (20 - filled)}\033[0m {risk}/100"


def tag_color(tag):
    colors = {"SHADOW": "\033[91m", "THROTTLED": "\033[93m", "MONITORED": "\033[94m", "LEGIT": "\033[92m"}
    reset  = "\033[0m"
    return f"{colors.get(tag, '')}{tag}{reset}"


def show(step, total, label, username, status, body):
    tag  = body.get("session_tag", "") if isinstance(body, dict) else ""
    risk = body.get("risk_score", 0)   if isinstance(body, dict) else 0
    tag_s = f" → {tag_color(tag)}" if tag else ""
    print(f"    [{step:02d}/{total:02d}] {label:<26} │ @{username:<12} HTTP {status}{tag_s}  risk={risk}")


# ═══════════════════════════════════════════════════════════════════════════════
# ATTACK PHASES
# ═══════════════════════════════════════════════════════════════════════════════

def phase_brute_force(url, target, profile, fast):
    """Phase 1: brute-force wrong passwords on one target username."""
    un   = target["username"]
    ua   = profile["ua"]
    lang = profile["lang"]
    ip   = profile["ip"]
    passwords = random.sample(WRONG_PASSWORDS, min(6, len(WRONG_PASSWORDS)))
    n = len(passwords)

    print(f"\n  ┌─ Brute-force @{un}  ({profile['name']})")
    for i, pw in enumerate(passwords, 1):
        if not fast: time.sleep(random.uniform(0.4, 1.2))
        s, b = post_login(url, un, pw, ua, lang, ip)
        show(i, n, "Wrong password", un, s, b)
    print(f"  └─ {n} attempts logged")


def phase_credential_stuffing(url, targets, profile, fast):
    """Phase 2: try email:password combos from a 'leaked' list."""
    ua   = profile["ua"]
    lang = profile["lang"]
    ip   = profile["ip"]
    combos = [(t["email"], pw) for t in targets for pw in random.sample(WRONG_PASSWORDS, 3)]
    n = len(combos)
    print(f"\n  ┌─ Credential stuffing — {n} email:pass combos ({profile['name']})")
    for i, (email, pw) in enumerate(combos, 1):
        if not fast: time.sleep(random.uniform(0.2, 0.6))
        s, b = post_login(url, email, pw, ua, lang, ip)
        show(i, n, "Cred stuffing", email, s, b)
    print(f"  └─ Stuffing complete")


def phase_injection_shadow(url, target, profile, fast):
    """
    Phase 3: SQL + XSS injections from same fingerprint.
    After brute-force, adding SQL + XSS hits pattern_diversity >= 2 → SHADOW.
    This is what triggers the soft-lock on the real customer account.
    """
    un   = target["username"]
    ua   = profile["ua"]
    lang = profile["lang"]
    ip   = profile["ip"]
    payloads = SQL_PAYLOADS + XSS_PAYLOADS
    n = len(payloads)

    print(f"\n  ┌─ Injection chain → SHADOW escalation  (@{un}, {profile['name']})")
    final_tag = "LEGIT"
    for i, (inj_user, inj_pass) in enumerate(payloads, 1):
        if not fast: time.sleep(random.uniform(0.15, 0.5))
        kind = "SQL injection" if i <= len(SQL_PAYLOADS) else "XSS attempt"
        s, b = post_login(url, inj_user, inj_pass, ua, lang, ip)
        show(i, n, kind, inj_user[:18], s, b)
        final_tag = b.get("session_tag", final_tag) if isinstance(b, dict) else final_tag

    if final_tag == "SHADOW":
        print(f"  │")
        print(f"  │  \033[91m✓ SHADOW triggered\033[0m — @{un} soft-locked in official DB")
        print(f"  │    → ThreatOps: Session Blocks tab will show this within 15s")
        print(f"  │    → ThreatOps: Customers tab → @{un} shows 🔒 Locked")
    else:
        print(f"  │  ⚠ Final tag: {final_tag} (run again — risk accumulates per fingerprint)")
    print(f"  └─ Injection chain done")


def check_health(url):
    try:
        urllib.request.urlopen(f"{url}/api/health", timeout=3)
        return True
    except Exception:
        return False


def print_summary(url):
    print(f"\n{'═'*65}")
    print(f"  ATTACK SIMULATION COMPLETE")
    print(f"  {'─'*55}")
    try:
        req = urllib.request.Request(
            f"{url}/api/honeypot/stats",
            headers={"User-Agent": "Mozilla/5.0", "Accept-Language": "en-US"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            d    = json.loads(r.read())
            tags = d.get("session_tags", {})
            pats = d.get("patterns", {})
            print(f"  Total attempts      : {d.get('total_attempts', 0)}")
            print(f"  Today's attempts    : {d.get('today_attempts', 0)}")
            print(f"  Honeypot trap hits  : {d.get('honeypot_hits', 0)}")
            print(f"  {'─'*55}")
            print(f"  Session tags now:")
            print(f"    SHADOW    : {tags.get('shadow',    0):>4}  (trapped in decoy world)")
            print(f"    THROTTLED : {tags.get('throttled', 0):>4}  (jitter delays active)")
            print(f"    MONITORED : {tags.get('monitored', 0):>4}  (silent logging)")
            print(f"  {'─'*55}")
            print(f"  Top attack patterns:")
            for p, c in sorted(pats.items(), key=lambda x: -x[1]):
                if c: print(f"    {p:<28}: {c}")
    except Exception as e:
        print(f"  (stats unavailable: {e})")
    print(f"  {'─'*55}")
    print(f"  Next steps:")
    print(f"    → Open ThreatOps → Session Blocks tab (auto-refreshes 15s)")
    print(f"    → Open ThreatOps → Customers tab → check for 🔒 Locked accounts")
    print(f"    → Open honeypot_site/index.html in browser → same machine →")
    print(f"      type any credential → page redirects to fake analyst_4 dashboard")
    print(f"{'═'*65}\n")


# ═══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="BankSecure v6 — Demo Attack Script")
    parser.add_argument("--url",    default="http://localhost:5001", help="Honeypot API base URL")
    parser.add_argument("--fast",   action="store_true",             help="Skip realistic delays")
    parser.add_argument("--target", default=None,
                        help="Attack one user: analyst_4 | bankanalyst_4 | threatops | analyst_4istrator | superanalyst_4")
    args = parser.parse_args()

    print(f"\n{'═'*65}")
    print(f"  BankSecure v6 — Realistic Account Attack Demo")
    print(f"  {'─'*55}")
    print(f"  Target API : {args.url}")
    print(f"  Mode       : {'Fast (no delays)' if args.fast else 'Realistic (human-paced)'}")
    print(f"  {'─'*55}")
    print(f"  What this does:")
    print(f"    Phase 1 — Brute-force wrong passwords on target accounts")
    print(f"    Phase 2 — Credential stuffing with leaked email:pass combos")
    print(f"    Phase 3 — SQL + XSS injections → SHADOW escalation → soft-lock")
    print(f"  {'─'*55}")
    print(f"  What appears in ThreatOps:")
    print(f"    • Session Blocks with analyst_4-looking usernames (@analyst_4, @bankanalyst_4, @threatops)")
    print(f"    • Customers tab shows 🔒 Locked on any matching official DB accounts")
    print(f"    • Attack log shows SQL injection + XSS patterns with realistic attacker IPs")
    print(f"    • Multiple attacker sessions with different IPs/UAs")
    print(f"{'═'*65}")

    if not check_health(args.url):
        print(f"\n  ✗ Cannot reach {args.url}")
        print(f"    Start the honeypot API first:")
        print(f"    cd honeypot_api && python app.py\n")
        sys.exit(1)

    print(f"\n  ✓ API reachable — starting attack simulation...\n")

    # Filter targets
    targets = TARGETS
    if args.target:
        targets = [t for t in TARGETS if t["username"] == args.target]
        if not targets:
            print(f"  ✗ Unknown target '{args.target}'. Valid: harsh99 | aryan22 | sudhansu")
            sys.exit(1)

    # ── Phase 1: Brute force each target with Attacker-A ──────────────────────
    print(f"\n{'─'*65}")
    print(f"  PHASE 1 — Brute Force (wrong passwords, builds session fingerprint)")
    print(f"{'─'*65}")
    for target in targets:
        phase_brute_force(args.url, target, ATTACKER_PROFILES[0], args.fast)
        if not args.fast: time.sleep(0.5)

    # ── Phase 2: Credential stuffing with Attacker-B ──────────────────────────
    print(f"\n{'─'*65}")
    print(f"  PHASE 2 — Credential Stuffing (email:pass from breach database)")
    print(f"{'─'*65}")
    phase_credential_stuffing(args.url, targets, ATTACKER_PROFILES[1], args.fast)

    # ── Phase 3: Injection + SHADOW — one session per target ──────────────────
    print(f"\n{'─'*65}")
    print(f"  PHASE 3 — SQL + XSS Injection → SHADOW Escalation → Soft Lock")
    print(f"{'─'*65}")
    # Use Attacker-A again (same fingerprint as Phase 1 → risk accumulates)
    for target in targets:
        phase_injection_shadow(args.url, target, ATTACKER_PROFILES[0], args.fast)
        if not args.fast: time.sleep(1.0)

    print_summary(args.url)


if __name__ == "__main__":
    main()
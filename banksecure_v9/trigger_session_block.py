"""
trigger_session_block.py
========================
Sends the exact combination of requests needed to push a session to
risk >= 80 AND pass pattern_diversity_check (>= 2 distinct attack types).

After running this, the Session Blocks tab in ThreatOps will show a new
entry within 15 seconds (auto-refresh) or immediately if you click the tab.

Usage:
    python trigger_session_block.py
    python trigger_session_block.py --url http://localhost:5001
    python trigger_session_block.py --url http://localhost:5001 --user threatops
"""

import sys, time, json, argparse, urllib.request, urllib.error

# ── Risk math (mirrors shared/config.py) ─────────────────────────────────────
# brute_force:   10 * 0.55 = 5  pts per attempt   → need ~16 hits alone
# sql_injection: 50 * 0.95 = 47 pts ONE shot
# xss_attempt:   40 * 0.90 = 36 pts ONE shot
# Total with SQL+XSS = 83 pts  →  clears 80 in 2 requests
# pattern_diversity = {"brute_force","sql_injection"} → len=2 → passes ✓

def post(url, path, body, ua, ip):
    data = json.dumps(body).encode()
    req  = urllib.request.Request(
        f"{url}{path}", data=data,
        headers={
            "Content-Type":    "application/json",
            "User-Agent":      ua,
            "Accept-Language": "en-US,en;q=0.9",
            "X-Forwarded-For": ip,
            "Origin":          "http://localhost:5500",
            "Referer":         "http://localhost:5500/",
        }, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:    return e.code, json.loads(e.read())
        except: return e.code, {}
    except Exception as ex:
        return 0, {"error": str(ex)}

def get(url, path, ua, ip):
    req = urllib.request.Request(
        f"{url}{path}",
        headers={"User-Agent": ua, "X-Forwarded-For": ip},
        method="GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except:
        return 0

def bar(risk):
    filled = int(risk / 5)
    color  = "\033[91m" if risk >= 80 else "\033[93m" if risk >= 60 else "\033[94m" if risk >= 40 else "\033[92m"
    return f"{color}{'█' * filled}{'░' * (20 - filled)}\033[0m {risk}/100"

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url",  default="http://localhost:5001")
    parser.add_argument("--user", default="threatops",
                        help="Username to target (use a real seeded username)")
    args = parser.parse_args()

    UA  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0"   # same UA = same fingerprint
    IP  = "45.155.205.99"   # fake attacker IP
    URL = args.url
    USERNAME = args.user

    print(f"\n{'='*58}")
    print(f"  Session Block Trigger")
    print(f"  Target : {URL}")
    print(f"  User   : {USERNAME}")
    print(f"{'='*58}")

    # ── Health check ──────────────────────────────────────────────────────────
    try:
        urllib.request.urlopen(f"{URL}/api/health", timeout=3)
    except Exception:
        print(f"\n  ✗ Cannot reach {URL}")
        print(f"    Make sure honeypot API is running:  python honeypot_api/app.py\n")
        sys.exit(1)

    risk = 0

    # ── Step 1: 2 brute-force attempts (establishes session fingerprint) ──────
    print(f"\n  Step 1 — Brute-force (establishes session fingerprint)")
    for i in range(2):
        s, b = post(URL, "/api/honeypot/login",
                    {"username": USERNAME, "password": f"wrong{i+1}"},
                    UA, IP)
        risk = b.get("risk_score", risk)
        tag  = b.get("session_tag", "?")
        print(f"    [{i+1}/2] HTTP {s}  tag={tag}  {bar(risk)}")
        time.sleep(0.3)

    # ── Step 2: SQL injection (adds ~47 pts + 2nd pattern type) ──────────────
    print(f"\n  Step 2 — SQL injection (adds ~47 pts, pattern_diversity = 2)")
    s, b = post(URL, "/api/honeypot/login",
                {"username": "' OR '1'='1", "password": "hack"},
                UA, IP)
    risk = b.get("risk_score", risk)
    tag  = b.get("session_tag", "?")
    print(f"    HTTP {s}  tag={tag}  {bar(risk)}")
    time.sleep(0.3)

    # ── Step 3: XSS (if still under 80, this pushes it over) ─────────────────
    if risk < 80:
        print(f"\n  Step 3 — XSS attempt (adds ~36 pts, ensures risk >= 80)")
        s, b = post(URL, "/api/honeypot/login",
                    {"username": "<script>alert(1)</script>", "password": "x"},
                    UA, IP)
        risk = b.get("risk_score", risk)
        tag  = b.get("session_tag", "?")
        print(f"    HTTP {s}  tag={tag}  {bar(risk)}")
        time.sleep(0.3)
    else:
        print(f"\n  Step 3 — Skipped (risk already {risk} >= 80)")
        tag = b.get("session_tag", tag)

    # ── Result ────────────────────────────────────────────────────────────────
    print(f"\n{'='*58}")
    if tag == "SHADOW" or risk >= 80:
        print(f"  ✓ SUCCESS  — Session Block triggered!")
        print(f"  Risk score : {risk}/100")
        print(f"  Tag        : {tag}")
        print(f"\n  The Session Blocks tab will update within 15 seconds.")
        print(f"  Or click the tab now — it refreshes on click.")
        print(f"\n  Username soft-locked: @{USERNAME}")
        print(f"  (Go to Customers tab → find @{USERNAME} → should show 🔒 Locked)")
    else:
        print(f"  ⚠ Risk reached {risk} — tag is {tag}")
        print(f"  If still not showing, run again (same fingerprint = risk accumulates)")
    print(f"{'='*58}\n")

if __name__ == "__main__":
    main()

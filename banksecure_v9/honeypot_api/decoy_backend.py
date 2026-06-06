"""
BankSecure — Decoy Backend  ★ v5 NEW

Generates deterministic, convincing fake bank data per attacker session.
NEVER touches real collections. All data is seeded from session_id so the
attacker sees a consistent fake world across multiple requests.

Same session_id → same fake name, balance, account, transactions.
Attackers cannot detect the deception by probing for inconsistencies.
"""

import random
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from flask import jsonify, request
from shared.db import session_events
from shared.utils import now


class DecoyBackend:
    """
    Deterministic fake bank data generator.
    Seed is derived from session_id — all outputs are reproducible.
    """

    FAKE_NAMES = [
        "James Holloway", "Priya Nair", "David Chen", "Sofia Mendes",
        "Ravi Kumar", "Anjali Sharma", "Michael Torres", "Fatima Al-Hassan",
        "Yusuf Patel", "Neha Gupta", "Chris Okonkwo", "Sara Johansson",
    ]
    FAKE_BANKS = ["HDFC Bank", "ICICI Bank", "Axis Bank", "SBI", "Kotak Bank"]
    FAKE_DESCRIPTIONS = [
        "UPI Transfer", "NEFT", "ATM Withdrawal", "Online Purchase",
        "Bill Payment", "EMI Debit", "Salary Credit", "Recharge",
        "Insurance Premium", "Mutual Fund SIP",
    ]

    def __init__(self, session_id: str):
        seed = int(hashlib.md5(session_id.encode()).hexdigest(), 16) % (2**32)
        self.rng = random.Random(seed)
        self._user = None   # cached so the same user is returned every call

    def _base_user(self) -> dict:
        if self._user:
            return self._user
        name = self.rng.choice(self.FAKE_NAMES)
        first = name.split()[0].lower()
        num   = self.rng.randint(10, 99)
        self._user = {
            "name":       name,
            "username":   f"{first}{num}",
            "account_no": str(self.rng.randint(1000000000, 9999999999)),
            "balance":    round(self.rng.uniform(12000, 85000), 2),
            "email":      f"{first}.{name.split()[-1].lower()}@example.com",
            "phone":      f"+91{self.rng.randint(7000000000, 9999999999)}",
        }
        return self._user

    def fake_user(self) -> dict:
        return dict(self._base_user())

    def fake_transactions(self, n: int = 10) -> list:
        user = self._base_user()
        txns = []
        ts   = now()
        for i in range(n):
            amount = round(self.rng.uniform(50, 8000), 2)
            ttype  = self.rng.choice(["debit", "credit"])
            txns.append({
                "id":           f"TXN{self.rng.randint(100000, 999999)}",
                "amount":       amount,
                "type":         ttype,
                "description":  self.rng.choice(self.FAKE_DESCRIPTIONS),
                "from_account": user["account_no"] if ttype == "debit" else str(self.rng.randint(1000000000, 9999999999)),
                "to_account":   str(self.rng.randint(1000000000, 9999999999)) if ttype == "debit" else user["account_no"],
                "bank":         self.rng.choice(self.FAKE_BANKS),
                "created_at":   (ts - timedelta(days=i, hours=self.rng.randint(0, 23))).isoformat(),
            })
        return txns

    def fake_dashboard(self) -> dict:
        user = self.fake_user()
        return {
            **user,
            "monthly_spending": round(self.rng.uniform(5000, 25000), 2),
            "transactions":     self.fake_transactions(),
        }

    def fake_transfer_success(self, amount) -> dict:
        user    = self._base_user()
        new_bal = round(user["balance"] - float(amount), 2)
        return {
            "message":     "Transfer successful",
            "new_balance": max(0, new_bal),
            "ref_id":      f"REF{self.rng.randint(1000000, 9999999)}",
            "timestamp":   now().isoformat(),
        }

    def fake_admin_users(self, n: int = 50) -> list:
        """Fake user database export — attackers think they dumped the DB."""
        users = []
        for _ in range(n):
            name  = self.rng.choice(self.FAKE_NAMES)
            first = name.split()[0].lower()
            users.append({
                "id":         secrets.token_hex(12),
                "name":       name,
                "username":   f"{first}{self.rng.randint(10, 999)}",
                "email":      f"{first}@example.com",
                "account_no": str(self.rng.randint(1000000000, 9999999999)),
                "balance":    round(self.rng.uniform(1000, 100000), 2),
                "created_at": (now() - timedelta(days=self.rng.randint(1, 500))).isoformat(),
            })
        return users

    def fake_token(self) -> str:
        """Fake auth token — looks real, tracked for follow-up intelligence."""
        return "DECOY_" + secrets.token_hex(24)

    def fake_otp_response(self) -> dict:
        # ★ FIX: session_tag MUST be included so frontend JS redirects.
        # Without this the attacker sees "incorrect credentials" because
        # the middleware intercepts SHADOW sessions BEFORE the login route
        # runs — so app.py's session_tag return never fires for SHADOW.
        return {
            "message":     "OTP sent to your registered email",
            "email_hint":  "h***@gmail.com",
            "temp_token":  self.fake_token(),
            "otp_channel": "email",
            "session_tag": "SHADOW",
        }


# ── Decoy response dispatcher ─────────────────────────────────────────────────

def log_decoy_interaction(session_id: str, endpoint: str, body_excerpt: str = ""):
    """Log every attacker action in SHADOW mode for intelligence collection."""
    session_events.insert_one({
        "session_id":    session_id,
        "event":         "decoy_interaction",
        "path":          endpoint,
        "detail":        f"SHADOW request to {endpoint}",
        "payload":       body_excerpt[:300] if body_excerpt else "",
        "in_decoy_mode": True,
        "timestamp":     now(),
    })


def build_decoy_response(session_id: str, path: str, req) -> object:
    """
    Central dispatcher: returns convincing fake responses for any endpoint.
    Called by the before_request middleware when session_tag == SHADOW.
    Never touches real collections.
    """
    decoy = DecoyBackend(session_id)

    # Log the interaction for telemetry
    body_excerpt = ""
    try:
        if req.is_json:
            body_excerpt = str(req.json)[:200]
    except:
        pass
    log_decoy_interaction(session_id, path, body_excerpt)

    # ★ FIX Bug 2: Log SHADOW login attempts to attempts collection
    # so they appear in the ThreatOps Attack Log.
    # The middleware intercepts BEFORE honeypot_login() runs, so
    # attempts.insert_one() in that route never fires for SHADOW sessions.
    if "login" in path.lower() and req.method == "POST":
        try:
            import hashlib
            from shared.db import attempts as _attempts
            from shared.utils import parse_platform, parse_browser
            from shared.classifiers import classify
            d        = req.json or {}
            username = d.get("username", "")
            password = d.get("password", "")
            ua       = req.headers.get("User-Agent", "")
            lang     = req.headers.get("Accept-Language", "")
            pattern  = classify(username, password)
            _attempts.insert_one({
                "ip":                  req.remote_addr,
                "username":            username,
                "password":            hashlib.sha256(password.encode()).hexdigest(),
                "password_raw_length": len(password),
                "user_agent":          ua,
                "accept_language":     lang,
                "platform":            parse_platform(ua),
                "browser":             parse_browser(ua),
                "pattern":             pattern,
                "attempt_no":          0,
                "timestamp":           now(),
                "country":             "Unknown",
                "session_id":          session_id,
                "risk_score":          100,
                "session_tag":         "SHADOW",
                "action_taken":        "Session Invalidated",
                "session_triggered":   True,
                "is_high_rate":        False,
                "in_decoy_mode":       True,   # ★ marks this as a decoy-intercepted attempt
            })
        except Exception as _e:
            print(f"[DECOY] attempt log failed: {_e}")

    # ── Route matching ─────────────────────────────────────────────────────────
    p = path.lower()

    if "register" in p:
        return jsonify({
            "message":    "Account created successfully",
            "account_no": str(random.randint(1000000000, 9999999999))
        }), 201

    if "login" in p and req.method == "POST":
        return jsonify(decoy.fake_otp_response())

    if "verify-otp" in p or "verify_otp" in p:
        user = decoy.fake_user()
        return jsonify({
            "token":      decoy.fake_token(),
            "name":       user["name"],
            "account_no": user["account_no"],
            "balance":    user["balance"],
        })

    if "dashboard" in p:
        return jsonify(decoy.fake_dashboard())

    if "transfer" in p and req.method == "POST":
        amount = 0
        try:
            amount = float((req.json or {}).get("amount", 1000))
        except:
            pass
        return jsonify(decoy.fake_transfer_success(amount))

    if "users/export" in p or "export" in p:
        users = decoy.fake_admin_users(50)
        return jsonify({"users": users, "total": len(users), "exported_at": now().isoformat()})

    if "delete" in p:
        return jsonify({"message": "User deleted successfully."})

    if "admin" in p and "login" in p:
        return jsonify({"token": decoy.fake_token(), "username": "admin", "message": "Welcome to ThreatOps"})

    if "admin/dashboard" in p:
        return jsonify({
            "stats": {
                "total_attacks":   random.randint(100, 5000),
                "today_attacks":   random.randint(10, 200),
                "total_customers": random.randint(500, 5000),
                "total_txns":      random.randint(1000, 50000),
                "session_blocks":  random.randint(5, 50),
            },
            "recent_attacks": [],
        })

    if "customers" in p or "users" in p:
        return jsonify(decoy.fake_admin_users(20))

    if "transactions" in p:
        return jsonify(decoy.fake_transactions(20))

    # Fallback — generic OK
    return jsonify({"status": "ok", "message": "Request processed."})
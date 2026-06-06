"""
BankSecure — Seed Script  (Python 3.12)  ★ v5 — ADAPTIVE ISOLATION ★

CHANGES FROM v4:
  ✦ Clears banksecure_decoy DB (new decoy collection for SHADOW sessions)
  ✦ New v5 indexes added:
      attacker_sessions: session_tag, confidence_score, ml_boosted_at
      session_events:    in_decoy_mode, event type
      blocked_sessions:  type field (soft_lock vs hard block)
  ✦ blocked_sessions now cleared properly — no old hard-block records
    interfering with the new soft_lock type field
  ✦ Seed users updated with security_flag fields pre-cleared
  ✦ No IP blocking in blocked_ips — that table is unused in v5

Demo accounts (password: Demo@1234):
  harsh99  | Acc: 8947403847 | Rs. 50,000
  aryan22  | Acc: 7632910485 | Rs. 75,000
  sudhansu | Acc: 3318490217 | Rs. 30,000
"""

import os, sys, random
from datetime import datetime, timedelta, timezone
from dotenv   import load_dotenv
from pymongo  import MongoClient

load_dotenv()

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

client   = MongoClient(os.environ.get("MONGO_URI", "mongodb://localhost:27017"))
off_db   = client["banksecure_official"]
hp_db    = client["banksecure_honeypot"]
decoy_db = client["banksecure_decoy"]       # ★ v5: new decoy DB


def now():
    return datetime.now(timezone.utc)


def bcrypt_hash(pw):
    try:
        import bcrypt
        return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
    except ImportError:
        import hashlib
        print("  [warn] bcrypt not installed — using SHA-256 for demo passwords")
        return hashlib.sha256(pw.encode()).hexdigest()


print("\n" + "="*62)
print("  NexaBank — Seed Script  ★ v5 — Adaptive Isolation ★")
print("="*62)

# ── 1. Clear previous data ─────────────────────────────────────────────────────
print("\n[1/4] Clearing previous demo data...")

# Official DB
for col in ["users", "sessions", "transactions", "otp_tokens",
            "pending_auth", "blocked_sessions"]:
    r = off_db[col].delete_many({})
    print(f"  cleared official/{col}: {r.deleted_count} docs")

# Honeypot DB
hp_collections = [
    "login_attempts",
    "attacker_sessions",
    "session_events",
    "honeypot_hits",
    "ml_analysis",
    "admin_sessions",
]
for col in hp_collections:
    r = hp_db[col].delete_many({})
    print(f"  cleared honeypot/{col}: {r.deleted_count} docs")

# ★ v5: clear decoy DB
for col in ["fake_users", "fake_transactions"]:
    r = decoy_db[col].delete_many({})
    print(f"  cleared decoy/{col}: {r.deleted_count} docs")

print("  done.")

# ── 2. Build indexes ───────────────────────────────────────────────────────────
print("\n[2/4] Building indexes...")

# attacker_sessions
hp_db["attacker_sessions"].create_index(
    [("fingerprint", 1), ("active", 1), ("last_seen", -1)], name="fp_active_time"
)
hp_db["attacker_sessions"].create_index(
    [("session_id", 1)], name="session_id"
)
hp_db["attacker_sessions"].create_index(
    [("risk_score", -1)], name="risk_score_desc"
)
hp_db["attacker_sessions"].create_index(
    [("session_tag", 1), ("last_seen", -1)], name="tag_time"   # ★ v5
)
hp_db["attacker_sessions"].create_index(
    [("ml_boosted_at", 1)], name="ml_boosted_at"               # ★ v5: idempotency
)
hp_db["attacker_sessions"].create_index(
    [("confidence_score", -1)], name="confidence"              # ★ v5
)

# session_events
hp_db["session_events"].create_index(
    [("session_id", 1), ("timestamp", 1)], name="session_timeline"
)
hp_db["session_events"].create_index(
    [("event", 1), ("timestamp", -1)], name="event_time"
)
hp_db["session_events"].create_index(
    [("in_decoy_mode", 1), ("timestamp", -1)], name="decoy_events"  # ★ v5
)

# honeypot_hits
hp_db["honeypot_hits"].create_index([("endpoint", 1)], name="endpoint")
hp_db["honeypot_hits"].create_index([("timestamp", -1)], name="time_desc")

# login_attempts
hp_db["login_attempts"].create_index([("timestamp", -1)], name="time_desc")
hp_db["login_attempts"].create_index([("session_id", 1)], name="session_id")
hp_db["login_attempts"].create_index([("pattern", 1)], name="pattern")
hp_db["login_attempts"].create_index(
    [("session_tag", 1), ("timestamp", -1)], name="tag_time"    # ★ v5
)

# blocked_sessions
off_db["blocked_sessions"].create_index(
    [("user_id", 1), ("active", 1), ("type", 1)], name="uid_active_type"  # ★ v5: type field
)
off_db["blocked_sessions"].create_index(
    [("username", 1), ("active", 1)], name="username_active"
)
off_db["blocked_sessions"].create_index(
    [("blocked_at", -1)], name="time_desc"
)

print("  all indexes created OK")

# ── 3. Create demo bank users ──────────────────────────────────────────────────
print("\n[3/4] Creating demo bank users...")

USERS = [
    {
        "name":       "Harsh Kumar Singh",
        "username":   "harsh99",
        "email":      "harsh@gmail.com",
        "phone":      "+919876543210",
        "account_no": "8947403847",
        "balance":    50000,
    },
    {
        "name":       "Aryan Sharma",
        "username":   "aryan22",
        "email":      "aryan@gmail.com",
        "phone":      "+919123456789",
        "account_no": "7632910485",
        "balance":    75000,
    },
    {
        "name":       "Sudhansu Pradhan",
        "username":   "sudhansu",
        "email":      "sudhansu@gmail.com",
        "phone":      "+919988776655",
        "account_no": "3318490217",
        "balance":    30000,
    },
]

for u in USERS:
    u["password"]        = bcrypt_hash("Demo@1234")
    u["created_at"]      = now() - timedelta(days=random.randint(30, 180))
    # ★ v5: pre-clear all security flag fields so fresh seed is clean
    u["require_reauth"]  = False
    u["security_flag"]   = None
    off_db["users"].insert_one(u)
    print(f"  ✓ {u['username']} ({u['account_no']}) — Rs. {u['balance']:,}")

# ── 4. Seed transaction history ────────────────────────────────────────────────
print("\n[4/4] Seeding transaction history...")

n          = now()
user_names = {u["account_no"]: u["name"] for u in USERS}

TRANSACTIONS = [
    {"from": "8947403847", "to": "7632910485", "amount": 5000,  "ago": timedelta(hours=3),   "desc": "Rent split"},
    {"from": "7632910485", "to": "3318490217", "amount": 2000,  "ago": timedelta(hours=10),  "desc": "Lunch money"},
    {"from": "3318490217", "to": "8947403847", "amount": 1500,  "ago": timedelta(days=1),    "desc": "Movie tickets"},
    {"from": "8947403847", "to": "3318490217", "amount": 3000,  "ago": timedelta(days=3),    "desc": "Book purchase"},
    {"from": "7632910485", "to": "8947403847", "amount": 10000, "ago": timedelta(days=5),    "desc": "Project payment"},
    {"from": "3318490217", "to": "7632910485", "amount": 500,   "ago": timedelta(days=7),    "desc": "Coffee"},
    {"from": "8947403847", "to": "7632910485", "amount": 1200,  "ago": timedelta(days=10),   "desc": "Groceries share"},
    {"from": "7632910485", "to": "3318490217", "amount": 8000,  "ago": timedelta(days=14),   "desc": "Monthly dues"},
    {"from": "3318490217", "to": "8947403847", "amount": 2500,  "ago": timedelta(days=20),   "desc": "Birthday gift"},
    {"from": "8947403847", "to": "3318490217", "amount": 4000,  "ago": timedelta(days=25),   "desc": "Repair costs"},
]

for txn in TRANSACTIONS:
    off_db["transactions"].insert_one({
        "from_account": txn["from"],
        "to_account":   txn["to"],
        "amount":       txn["amount"],
        "from_name":    user_names[txn["from"]],
        "to_name":      user_names[txn["to"]],
        "description":  txn["desc"],
        "created_at":   n - txn["ago"],
    })

print(f"  ✓ {len(TRANSACTIONS)} transactions created")

# ── Summary ────────────────────────────────────────────────────────────────────
print(f"""
{'='*62}
  SEED COMPLETE  ★ v5 — Adaptive Isolation ★

  Demo Accounts  (password: Demo@1234)
  ──────────────────────────────────────
  harsh99  | Acc: 8947403847 | Rs. 50,000
  aryan22  | Acc: 7632910485 | Rs. 75,000
  sudhansu | Acc: 3318490217 | Rs. 30,000

  New v5 Collections & Indexes:
  ──────────────────────────────────────
  honeypot/attacker_sessions  — session_tag, confidence_score, ml_boosted_at
  honeypot/session_events     — in_decoy_mode flag indexed
  honeypot/login_attempts     — session_tag field indexed
  official/blocked_sessions   — type field (soft_lock vs hard block)
  decoy/fake_users            — cleared (populated by DecoyBackend per session)
  decoy/fake_transactions     — cleared

  Architecture:
  ──────────────────────────────────────
  IP blocking         : DISABLED
  Real session kill   : DISABLED (soft lock + require_reauth only)
  Session tags        : LEGIT / MONITORED / THROTTLED / SHADOW
  Fingerprint         : UA + accept-language (no username — v4 bug fixed)
  Escalation guards   : hit_count threshold per tier
  Confidence scoring  : enabled
  Risk decay          : -2 to -5 pts/hr background thread
  Decoy backend       : deterministic per session_id
  ML boost            : idempotent ({6}h window per session)

  To generate demo attack data:
    python honeypot_api/run_demo_attacks.py

  To run ML analysis:
    python honeypot_api/ml_analyser.py

{'='*62}
""".format(6))

if "--demo-attacks" in sys.argv:
    print("\n[BONUS] Running demo attack simulation...")
    import subprocess
    try:
        result = subprocess.run(
            [sys.executable, "honeypot_api/run_demo_attacks.py"],
            capture_output=True, text=True, timeout=90
        )
        print(result.stdout)
        if result.returncode != 0:
            print(f"  [warn] exit code {result.returncode}")
            print(result.stderr[:300])
    except Exception as e:
        print(f"  [warn] Could not run demo attacks: {e}")

"""
BankSecure — Shared DB  ★ v5
Single MongoClient instance + all collection references.
Import db_hp / db_off / collections from here everywhere.
"""

from pymongo import MongoClient
from shared.config import MONGO_URI

client = MongoClient(MONGO_URI)

# ── Databases ──────────────────────────────────────────────────────────────────
db_hp  = client["banksecure_honeypot"]
db_off = client["banksecure_official"]
db_decoy = client["banksecure_decoy"]      # ★ v5: separate decoy DB

# ── Honeypot collections ───────────────────────────────────────────────────────
attempts       = db_hp["login_attempts"]
atk_sessions   = db_hp["attacker_sessions"]
honeypot_hits  = db_hp["honeypot_hits"]
session_events = db_hp["session_events"]
admin_sessions = db_hp["admin_sessions"]
admin_users    = db_hp["admin_users"]          # ★ v6: multi-admin accounts
ml_analysis    = db_hp["ml_analysis"]

# ── Official collections ───────────────────────────────────────────────────────
users            = db_off["users"]
sessions         = db_off["sessions"]
pending_auth     = db_off["pending_auth"]
txns             = db_off["transactions"]
blocked_sessions = db_off["blocked_sessions"]
otp_col          = db_off["otp_tokens"]

# ── Decoy collections (never contains real data) ──────────────────────────────
decoy_users = db_decoy["fake_users"]
decoy_txns  = db_decoy["fake_transactions"]

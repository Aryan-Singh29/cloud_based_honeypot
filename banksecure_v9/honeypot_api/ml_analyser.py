"""
BankSecure â€” ML Analyser  (Python 3.12)  ” ADAPTIVE ISOLATION 

FEATURES (8 behavioural features per IP):
  [0] attempt_count    â€” total attempts in window
  [1] unique_usernames â€” distinct usernames tried
  [2] avg_pw_length    â€” mean password length
  [3] time_spread_s    â€” seconds between first and last attempt
  [4] night_ratio      â€” fraction at night (22:00â€“05:59 UTC)
  [5] admin_ratio      â€” fraction using privileged usernames
  [6] sql_ratio        â€” fraction with SQL injection keywords
  [7] xss_ratio        â€” fraction with XSS payloads


REQUIREMENTS:
  scikit-learn>=1.4.0
  numpy>=1.26.0
  pymongo>=4.0.0
  python-dotenv>=1.0.0
"""

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone

import numpy as np
from dotenv import load_dotenv
from pymongo import MongoClient
from sklearn.ensemble import IsolationForest

load_dotenv()

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from shared.config import (
    MONGO_URI, SESSION_BLOCK_RISK, SESSION_THROTTLE_RISK, CONFIDENCE,
)
from shared.risk_engine import tag_from_risk, action_from_risk, status_from_risk

client    = MongoClient(MONGO_URI)
hp_db     = client["banksecure_honeypot"]
attempts  = hp_db["login_attempts"]
atk_sess  = hp_db["attacker_sessions"]
ml_col    = hp_db["ml_analysis"]
ml_samples= hp_db["ml_feature_samples"]
sess_evts = hp_db["session_events"]

# â”€â”€ Config â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
ADMIN_USERNAMES = {
    "admin", "administrator", "root", "sa", "superuser", "sysadmin",
    "manager", "test", "user", "guest", "ops", "banksecure", "support",
    "helpdesk", "admin1", "webmaster", "info", "sys", "security"
}
SQL_KEYWORDS = {"select", "union", "insert", "drop", "update", "delete", "exec"}
XSS_KEYWORDS = {"script", "alert", "onerror", "javascript", "iframe", "onload"}

CONTAMINATION         = 0.15
ANALYSIS_WINDOW_HOURS = 24
TRAINING_HISTORY_HOURS= 48
SYNTHETIC_BASELINES   = 72
ML_RISK_BOOST         = 30    # risk delta added per ML anomaly
BOOST_WINDOW_H        = 6     # â˜… v5: don't re-boost a session within this window


def now():
    return datetime.now(timezone.utc)


# â”€â”€ Feature extraction â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def extract_features(ip: str, records: list) -> list:
    """8 behavioural features per fingerprint/window."""
    timestamps = [r["timestamp"] for r in records]
    usernames  = [r.get("username", "").lower() for r in records]
    pw_lengths = [r.get("password_raw_length", 6) for r in records]
    patterns   = [r.get("pattern", "") for r in records]
    n          = len(records)

    spread      = (max(timestamps) - min(timestamps)).total_seconds() if n > 1 else 0
    night_count = sum(1 for t in timestamps if t.hour >= 22 or t.hour < 6)
    admin_count = sum(1 for u in usernames if u in ADMIN_USERNAMES)
    sql_count   = sum(
        1 for u, p in zip(usernames, patterns)
        if p == "sql_injection" or any(kw in u for kw in SQL_KEYWORDS)
    )
    xss_count   = sum(
        1 for u, p in zip(usernames, patterns)
        if p == "xss_attempt" or any(kw in u for kw in XSS_KEYWORDS)
    )

    return [
        n,
        len(set(usernames)),
        float(np.mean(pw_lengths)) if pw_lengths else 6.0,
        float(spread),
        night_count / max(n, 1),
        admin_count / max(n, 1),
        sql_count   / max(n, 1),
        xss_count   / max(n, 1),
    ]


def synthetic_normal_features(count: int = SYNTHETIC_BASELINES) -> list:
    """Deterministic low-friction login windows that anchor a honeypot baseline."""
    rows = []
    for i in range(count):
        attempts_n = 1 + (i % 4)
        rows.append([
            attempts_n,
            min(attempts_n, 1 + (i % 2)),
            9.0 + (i % 8),
            float((i % 6) * 45 + attempts_n * 20),
            0.0 if i % 8 else 0.25,
            0.0 if i % 10 else 0.2,
            0.0,
            0.0,
        ])
    return rows


def save_feature_sample(fp: str, feat: list, captured_at: datetime):
    ml_samples.insert_one({
        "fingerprint": fp,
        "features": [float(v) for v in feat],
        "attempt_count": int(feat[0]),
        "captured_at": captured_at,
    })


def recent_feature_history(cutoff: datetime) -> list:
    rows = []
    for doc in ml_samples.find({"captured_at": {"$gte": cutoff}}, {"features": 1}):
        feat = doc.get("features", [])
        if len(feat) == 8:
            rows.append([float(v) for v in feat])
    return rows


def describe_anomaly(features: list) -> str:
    attempt_count, unique_users, avg_pw, spread, night_ratio, admin_ratio, sql_ratio, xss_ratio = features
    reasons = []
    if attempt_count >= 20:              reasons.append(f"high volume ({int(attempt_count)} attempts)")
    if unique_users >= 10:               reasons.append(f"many usernames ({int(unique_users)} unique)")
    if spread < 30 and attempt_count >= 5: reasons.append("rapid-fire bursts")
    if night_ratio >= 0.7:               reasons.append("predominantly night-time")
    if admin_ratio >= 0.5:               reasons.append("targets admin accounts")
    if sql_ratio >= 0.3:                 reasons.append("SQL injection patterns")
    if xss_ratio >= 0.2:                 reasons.append("XSS injection patterns")
    if avg_pw < 5:                       reasons.append("very short passwords (dictionary)")
    return "; ".join(reasons) if reasons else "statistical outlier"


def suggest_countermeasures(features: list, reason: str) -> list:
    """
    â˜… v7: Return a list of specific, actionable countermeasure recommendations
    based on the detected anomaly features. These are shown in the ThreatOps ML tab.
    """
    attempt_count, unique_users, avg_pw, spread, night_ratio, admin_ratio, sql_ratio, xss_ratio = features
    suggestions = []

    if sql_ratio >= 0.3:
        suggestions.append({
            "priority": "critical",
            "action":   "Enable WAF SQL injection rules",
            "detail":   "Block or challenge requests containing SQL keywords (SELECT, UNION, DROP, etc.) in login fields.",
        })
        suggestions.append({
            "priority": "critical",
            "action":   "Parameterize all DB queries",
            "detail":   "Audit login endpoint for raw string interpolation into queries. Use ORM or parameterized statements.",
        })

    if xss_ratio >= 0.2:
        suggestions.append({
            "priority": "high",
            "action":   "Add XSS input sanitization on login fields",
            "detail":   "Strip or encode <script>, onerror, javascript:, iframe tags from all user inputs before processing.",
        })

    if attempt_count >= 20 or (spread < 30 and attempt_count >= 5):
        suggestions.append({
            "priority": "high",
            "action":   "Tighten rate limiting",
            "detail":   f"This IP made {int(attempt_count)} attempts in {int(spread)}s. Reduce threshold to 5 attempts/30s with exponential backoff.",
        })
        suggestions.append({
            "priority": "medium",
            "action":   "Add a verified login challenge after 3 failed logins",
            "detail":   "Require a server-verified challenge after consecutive failures to slow automated tooling.",
        })

    if admin_ratio >= 0.5:
        suggestions.append({
            "priority": "critical",
            "action":   "Rename and obscure admin/privileged endpoints",
            "detail":   "Do not expose /admin, /administrator, /root paths publicly. Use random path slugs or VPN-only access.",
        })
        suggestions.append({
            "priority": "high",
            "action":   "Enforce MFA on all admin accounts immediately",
            "detail":   f"{int(admin_ratio*100)}% of attempts targeted admin usernames. All admin accounts must use TOTP or hardware key.",
        })

    if unique_users >= 10:
        suggestions.append({
            "priority": "high",
            "action":   "Enable username enumeration protection",
            "detail":   "Return identical error messages and response times for valid and invalid usernames to prevent username harvesting.",
        })
        suggestions.append({
            "priority": "medium",
            "action":   "Deploy credential stuffing protection",
            "detail":   f"IP tried {int(unique_users)} unique usernames â€” likely credential stuffing. Integrate a breached-credential service (e.g. HaveIBeenPwned API).",
        })

    if avg_pw < 5:
        suggestions.append({
            "priority": "medium",
            "action":   "Block common dictionary passwords at registration",
            "detail":   "Enforce minimum password length of 8 characters and reject passwords in the top 10,000 common passwords list.",
        })

    if night_ratio >= 0.7:
        suggestions.append({
            "priority": "low",
            "action":   "Apply geo/time-based risk scoring",
            "detail":   "Flag logins during unusual hours (22:00â€“06:00 UTC) for additional verification, especially from new IPs.",
        })

    if not suggestions:
        suggestions.append({
            "priority": "low",
            "action":   "Continue monitoring",
            "detail":   "Anomaly detected by statistical model. No dominant attack pattern identified. Monitor for escalation.",
        })

    return suggestions


# â”€â”€ Session risk boost â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def boost_session_risk(fp: str, reason: str, score: float) -> int:
    """
    â˜… v5: Boost risk score of attacker sessions that used this IP.

    Key differences from v4:
    1. Idempotent â€” skips sessions already boosted within BOOST_WINDOW_H hours.
    2. Updates session_tag (not just action/status).
    3. Pattern diversity check â€” ML alone cannot push to SHADOW without diversity.
    4. Appends to risk_history for the ThreatOps chart.
    5. Logs a session_event for full timeline visibility.
    """
    window     = now() - timedelta(hours=24)
    boost_cutoff = now() - timedelta(hours=BOOST_WINDOW_H)

    sessions = list(atk_sess.find({
        "fingerprint": {"$regex": f"^{fp[:16]}"},
        "active":      True,
        "last_seen":   {"$gte": window},
    }))

    boosted = 0
    for sess in sessions:
        # â˜… v5 IDEMPOTENT: skip if already boosted recently
        ml_boosted_at = sess.get("ml_boosted_at")
        if ml_boosted_at:
            # normalize timezone
            if ml_boosted_at.tzinfo is None:
                ml_boosted_at = ml_boosted_at.replace(tzinfo=timezone.utc)
            if ml_boosted_at >= boost_cutoff:
                print(f"  [ML] â­  Skipping {sess.get('session_id','?')} â€” already boosted within {BOOST_WINDOW_H}h")
                continue

        old_risk      = sess.get("risk_score", 0)
        diversity     = sess.get("pattern_diversity", [])
        has_diversity = len(diversity) >= 2

        # â˜… v5: Cap ML boost at THROTTLED (79) if pattern diversity < 2
        raw_new_risk = old_risk + ML_RISK_BOOST
        if not has_diversity and raw_new_risk >= SESSION_BLOCK_RISK:
            new_risk = SESSION_BLOCK_RISK - 1  # cap at 79 â†’ THROTTLED
            print(f"  [ML] âš   {sess.get('session_id','?')} diversity<2 â€” ML boost capped at {new_risk}")
        else:
            new_risk = min(100, raw_new_risk)

        new_tag = tag_from_risk(new_risk)

        # â˜… v5: Risk history entry
        history_entry = {
            "score":     new_risk,
            "delta":     ML_RISK_BOOST,
            "trigger":   "ml_anomaly",
            "timestamp": now().isoformat(),
        }

        # â˜… v5: Confidence-tagged trigger
        ml_trigger = {
            "trigger":    "ml_anomaly",
            "score":      ML_RISK_BOOST,
            "confidence": CONFIDENCE.get("ml_anomaly", 0.80),
            "ml_reason":  reason,
        }

        update = {
            "risk_score":    new_risk,
            "session_tag":   new_tag,             # â˜… v5: update tag
            "action":        action_from_risk(new_risk),
            "status":        status_from_risk(new_risk),
            "ml_flagged":    True,
            "ml_reason":     reason,
            "ml_score":      score,
            "ml_boosted_at": now(),               # â˜… v5: idempotency timestamp
        }

        atk_sess.update_one(
            {"_id": sess["_id"]},
            {
                "$set":  update,
                "$push": {
                    "risk_triggers": ml_trigger,
                    "risk_history":  history_entry,
                }
            }
        )

        # â˜… v5: Log a session_event for full timeline visibility
        sess_evts.insert_one({
            "session_id":    sess.get("session_id", "unknown"),
            "fingerprint":   sess.get("fingerprint", "")[:16],
            "event":         "ml_anomaly_boost",
            "detail":        f"IsolationForest anomaly: {reason}",
            "risk_at_event": new_risk,
            "in_decoy_mode": (new_tag == "SHADOW"),
            "timestamp":     now(),
        })

        boosted += 1
        tag_label = f"â†’ {new_tag}"
        print(f"  [ML] âœ“  Boosted {sess.get('session_id','?')} "
              f"risk {old_risk}â†’{new_risk} {tag_label} "
              f"diversity={has_diversity}")

    return boosted


# â”€â”€ Main â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def run(collect_only: bool = False):
    print(f"\n[ML] NexaBank Analyser â˜… v5 â˜… â€” {now().isoformat()}")
    print(f"[ML] Window: last {ANALYSIS_WINDOW_HOURS}h  |  Contamination: {CONTAMINATION}")
    print(f"[ML] Training history: last {TRAINING_HISTORY_HOURS}h  |  Synthetic normal baselines: {SYNTHETIC_BASELINES}")
    print(f"[ML] Idempotent boost window: {BOOST_WINDOW_H}h  |  No fingerprint blocking")

    since = now() - timedelta(hours=ANALYSIS_WINDOW_HOURS)
    raw   = list(attempts.find({"timestamp": {"$gte": since}}))

    if len(raw) < 5:
        print(f"[ML] Only {len(raw)} record(s) in window. Need 5+ to run.")
        print("[ML] Tip: run python honeypot_api/run_demo_attacks.py to generate data.")
        return

    by_fp = {}
    for r in raw:
        fp_key = r.get("fingerprint", r.get("ip", "unknown"))
        by_fp.setdefault(fp_key, []).append(r)

    if len(by_fp) < 1:
        print("[ML] No fingerprint data found in window. Skipping.")
        return

    fp_list  = []
    X        = []
    feat_map = {}
    for fp, recs in by_fp.items():
        feats = extract_features(fp, recs)
        fp_list.append(fp)
        X.append(feats)
        feat_map[fp] = feats

    n = now()
    for fp, feat in feat_map.items():
        save_feature_sample(fp, feat, n)

    history = recent_feature_history(n - timedelta(hours=TRAINING_HISTORY_HOURS))
    synthetic = synthetic_normal_features()
    if collect_only:
        print(f"[ML] Collected {len(feat_map)} live feature sample(s). "
              f"History now available to rolling training: {len(history)} sample(s).\n")
        return

    train_rows = synthetic + history + X
    X_arr = np.array(train_rows)
    clf   = IsolationForest(
        n_estimators=120, contamination=CONTAMINATION,
        random_state=42, n_jobs=-1
    )
    clf.fit(X_arr)
    live_arr = np.array(X)
    preds  = clf.predict(live_arr)
    scores = clf.decision_function(live_arr)

    boosted_total = 0

    for i, fp in enumerate(fp_list):
        anomaly = bool(preds[i] == -1)
        score   = float(scores[i])
        feat    = feat_map[fp]
        reason  = describe_anomaly(feat) if anomaly else ""

        # â˜… v7: generate countermeasure suggestions for anomalies
        countermeasures = suggest_countermeasures(feat, reason) if anomaly else []

        # Store result for ThreatOps ML tab
        ml_col.update_one({"fingerprint": fp}, {"$set": {
            "fingerprint":      fp,
            "is_anomaly":       anomaly,
            "anomaly_score":    score,
            "attempt_count":    int(feat[0]),
            "unique_usernames": int(feat[1]),
            "avg_pw_length":    round(feat[2], 1),
            "time_spread_s":    round(feat[3], 1),
            "night_ratio":      round(feat[4], 3),
            "admin_ratio":      round(feat[5], 3),
            "sql_ratio":        round(feat[6], 3),
            "xss_ratio":        round(feat[7], 3),
            "reason":           reason,
            "countermeasures":  countermeasures,   # â˜… v7: actionable suggestions
            "model_role":       "behavioral_risk_prioritizer",
            "feature_window_h": ANALYSIS_WINDOW_HOURS,
            "training_history_h": TRAINING_HISTORY_HOURS,
            "training_samples": len(train_rows),
            "history_samples":  len(history),
            "synthetic_samples": len(synthetic),
            "analyzed_at":      n,
        }}, upsert=True)

        if anomaly:
            boosted = boost_session_risk(fp, reason, score)
            boosted_total += boosted
            print(f"[ML] âš   ANOMALY {fp:<18}  score={score:+.3f}  "
                  f"attempts={int(feat[0])}  sessions_boosted={boosted}  â†’ {reason}")
            print(f"[ML]    Countermeasures ({len(countermeasures)}): " +
                  ", ".join(c["action"] for c in countermeasures[:2]) +
                  (" ..." if len(countermeasures) > 2 else ""))
        else:
            print(f"[ML] âœ“  normal  {fp:<18}  score={score:+.3f}  attempts={int(feat[0])}")

    print(f"\n[ML] Done â€” fingerprints analysed={len(fp_list)}  "
          f"Training samples={len(train_rows)} "
          f"(synthetic={len(synthetic)}, history={len(history)}, live={len(X)})  "
          f"Sessions boosted={boosted_total}  (no fingerprint blocks)  "
          f"Idempotent boost window={BOOST_WINDOW_H}h\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="BankSecure rolling IsolationForest analyser")
    parser.add_argument(
        "--collect-only",
        action="store_true",
        help="store current fingerprint feature windows without risk boosting",
    )
    args = parser.parse_args()
    run(collect_only=args.collect_only)


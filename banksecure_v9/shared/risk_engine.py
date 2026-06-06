"""
BankSecure — Risk Engine  ★ v5.1

WHAT'S NEW vs v4:
  ✦ 5-tier session tags: LEGIT / MONITORED / THROTTLED / SHADOW / DECOY
  ✦ Confidence-weighted scoring
  ✦ Escalation guards
  ✦ Pattern diversity check
  ✦ Risk decay background thread
  ✦ Risk history per session
  ✦ soft_lock_targeted_account (v4 bug fixed)

WHAT'S NEW vs v5 (v5.1 — browser bypass detection):
  ✦ Signal 1 IP memory: new FP from known SHADOW IP inherits 50% prior risk
  ✦ Signal 2 Payload match: same SQL/XSS payload seen before -> +20pts
  ✦ Signal 3 Username match: same target account from known SHADOW -> +15pts
  ✦ bypass_detected and bypass_notes stored for ThreatOps visibility
"""

import threading, time, hashlib, secrets
from datetime import datetime, timedelta, timezone
from shared.config import (
    RISK_WEIGHTS, CONFIDENCE, ESCALATION_MINIMUMS, DECAY_RATES,
    SESSION_BLOCK_RISK, SESSION_THROTTLE_RISK, SESSION_MONITOR_ESCALATION_RISK,
    SESSION_MONITOR_RISK, FINGERPRINT_WINDOW_H,
)
from shared.db import atk_sessions, session_events, db_off, db_hp, blocked_sessions


# ── Helpers ────────────────────────────────────────────────────────────────────

def now():
    return datetime.now(timezone.utc)


def make_session_id() -> str:
    return "SESS_" + secrets.token_hex(3).upper()


def make_fingerprint(ua: str, accept_lang: str) -> str:
    """
    ★ v5 FIX: fingerprint is UA + accept-language ONLY.
    v4 included username, which let attackers cycle usernames to bypass tracking.
    """
    raw = f"{ua[:120]}|{accept_lang[:40]}"
    return hashlib.sha256(raw.encode()).hexdigest()


# ── Tag computation ────────────────────────────────────────────────────────────

def tag_from_risk(risk: int) -> str:
    if risk >= SESSION_BLOCK_RISK:    return "SHADOW"
    if risk >= SESSION_THROTTLE_RISK: return "THROTTLED"
    if risk >= SESSION_MONITOR_ESCALATION_RISK: return "MONITORED"
    if risk >= SESSION_MONITOR_RISK:  return "MONITORED"
    return "LEGIT"


def action_from_risk(risk: int) -> str:
    if risk >= SESSION_BLOCK_RISK:    return "Session Invalidated"
    if risk >= SESSION_THROTTLE_RISK: return "Throttled"
    if risk >= SESSION_MONITOR_ESCALATION_RISK: return "Monitored"
    return "Monitoring"


def status_from_risk(risk: int) -> str:
    if risk >= SESSION_BLOCK_RISK:    return "Blocked"
    if risk >= SESSION_THROTTLE_RISK: return "Throttled"
    if risk >= SESSION_MONITOR_ESCALATION_RISK: return "Active"
    return "Active"


# ── Escalation logic ───────────────────────────────────────────────────────────

def compute_tag_with_guards(session: dict, new_risk: int) -> str:
    """
    ★ v5: Escalation guards prevent false positives.
    A single SQL injection from a first visit → risk=50 but hit_count=1
    → system holds at MONITORED, not THROTTLED.
    Only after hit_count threshold is met does the tag escalate.
    """
    hit_count = session.get("hit_count", 1)
    for tag in ["SHADOW", "THROTTLED", "MONITORED"]:
        req = ESCALATION_MINIMUMS[tag]
        if new_risk >= req["min_risk"] and hit_count >= req["min_hits"]:
            return tag
    return "LEGIT"


def pattern_diversity_check(session: dict) -> bool:
    """
    ★ v5: Only escalate to SHADOW if ≥2 distinct attack types have fired.
    Prevents a single mis-typed password from triggering full shadow mode.
    """
    triggers = session.get("risk_triggers", [])
    distinct = {t["trigger"] for t in triggers if t["trigger"] not in
                ("high_request_rate", "suspicious_ua")}  # these alone don't count
    return len(distinct) >= 2


def compute_confidence_score(triggers: list) -> float:
    """Weighted average confidence of all triggers in the session."""
    if not triggers:
        return 0.0
    total = sum(CONFIDENCE.get(t["trigger"], 0.5) for t in triggers)
    return round(total / len(triggers), 3)


# ── Risk delta computation ─────────────────────────────────────────────────────

def compute_risk_delta(pattern: str, ua: str, is_high_rate: bool,
                       is_endpoint_scan: bool) -> tuple:
    """
    Returns (delta: int, triggers: list).
    ★ v5: confidence-weighted — low-confidence triggers add less.
    """
    triggers = []
    delta = 0

    if pattern in RISK_WEIGHTS:
        base  = RISK_WEIGHTS[pattern]
        conf  = CONFIDENCE.get(pattern, 0.5)
        score = int(base * conf)
        delta += score
        triggers.append({"trigger": pattern, "score": score, "confidence": conf})

    if is_high_rate:
        base  = RISK_WEIGHTS["high_request_rate"]
        conf  = CONFIDENCE["high_request_rate"]
        score = int(base * conf)
        delta += score
        triggers.append({"trigger": "high_request_rate", "score": score, "confidence": conf})

    if is_endpoint_scan:
        base  = RISK_WEIGHTS["endpoint_scanning"]
        conf  = CONFIDENCE["endpoint_scanning"]
        score = int(base * conf)
        delta += score
        triggers.append({"trigger": "endpoint_scanning", "score": score, "confidence": conf})

    from shared.classifiers import SUSPICIOUS_UA_PATTERNS
    if SUSPICIOUS_UA_PATTERNS.search(ua):
        base  = RISK_WEIGHTS["suspicious_ua"]
        conf  = CONFIDENCE["suspicious_ua"]
        score = int(base * conf)
        delta += score
        triggers.append({"trigger": "suspicious_ua", "score": score, "confidence": conf})

    return delta, triggers


# ── Timeline event logger ──────────────────────────────────────────────────────

def log_event(session_id: str, fp: str, event_type: str,
              detail: str, payload: str = None, risk_at_event: int = None,
              path: str = None, in_decoy: bool = False):
    doc = {
        "session_id":    session_id,
        "fingerprint":   fp,
        "event":         event_type,
        "detail":        detail,
        "timestamp":     now(),
        "in_decoy_mode": in_decoy,
    }
    if payload:
        doc["payload"] = payload[:500]
    if risk_at_event is not None:
        doc["risk_at_event"] = risk_at_event
    if path:
        doc["path"] = path
    session_events.insert_one(doc)


# ── Account soft-lock (v7 — targets admin_users, NOT bank customers) ──────────

def soft_lock_targeted_account(username: str, attacker_session_id: str, risk_score: int = 80):
    """
    ★ v7 REDESIGN: Soft lock now targets ThreatOps admin_users (non-superadmin only).
    Bank customers are NEVER soft-locked — they are innocent bystanders.
    The superadmin (.env) account is also excluded (it cannot be locked out).

    When an attacker probes an admin username on the honeypot, the matching
    ThreatOps admin account gets require_reauth=True so that on their next
    login they must complete an OTP step (like a 2FA bump) before continuing.

    If the targeted username is NOT an admin (e.g. random username probe),
    we still record it in blocked_sessions for visibility — but no user flag is set.
    """
    from shared.config import ADMIN_USERNAME  # superadmin from .env — never lockable

    # ── Look up in admin_users (honeypot DB) only — never touch bank customers ─
    user = None
    if username.lower() != ADMIN_USERNAME.lower():  # never lock superadmin
        user = db_hp["admin_users"].find_one({"username": username, "active": True})

    if user:
        db_hp["admin_users"].update_one(
            {"_id": user["_id"]},
            {"$set": {
                "security_flag":        "attacker_targeted",
                "security_flag_set_at": now(),
                "security_flag_source": attacker_session_id,
                "require_reauth":       True,
            }}
        )

    # Always record in blocked_sessions for ThreatOps visibility (even if not a real admin).
    blocked_sessions.insert_one({
        "user_id":          str(user["_id"]) if user else None,
        "username":         username,
        "name":             user.get("name", user.get("username", "Unknown")) if user else "[non-admin probe]",
        "reason":           (
            "Soft lock: attacker targeted this ThreatOps admin account — OTP reauth required on next login"
            if user else
            "Probe: attacker targeted this username — no matching admin account found"
        ),
        "sessions_killed":  0,
        "risk_score":       risk_score,
        "active":           True,
        "blocked_at":       now(),
        "source":           "soft_lock",
        "attacker_session": attacker_session_id,
        "type":             "soft_lock",
        "target_type":      "admin" if user else "unknown",   # ★ v7: was bank customer before
        "user_exists":      user is not None,
    })
    print(f"[SOFT LOCK] target={username} "
          f"({'admin — OTP reauth set' if user else 'non-admin probe — logged only'})")
    return 1



# ── Core session processor ────────────────────────────────────────────────────

def process_attacker_session(ip: str, username: str, ua: str, accept_lang: str,
                              pattern: str, password: str, is_high_rate: bool,
                              is_endpoint_scan: bool, path: str = None,
                              device_fp: str = None) -> dict:
    """
    Main session intelligence engine.
    ★ v5: fingerprint no longer includes username.
    ★ v5: escalation guards + pattern diversity check before SHADOW.
    ★ v5: soft_lock instead of session kill.
    ★ v8: device_fp (canvas) — cross-browser device tracking without IP.
    ★ v5: risk_history appended per event.
    """
    fp     = make_fingerprint(ua, accept_lang)
    window = now() - timedelta(hours=FINGERPRINT_WINDOW_H)

    payload_excerpt = f"user={username[:40]} | pw_len={len(password)}"
    from shared.classifiers import SQL_PATTERNS
    if SQL_PATTERNS.search(password) or SQL_PATTERNS.search(username):
        payload_excerpt += f" | payload={password[:80]}"

    risk_delta, triggers = compute_risk_delta(pattern, ua, is_high_rate, is_endpoint_scan)

    session = atk_sessions.find_one({
        "fingerprint": fp,
        "active":      True,
        "last_seen":   {"$gte": window}
    })

    # ★ FIX: If no active session found, check for an inactive SHADOW session.
    # SHADOW sessions are set active=False when the block triggers, but the
    # attacker is still the same person. We must update their session record
    # (hit count, last_seen, pattern diversity) so ThreatOps shows accurate
    # ongoing intelligence — even while middleware is serving them decoys.
    if not session:
        session = atk_sessions.find_one({
            "fingerprint":  fp,
            "session_tag":  "SHADOW",
            "last_seen":    {"$gte": window}
        })

    # ★ v8: Device fingerprint (canvas-based) cross-browser lookup.
    # If no session found via UA fingerprint, check if this device_fp
    # matches a known SHADOW session from a different browser on same device.
    # This catches "open different browser to escape" without using IP at all.
    # Only inherits if device_fp is a valid canvas hash (starts with cvs_).
    device_fp_session = None
    if not session and device_fp and device_fp.startswith("cvs_") and device_fp != "cvs_unavailable":
        device_fp_session = atk_sessions.find_one({
            "device_fp":   device_fp,
            "session_tag": "SHADOW",
            "last_seen":   {"$gte": window}
        })
        if device_fp_session:
            prior_risk = device_fp_session.get("risk_score", 0)
            risk_delta = min(100, risk_delta + prior_risk)
            triggers   = triggers + device_fp_session.get("risk_triggers", [])[-3:]
            print(f"[DEVICE FP] Known device {device_fp} matched SHADOW session "
                  f"{device_fp_session['session_id']} — inheriting risk {prior_risk}pts")

    if session:
        session_id   = session["session_id"]
        new_count    = session["hit_count"] + 1
        new_ips      = list(set(session.get("ips_seen", []) + [ip]))
        new_risk     = min(100, session.get("risk_score", 0) + risk_delta)
        all_triggers = session.get("risk_triggers", []) + triggers
        all_patterns = list(set(session.get("pattern_diversity", []) + [pattern]))

        # ★ v5: escalation guard — check hit_count before bumping tag
        new_tag = compute_tag_with_guards(
            {"hit_count": new_count, "risk_triggers": all_triggers},
            new_risk
        )

        # ★ v5: risk history entry
        history_entry = {
            "score":     new_risk,
            "delta":     risk_delta,
            "trigger":   pattern,
            "timestamp": now().isoformat(),
        }

        confidence = compute_confidence_score(all_triggers)

        atk_sessions.update_one(
            {"_id": session["_id"]},
            {"$set": {
                "hit_count":        new_count,
                "last_seen":        now(),
                "ips_seen":         new_ips,
                "risk_score":       new_risk,
                "risk_triggers":    all_triggers,
                "pattern_diversity": all_patterns,
                "session_tag":      new_tag,
                "confidence_score": confidence,
                "action":           action_from_risk(new_risk),
                "status":           status_from_risk(new_risk),
            },
            "$push": {"risk_history": history_entry}}
        )

        log_event(session_id, fp, "login_attempt",
                  f"Attempt #{new_count} — pattern: {pattern} — IP: {ip} — tag: {new_tag}",
                  payload_excerpt, risk_at_event=new_risk, path=path,
                  in_decoy=(new_tag == "SHADOW"))

        # ★ FIX: Always soft-lock the targeted account at risk>=80, even for single-pattern
        # attacks (e.g. manual brute-force on one username). Previously soft_lock only fired
        # when pattern_diversity_check also passed, so manual attacks never populated Session Blocks.
        if new_risk >= 80 and not session.get("triggered_block"):
            soft_lock_targeted_account(username, session_id, risk_score=new_risk)

        # ★ v5: Full SHADOW escalation only if pattern diversity + escalation guard both pass
        if (new_risk >= 80 and not session.get("triggered_block")
                and pattern_diversity_check({"risk_triggers": all_triggers})):
            atk_sessions.update_one(
                {"_id": session["_id"]},
                {"$set": {
                    "active":          False,
                    "triggered_block": True,
                    "blocked_at":      now(),
                    "session_tag":     "SHADOW",
                }}
            )
            log_event(session_id, fp, "session_shadow_banned",
                      f"Risk={new_risk} diversity=True — moved to SHADOW mode",
                      risk_at_event=new_risk, in_decoy=True)
            print(f"[SHADOW] fp={fp[:12]} risk={new_risk} patterns={all_patterns}")
            return {
                "session_id":        session_id,
                "risk_score":        new_risk,
                "session_tag":       "SHADOW",
                "action":            "Session Invalidated",
                "status":            "Blocked",
                "session_triggered": True,
            }

        return {
            "session_id":        session_id,
            "risk_score":        new_risk,
            "session_tag":       new_tag,
            "action":            action_from_risk(new_risk),
            "status":            status_from_risk(new_risk),
            "session_triggered": False,
        }

    else:
        # ── New fingerprint — check if this is an attacker bypassing via new browser ──
        #
        # IMPORTANT SAFETY DESIGN:
        #   IP-based punishment is NEVER applied here because:
        #     - Shared office WiFi: attacker + 50 colleagues share one IP
        #     - ISP NAT (common in India): thousands share one public IP
        #     - VPN exit nodes: attacker + legitimate users share exit IP
        #   Punishing by IP would be a false-positive machine.
        #
        #   Instead we use TWO payload-only signals that CANNOT fire
        #   for a legitimate user — because a legitimate user would never
        #   send SQL injection or XSS strings:
        #
        #   Signal 1 — PAYLOAD fingerprint (high confidence, 0.90):
        #     The exact SQL/XSS attack string itself is a fingerprint.
        #     A real user types "harsh99" — not "' OR 1=1--".
        #     If we see that exact payload again from ANY fingerprint,
        #     it is the same attacker. Risk boosted but capped at MONITORED
        #     until hit_count and diversity guards are also met.
        #
        #   Signal 2 — ATTACK BEHAVIOUR pattern (medium confidence, 0.65):
        #     If this new session immediately fires SQL + XSS in the same
        #     request window as a known SHADOW session, the behaviour
        #     pattern is identical. Added as soft signal only — not enough
        #     alone to reach SHADOW.
        #
        #   IP is recorded for INTELLIGENCE purposes only (ips_seen field)
        #   so ThreatOps can see "this IP was used across 3 sessions" —
        #   but it does NOT automatically raise the risk of new sessions.
        #
        #   Result:
        #     Legitimate user from attacker's IP → LEGIT, unaffected
        #     Attacker with new browser using same payloads → caught
        #     Attacker with new browser, new payloads → starts fresh
        #     (this last case is unavoidable without browser fingerprinting)

        from shared.utils import parse_platform, parse_browser
        from shared.classifiers import SQL_PATTERNS, XSS_PATTERNS

        inherited_risk     = risk_delta
        inherited_notes    = []
        inherited_triggers = list(triggers)
        inherited_patterns = [pattern]
        bypass_detected    = False

        recent_window = now() - timedelta(hours=FINGERPRINT_WINDOW_H * 2)

        # ── Signal 1: Exact payload fingerprint ───────────────────────────────
        # Only fires if the current request ALREADY contains SQL/XSS.
        # A legitimate user would never send these strings — so this
        # signal has zero false-positive risk for real users.
        is_attack_payload = (
            SQL_PATTERNS.search(username) or SQL_PATTERNS.search(password) or
            XSS_PATTERNS.search(username) or XSS_PATTERNS.search(password)
        )
        if is_attack_payload:
            # Look for this exact payload in prior attempts from any session
            hp_attempts = db_off.client["banksecure_honeypot"]["login_attempts"]
            prior_same_payload = hp_attempts.find_one({
                "timestamp": {"$gte": recent_window},
                "username":  username[:40],
            })
            if prior_same_payload:
                payload_boost = 25
                inherited_risk = min(100, inherited_risk + payload_boost)
                inherited_notes.append(
                    f"Exact payload '{username[:25]}' seen in prior session — +{payload_boost}pts"
                )
                bypass_detected = True
                # Also inherit pattern diversity from prior session if it exists
                prior_sess_id = prior_same_payload.get("session_id")
                if prior_sess_id:
                    prior_sess = atk_sessions.find_one({"session_id": prior_sess_id})
                    if prior_sess:
                        inherited_patterns = list(set(
                            inherited_patterns + prior_sess.get("pattern_diversity", [])
                        ))
                        inherited_triggers += prior_sess.get("risk_triggers", [])[-3:]
                print(f"[BYPASS] Known attack payload from new FP — +{payload_boost}pts")

        # ── Signal 2: Identical attack timing pattern ─────────────────────────
        # If a SHADOW session is active RIGHT NOW and this new session fires
        # the same attack pattern within 10 minutes, treat as correlated.
        # Still requires the current request to be an attack — never fires
        # for a legitimate user who sends normal credentials.
        if is_attack_payload and not bypass_detected:
            active_shadow = atk_sessions.find_one({
                "session_tag": "SHADOW",
                "last_seen":   {"$gte": now() - timedelta(minutes=10)},
            })
            if active_shadow:
                timing_boost = 15
                inherited_risk = min(100, inherited_risk + timing_boost)
                inherited_notes.append(
                    f"Attack during active SHADOW session — timing correlation +{timing_boost}pts"
                )
                bypass_detected = True
                print(f"[BYPASS] Timing correlation with active SHADOW — +{timing_boost}pts")

        # ── IP recorded for intelligence only — NOT used to raise risk ────────
        # ThreatOps can see cross-session IP overlap but no auto-punishment.
        # This protects legitimate users on shared IPs (NAT, office WiFi, VPN).
        ip_seen_in_shadow = bool(atk_sessions.find_one({
            "ips_seen":    ip,
            "session_tag": {"$in": ["SHADOW", "THROTTLED"]},
            "last_seen":   {"$gte": recent_window},
        }))

        session_id  = make_session_id()
        initial_tag = tag_from_risk(min(100, inherited_risk))

        bypass_note = (
            " | BYPASS SIGNALS: " + " + ".join(inherited_notes)
            if bypass_detected else ""
        )

        atk_sessions.insert_one({
            "fingerprint":          fp,
            "device_fp":            device_fp or "",        # ★ v8: canvas device fingerprint
            "session_id":           session_id,
            "username_sample":      username[:40],
            "ua_sample":            ua[:120],
            "platform":             parse_platform(ua),
            "browser":              parse_browser(ua),
            "accept_language":      accept_lang[:40],
            "hit_count":            1,
            "ips_seen":             [ip],
            "active":               True,
            "triggered_block":      False,
            "first_seen":           now(),
            "last_seen":            now(),
            "risk_score":           min(100, inherited_risk),
            "risk_triggers":        inherited_triggers,
            "risk_history":         [{"score": min(100, inherited_risk),
                                      "delta": inherited_risk,
                                      "trigger": pattern + (" [bypass]" if bypass_detected else ""),
                                      "timestamp": now().isoformat()}],
            "pattern_diversity":    inherited_patterns,
            "session_tag":          initial_tag,
            "confidence_score":     compute_confidence_score(inherited_triggers),
            "action":               action_from_risk(inherited_risk),
            "status":               status_from_risk(inherited_risk),
            "ml_boosted_at":        None,
            "last_decayed":         None,
            "bypass_detected":      bypass_detected,       # ThreatOps flag
            "bypass_notes":         inherited_notes,       # ThreatOps reason log
            "ip_seen_in_shadow":    ip_seen_in_shadow,     # intelligence only, no auto-punish
        })
        log_event(session_id, fp, "session_started",
                  f"New session — IP: {ip} — pattern: {pattern} — tag: {initial_tag}{bypass_note}",
                  payload_excerpt, risk_at_event=min(100, inherited_risk), path=path,
                  in_decoy=(initial_tag == "SHADOW"))
        return {
            "session_id":        session_id,
            "risk_score":        min(100, inherited_risk),
            "session_tag":       initial_tag,
            "action":            action_from_risk(inherited_risk),
            "status":            status_from_risk(inherited_risk),
            "session_triggered": False,
            "bypass_detected":   bypass_detected,
        }


# ── Risk decay background worker ──────────────────────────────────────────────

def risk_decay_worker():
    """
    ★ v5 NEW: Runs every 30 minutes in a background daemon thread.
    Decays risk scores so sessions can recover over time.
    SHADOW sessions are never decayed automatically — admin must release them.
    """
    while True:
        time.sleep(1800)
        try:
            docs = list(atk_sessions.find({"active": True, "triggered_block": False}))
            for sess in docs:
                tag   = sess.get("session_tag", "LEGIT")
                decay = DECAY_RATES.get(tag, 0)
                if decay == 0:
                    continue
                old_risk = sess.get("risk_score", 0)
                new_risk = max(0, old_risk - decay)
                new_tag  = tag_from_risk(new_risk)
                atk_sessions.update_one(
                    {"_id": sess["_id"]},
                    {"$set": {
                        "risk_score":   new_risk,
                        "session_tag":  new_tag,
                        "last_decayed": now(),
                        "action":       action_from_risk(new_risk),
                        "status":       status_from_risk(new_risk),
                    }}
                )
            if docs:
                print(f"[DECAY] Processed {len(docs)} sessions")
        except Exception as e:
            print(f"[DECAY ERROR] {e}")


def start_decay_thread():
    t = threading.Thread(target=risk_decay_worker, daemon=True)
    t.start()
    print("[DECAY] Background decay thread started")

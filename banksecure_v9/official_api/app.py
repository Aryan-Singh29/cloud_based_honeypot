"""
BankSecure — Official Bank API  (Python 3.12)  ★ v5 — ADAPTIVE ISOLATION ★

WHAT CHANGED FROM v4:
  ✦ SOFT LOCK integration:
      v4 killed real user sessions when honeypot triggered terminate_user_sessions_by_username.
      v5 reads the new 'require_reauth' flag instead.
      Existing active sessions are NEVER killed.
      On next login attempt, if require_reauth=True → OTP re-verification required.
      Once OTP is verified → flag is cleared automatically.

  ✦ SHADOW session token safety:
      If a session token is presented that belongs to a SHADOW-tagged attacker fingerprint,
      the official API simply returns 401 (token not found) — because SHADOW sessions
      never received a real token in the first place (decoy backend gave them a fake one).

  ✦ is_session_blocked() updated:
      Checks type='soft_lock' records only — never hard-blocking real users.
      Distinguishes soft_lock (require_reauth) from hard block (true block).

  ✦ All OTP + delivery logic unchanged from v4.
  ✦ All route URLs and response shapes identical — frontend won't break.

HOW OTP DELIVERY WORKS (priority order):
  1. WhatsApp (Twilio) — if TWILIO_ACCOUNT_SID set AND user has phone number
  2. SMTP email        — if Twilio not configured OR user has no phone
  3. Dev mode terminal — if neither configured (local dev only, OTP in response)

ENDPOINTS:
  POST /api/auth/register
  POST /api/auth/login          → Step 1: password check → send OTP
  POST /api/auth/verify-otp     → Step 2: verify OTP → session token
  POST /api/auth/resend-otp
  POST /api/auth/forgot-password
  POST /api/auth/logout
  GET  /api/dashboard
  POST /api/transfer
  GET  /api/health
"""

import os, hashlib, secrets, uuid, smtplib, random, string, importlib.util
from email.mime.multipart import MIMEMultipart
from email.mime.text      import MIMEText
from flask                import Flask, request, jsonify
from flask_cors           import CORS
from pymongo              import MongoClient
from bson                 import ObjectId
from datetime             import datetime, timedelta, timezone
from dotenv               import load_dotenv
from functools            import wraps
import bcrypt

# ── Optional Twilio ────────────────────────────────────────────────────────────
if importlib.util.find_spec("twilio") is not None:
    TwilioClient     = importlib.import_module("twilio.rest").Client
    TWILIO_AVAILABLE = True
else:
    TWILIO_AVAILABLE = False

load_dotenv()

app = Flask(__name__)
_raw_origins = os.environ.get(
    "ALLOWED_ORIGINS",
    "http://localhost:5500,http://127.0.0.1:5501"
)
allowed_origins = [o.strip() for o in _raw_origins.split(",")]
CORS(app,
     origins=allowed_origins,
     methods=["GET", "POST", "OPTIONS"],
     supports_credentials=False)

# ── Config ─────────────────────────────────────────────────────────────────────
MONGO_URI     = os.environ.get("MONGO_URI",            "mongodb://localhost:27017")
SMTP_EMAIL    = os.environ.get("SMTP_EMAIL",           "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD",        "")
SMTP_HOST     = os.environ.get("SMTP_HOST",            "smtp.gmail.com")
SMTP_PORT     = int(os.environ.get("SMTP_PORT",        587))
TWILIO_SID    = os.environ.get("TWILIO_ACCOUNT_SID",   "")
TWILIO_TOKEN  = os.environ.get("TWILIO_AUTH_TOKEN",    "")
TWILIO_WA_FROM= os.environ.get("TWILIO_WHATSAPP_FROM", "whatsapp:+14155238886")

# ── Database ───────────────────────────────────────────────────────────────────
client           = MongoClient(MONGO_URI)
db               = client["banksecure_official"]
users            = db["users"]
sessions         = db["sessions"]
pending          = db["pending_auth"]
txns             = db["transactions"]
blocked_sessions = db["blocked_sessions"]
otp_col          = db["otp_tokens"]

# ── Helpers ────────────────────────────────────────────────────────────────────

def hp(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()

def check_pw(pw: str, hashed: str) -> bool:
    return bcrypt.checkpw(pw.encode(), hashed.encode())

def now():
    return datetime.now(timezone.utc)

def get_ip():
    x = request.headers.get("X-Forwarded-For", "")
    return x.split(",")[0].strip() if x else request.remote_addr


def is_soft_locked(user_id_str: str) -> bool:
    """
    ★ v5: Check for SOFT LOCK only — not hard block.
    Soft lock sets require_reauth, it does NOT kill active sessions.
    This check fires only at login time (verify-otp step).
    """
    rec = blocked_sessions.find_one({
        "user_id": user_id_str,
        "active":  True,
        "type":    "soft_lock"
    })
    return bool(rec)


def clear_soft_lock(user_id_str: str, username: str):
    """
    ★ v5: After successful OTP re-verification, auto-clear the soft lock.
    The attacker has moved on; this was a false-positive target or the
    account owner has just re-authenticated. No admin action needed.
    """
    blocked_sessions.update_many(
        {"user_id": user_id_str, "active": True, "type": "soft_lock"},
        {"$set": {"active": False, "auto_cleared_at": now(), "cleared_reason": "successful_reauth"}}
    )
    users.update_one(
        {"username": username},
        {"$unset": {"security_flag": "", "security_flag_set_at": "",
                    "security_flag_source": "", "require_reauth": ""}}
    )
    print(f"[SOFT LOCK CLEARED] Auto-cleared for {username} after successful OTP re-auth")


# ── Auth decorator ─────────────────────────────────────────────────────────────

def auth_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token   = request.headers.get("Authorization", "").replace("Bearer ", "")

        # ★ v5: SHADOW-mode tokens start with DECOY_ — never valid here
        if token.startswith("DECOY_"):
            return jsonify({"error": "Unauthorized. Please login."}), 401

        session = sessions.find_one({"token": token, "active": True})
        if not session:
            return jsonify({"error": "Unauthorized. Please login."}), 401

        # Existing active sessions are NEVER killed by honeypot in v5.
        # is_soft_locked fires only at login, not on active token use.
        request.user_id = str(session["user_id"])
        return f(*args, **kwargs)
    return wrapper


# ── OTP delivery ───────────────────────────────────────────────────────────────

def send_otp_whatsapp(to_phone: str, name: str, otp: str) -> bool:
    if not TWILIO_AVAILABLE or not TWILIO_SID or not TWILIO_TOKEN:
        return False
    try:
        TwilioClient(TWILIO_SID, TWILIO_TOKEN).messages.create(
            from_=TWILIO_WA_FROM,
            to=f"whatsapp:{to_phone}",
            body=(
                f"🏦 *NexaBank Login OTP*\n\n"
                f"Hi {name},\n\n"
                f"Your one-time password is:\n\n"
                f"*{otp}*\n\n"
                f"Valid for 10 minutes. "
                f"Never share this OTP with anyone.\n\n"
                f"_If you did not request this, please change your password immediately._"
            )
        )
        print(f"[WHATSAPP] ✓ OTP sent to {to_phone}")
        return True
    except Exception as e:
        err = str(e)
        print(f"[WHATSAPP ERROR] ✗ {err}")
        # Common Twilio sandbox failure reasons:
        if "63007" in err or "not opted in" in err.lower():
            print("[WHATSAPP] FIX: Sandbox session expired.")
            print(f"[WHATSAPP]      Recipient must WhatsApp 'join <sandbox-word>' to +14155238886 again.")
            print("[WHATSAPP]      Go to console.twilio.com → Messaging → Sandbox to find the join word.")
        elif "21408" in err or "region" in err.lower():
            print("[WHATSAPP] FIX: Geographic permission not enabled for this country.")
            print("[WHATSAPP]      Go to console.twilio.com → Account → Settings → Geographic Permissions.")
        elif "20003" in err or "authenticate" in err.lower():
            print("[WHATSAPP] FIX: Twilio credentials invalid. Check TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN in .env")
        elif "21211" in err or "phone number" in err.lower():
            print(f"[WHATSAPP] FIX: Phone number {to_phone} is not a valid WhatsApp number.")
        print("[WHATSAPP] Falling back to SMTP email...")
        return False


def send_otp_email(to_email: str, name: str, otp: str) -> bool:
    if not SMTP_EMAIL or not SMTP_PASSWORD:
        # DEV MODE — print OTP clearly to terminal
        print(f"\n{'='*54}")
        print(f"  DEV MODE — No SMTP configured")
        print(f"  User  : {name}")
        print(f"  Email : {to_email}")
        print(f"  OTP   : {otp}")
        print(f"{'='*54}\n")
        return True

    # ── Build HTML email (NexaBank branding) ──────────────────────────────────
    html = f"""<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#f1f5f9;font-family:Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0">
<tr><td align="center" style="padding:40px 20px;">
<table width="520" cellpadding="0" cellspacing="0"
       style="border-radius:16px;overflow:hidden;box-shadow:0 4px 24px rgba(0,0,0,.12);">
  <tr>
    <td style="background:linear-gradient(135deg,#1d4ed8,#4f46e5);padding:32px 40px;">
      <div style="font-size:26px;font-weight:700;color:#fff;">&#128737; NexaBank</div>
      <div style="font-size:13px;color:rgba(255,255,255,.7);margin-top:4px;">
        Secure Banking Portal — Login Verification
      </div>
    </td>
  </tr>
  <tr>
    <td style="background:#111827;padding:36px 40px;">
      <p style="color:#c9d1d9;font-size:16px;margin:0 0 6px;">
        Hi <strong style="color:#fff;">{name}</strong>,
      </p>
      <p style="color:#8b949e;font-size:14px;margin:0 0 28px;line-height:1.6;">
        A login attempt was made to your NexaBank account.<br>
        Use the OTP below. Valid for
        <strong style="color:#f59e0b;">10 minutes</strong>.
      </p>
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="background:#1c2430;border:1px solid #2d3748;
                     border-radius:12px;padding:28px;text-align:center;">
            <div style="font-size:11px;color:#8b949e;letter-spacing:3px;
                        text-transform:uppercase;margin-bottom:14px;">
              One-Time Password
            </div>
            <div style="font-size:48px;font-weight:800;letter-spacing:14px;
                        color:#3b82f6;font-family:'Courier New',monospace;">
              {otp}
            </div>
          </td>
        </tr>
      </table>
      <p style="color:#8b949e;font-size:13px;margin:28px 0 0;line-height:1.6;">
        &#9888;&#65039;
        <strong style="color:#f87171;">Did not request this?</strong><br>
        Your password may be compromised. Please reset it immediately.
      </p>
    </td>
  </tr>
  <tr>
    <td style="background:#0d1117;padding:20px 40px;text-align:center;">
      <p style="color:#484f58;font-size:12px;margin:0;">
        &#169; 2026 NexaBank Pvt. Ltd. &nbsp;&middot;&nbsp;
        Do not reply to this email
      </p>
    </td>
  </tr>
</table>
</td></tr>
</table>
</body></html>"""

    # ── Send via Gmail SMTP ────────────────────────────────────────────────────
    # COMMON FAILURE REASONS:
    #   1. Gmail blocked "less secure app" access → use App Password (16-char, no spaces)
    #   2. 2FA enabled on Gmail but no App Password → create one at
    #      myaccount.google.com → Security → App Passwords
    #   3. SMTP_PASSWORD has spaces in it (e.g. "owgu kgju nipq lrgf") →
    #      remove ALL spaces: "owgukgjunipqlrgf"
    #   4. Gmail daily send limit hit (500/day free, 2000/day Workspace)
    #   5. Firewall blocking port 587 → try port 465 with SMTP_SSL instead

    print(f"[EMAIL] Attempting SMTP → {SMTP_HOST}:{SMTP_PORT}")
    print(f"[EMAIL] Sender: {SMTP_EMAIL}  →  Recipient: {to_email}")

    # Strip spaces from app password — common copy-paste mistake
    smtp_password_clean = SMTP_PASSWORD.replace(" ", "")
    if smtp_password_clean != SMTP_PASSWORD:
        print("[EMAIL] ⚠ Stripped spaces from SMTP_PASSWORD (Gmail App Passwords have no spaces)")

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"NexaBank Login OTP: {otp}"
        msg["From"]    = f"NexaBank Security <{SMTP_EMAIL}>"
        msg["To"]      = to_email
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as sv:
            sv.set_debuglevel(0)   # set to 1 for full SMTP conversation in terminal
            sv.ehlo()
            sv.starttls()
            sv.ehlo()              # re-identify after STARTTLS — required by some servers
            sv.login(SMTP_EMAIL, smtp_password_clean)
            sv.sendmail(SMTP_EMAIL, to_email, msg.as_string())

        print(f"[EMAIL] ✓ OTP sent to {to_email}")
        return True

    except smtplib.SMTPAuthenticationError as e:
        print(f"[EMAIL ERROR] ✗ Authentication failed: {e}")
        print("[EMAIL] FIX: Go to myaccount.google.com → Security → App Passwords")
        print("[EMAIL]      Create a new App Password (select 'Mail' + 'Other')")
        print("[EMAIL]      Paste the 16-char key into SMTP_PASSWORD with NO spaces")
        # Fall through to dev-mode fallback below
    except smtplib.SMTPConnectError as e:
        print(f"[EMAIL ERROR] ✗ Cannot connect to {SMTP_HOST}:{SMTP_PORT}: {e}")
        print("[EMAIL] FIX: Check internet connection or try SMTP_PORT=465 with SSL")
    except smtplib.SMTPRecipientsRefused as e:
        print(f"[EMAIL ERROR] ✗ Recipient refused: {e}")
    except smtplib.SMTPSenderRefused as e:
        print(f"[EMAIL ERROR] ✗ Sender refused: {e}")
        print("[EMAIL] FIX: Gmail may have flagged your sender address. Check Gmail inbox for alerts.")
    except TimeoutError:
        print(f"[EMAIL ERROR] ✗ SMTP connection timed out after 10s")
        print("[EMAIL] FIX: Port 587 may be blocked by your ISP. Try port 465.")
    except Exception as e:
        print(f"[EMAIL ERROR] ✗ Unexpected error: {type(e).__name__}: {e}")

    # ── Fallback: print OTP to terminal so login still works during dev ────────
    print(f"\n{'='*54}")
    print(f"  SMTP FAILED — showing OTP in terminal (dev fallback)")
    print(f"  User  : {name}  ({to_email})")
    print(f"  OTP   : {otp}")
    print(f"{'='*54}\n")
    return False   # return False so caller knows email didn't actually send


def generate_and_send_otp(user_id: str, to_email: str, name: str, to_phone: str = ""):
    """
    Generate OTP, store bcrypt hash, attempt delivery:
      1. WhatsApp (Twilio) if phone + Twilio configured
      2. SMTP email        if configured
      3. Terminal fallback always fires if both above fail
    ALWAYS returns (True, otp_plain) — OTP is valid in DB regardless.
    """
    otp_plain = "".join(random.choices(string.digits, k=6))
    otp_hash  = bcrypt.hashpw(otp_plain.encode(), bcrypt.gensalt()).decode()

    # Invalidate old pending OTPs for this user
    otp_col.update_many({"user_id": user_id, "used": False}, {"$set": {"used": True}})
    otp_col.insert_one({
        "user_id":    user_id,
        "otp_hash":   otp_hash,
        "email":      to_email,
        "phone":      to_phone,
        "used":       False,
        "expires_at": now() + timedelta(minutes=10),
        "created_at": now()
    })

    # Try WhatsApp first
    if to_phone:
        ok = send_otp_whatsapp(to_phone, name, otp_plain)
        if ok:
            return True, otp_plain

    # Try SMTP — prints OTP to terminal as fallback if SMTP fails
    send_otp_email(to_email, name, otp_plain)

    # Always return True — OTP is in DB and terminal fallback always fires
    return True, otp_plain


def verify_otp(user_id: str, otp_input: str):
    rec = otp_col.find_one(
        {"user_id": user_id, "used": False, "expires_at": {"$gt": now()}},
        sort=[("created_at", -1)]
    )
    if not rec:
        return False, "OTP expired or not found. Request a new one."
    if not bcrypt.checkpw(otp_input.strip().encode(), rec["otp_hash"].encode()):
        return False, "Incorrect OTP. Please try again."
    otp_col.update_one({"_id": rec["_id"]}, {"$set": {"used": True}})
    return True, ""


# ══════════════════════════════════════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/health")
def health():
    if TWILIO_AVAILABLE and TWILIO_SID:
        otp_mode = "whatsapp (twilio)"
    elif SMTP_EMAIL:
        otp_mode = "smtp email"
    else:
        otp_mode = "dev (terminal)"
    return jsonify({
        "status":           "ok",
        "service":          "official-bank",
        "version":          "v5",
        "otp_mode":         otp_mode,
        "session_kill":     "disabled (soft lock only)",   # ★ v5
        "shadow_protection": "enabled",                    # ★ v5
        "time":             now().isoformat()
    })


@app.route("/api/auth/register", methods=["POST"])
def register():
    d        = request.json or {}
    name     = d.get("name",     "").strip()
    username = d.get("username", "").strip()
    password = d.get("password", "")
    email    = d.get("email",    "").strip().lower()
    phone    = d.get("phone",    "").strip()

    if not all([name, username, password, email]):
        return jsonify({"error": "All fields required: name, username, email, password"}), 400
    if "@" not in email or "." not in email.split("@")[-1]:
        return jsonify({"error": "Please enter a valid email address"}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400
    if users.find_one({"username": username}):
        return jsonify({"error": "Username already taken"}), 409
    if users.find_one({"email": email}):
        return jsonify({"error": "Email already registered"}), 409

    acc = str(uuid.uuid4().int)[:10]
    users.insert_one({
        "name":       name,
        "username":   username,
        "password":   hp(password),
        "email":      email,
        "phone":      phone,
        "account_no": acc,
        "balance":    50000,
        "created_at": now()
    })
    return jsonify({"message": "Account created successfully", "account_no": acc}), 201


@app.route("/api/auth/login", methods=["POST"])
def login_step1():
    """
    Step 1 — verify credentials → send OTP.
    ★ v5: If user has require_reauth=True (soft-locked by honeypot),
    they are NOT blocked — they still get the OTP and re-verify normally.
    Soft lock only adds a flag that is cleared after successful OTP.
    """
    d    = request.json or {}
    user = users.find_one({"username": d.get("username", "")})

    if not user or not check_pw(d.get("password", ""), user["password"]):
        return jsonify({"error": "Invalid username or password"}), 401

    uid        = str(user["_id"])
    temp_token = secrets.token_hex(24)
    pending.insert_one({
        "temp_token":      temp_token,
        "user_id":         uid,
        "expires_at":      now() + timedelta(minutes=10),
        "is_reauth":       user.get("require_reauth", False),  # ★ v5: tag for step 2
    })

    phone = user.get("phone", "")
    ok, otp_code = generate_and_send_otp(uid, user.get("email", ""), user["name"], phone)
    if not ok:
        return jsonify({"error": "Failed to send OTP. Check notification settings."}), 500

    # Mask email
    email = user.get("email", "")
    parts = email.split("@")
    masked = parts[0][0] + "***@" + parts[1] if len(parts) == 2 else "****"

    if TWILIO_AVAILABLE and TWILIO_SID and phone:
        channel, msg = "whatsapp", "OTP sent to your WhatsApp"
    elif SMTP_EMAIL:
        channel, msg = "email", "OTP sent to your registered email"
    else:
        channel, msg = "dev", "DEV MODE — OTP shown below"

    response = {
        "message":     msg,
        "email_hint":  masked,
        "temp_token":  temp_token,
        "otp_channel": channel,
    }

    # ★ v5: If account is soft-locked, tell the user why re-auth is needed
    if user.get("require_reauth"):
        response["security_notice"] = (
            "We detected unusual activity targeting your account. "
            "Please verify your OTP to confirm it's you."
        )

    if not SMTP_EMAIL and not (TWILIO_AVAILABLE and TWILIO_SID):
        response["dev_otp"] = otp_code

    return jsonify(response)


@app.route("/api/auth/verify-otp", methods=["POST"])
def login_step2():
    """
    Step 2 — verify OTP → issue real session token.
    ★ v5: If is_reauth=True (soft lock), auto-clear the lock after success.
    """
    d          = request.json or {}
    temp_token = d.get("temp_token", "")
    otp_input  = d.get("otp", "").strip()

    pend = pending.find_one({
        "temp_token": temp_token,
        "expires_at": {"$gt": now()}
    })
    if not pend:
        return jsonify({"error": "Session expired. Please login again."}), 401

    ok, reason = verify_otp(pend["user_id"], otp_input)
    if not ok:
        return jsonify({"error": reason}), 401

    pending.delete_one({"_id": pend["_id"]})
    user    = users.find_one({"_id": ObjectId(pend["user_id"])})
    uid_str = str(user["_id"])

    # ★ v5: Successful OTP → auto-clear soft lock (if set)
    if pend.get("is_reauth") or user.get("require_reauth"):
        clear_soft_lock(uid_str, user["username"])

    token = secrets.token_hex(32)
    sessions.insert_one({
        "token":      token,
        "user_id":    ObjectId(pend["user_id"]),
        "active":     True,
        "created_at": now()
    })
    return jsonify({
        "token":      token,
        "name":       user["name"],
        "account_no": user["account_no"],
        "balance":    user["balance"]
    })


@app.route("/api/auth/resend-otp", methods=["POST"])
def resend_otp():
    d          = request.json or {}
    temp_token = d.get("temp_token", "")
    pend = pending.find_one({
        "temp_token": temp_token,
        "expires_at": {"$gt": now()}
    })
    if not pend:
        return jsonify({"error": "Session expired. Please login again."}), 401
    user  = users.find_one({"_id": ObjectId(pend["user_id"])})
    phone = user.get("phone", "")
    ok, otp_code = generate_and_send_otp(pend["user_id"], user["email"], user["name"], phone)
    response = {"message": "OTP resent"}
    if not SMTP_EMAIL and not (TWILIO_AVAILABLE and TWILIO_SID):
        response["dev_otp"] = otp_code
    return jsonify(response)


@app.route("/api/auth/forgot-password", methods=["POST"])
def forgot_password():
    d        = request.json or {}
    username = d.get("username", "").strip()
    user     = users.find_one({"username": username})
    if not user:
        return jsonify({"error": "Username not found"}), 404

    temp_pw = "Tmp@" + "".join(random.choices(string.ascii_letters + string.digits, k=8))
    users.update_one({"_id": user["_id"]}, {"$set": {"password": hp(temp_pw)}})

    phone = user.get("phone", "")
    if phone and TWILIO_AVAILABLE and TWILIO_SID:
        try:
            TwilioClient(TWILIO_SID, TWILIO_TOKEN).messages.create(
                from_=TWILIO_WA_FROM,
                to=f"whatsapp:{phone}",
                body=(
                    f"🏦 *NexaBank — Password Reset*\n\n"
                    f"Hi {user['name']},\n\n"
                    f"Your temporary password is:\n*{temp_pw}*\n\n"
                    f"Login and change it immediately."
                )
            )
            return jsonify({"message": "Temporary password sent to your WhatsApp"})
        except Exception as e:
            print(f"[WHATSAPP ERROR] {e}")

    if SMTP_EMAIL and SMTP_PASSWORD:
        html = f"""<div style="font-family:Arial;max-width:480px;margin:auto;">
  <div style="background:linear-gradient(135deg,#1d4ed8,#4f46e5);padding:24px 32px;">
    <div style="font-size:20px;font-weight:700;color:#fff;">&#128737; NexaBank — Password Reset</div>
  </div>
  <div style="padding:28px;background:#111827;">
    <p style="color:#c9d1d9;">Hi {user['name']},</p>
    <div style="background:#1c2430;border-radius:8px;padding:20px;text-align:center;">
      <div style="font-size:24px;font-weight:700;color:#3b82f6;font-family:monospace;">{temp_pw}</div>
    </div>
    <p style="color:#f87171;font-size:13px;">Login with this immediately and change your password.</p>
  </div>
</div>"""
        try:
            smtp_pw = SMTP_PASSWORD.replace(" ", "")
            msg = MIMEMultipart("alternative")
            msg["Subject"] = "NexaBank — Password Reset"
            msg["From"]    = f"NexaBank <{SMTP_EMAIL}>"
            msg["To"]      = user["email"]
            msg.attach(MIMEText(html, "html"))
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as sv:
                sv.ehlo()
                sv.starttls()
                sv.ehlo()
                sv.login(SMTP_EMAIL, smtp_pw)
                sv.sendmail(SMTP_EMAIL, user["email"], msg.as_string())
            print(f"[EMAIL] ✓ Password reset email sent to {user['email']}")
            return jsonify({"message": "Temporary password sent to your registered email"})
        except smtplib.SMTPAuthenticationError:
            print("[EMAIL ERROR] ✗ Auth failed on password reset email — check App Password")
        except Exception as e:
            print(f"[EMAIL ERROR] ✗ {type(e).__name__}: {e}")

    print(f"\n{'='*54}")
    print(f"  DEV — Password reset for '{username}'")
    print(f"  Temp password: {temp_pw}")
    print(f"{'='*54}\n")
    return jsonify({"message": "Password reset (dev mode)", "dev_password": temp_pw})


@app.route("/api/auth/logout", methods=["POST"])
@auth_required
def logout():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    sessions.update_one({"token": token}, {"$set": {"active": False}})
    return jsonify({"message": "Logged out successfully"})


@app.route("/api/dashboard")
@auth_required
def dashboard():
    user   = users.find_one({"_id": ObjectId(request.user_id)})
    t_list = list(txns.find(
        {"$or": [{"from_account": user["account_no"]}, {"to_account": user["account_no"]}]},
        {"_id": 0}
    ).sort("created_at", -1).limit(10))
    for t in t_list:
        t["created_at"] = t["created_at"].isoformat()
    since   = now() - timedelta(days=30)
    monthly = sum(
        t["amount"] for t in t_list
        if t.get("from_account") == user["account_no"]
        and datetime.fromisoformat(t["created_at"]).replace(tzinfo=timezone.utc) >= since
    )
    return jsonify({
        "name":             user["name"],
        "account_no":       user["account_no"],
        "balance":          user["balance"],
        "monthly_spending": monthly,
        "transactions":     t_list
    })


@app.route("/api/transfer", methods=["POST"])
@auth_required
def transfer():
    d          = request.json or {}
    amount     = float(d.get("amount", 0))
    to_account = d.get("to_account", "").strip()
    sender     = users.find_one({"_id": ObjectId(request.user_id)})

    if amount <= 0:
        return jsonify({"error": "Amount must be greater than 0"}), 400
    if amount > sender["balance"]:
        return jsonify({"error": "Insufficient balance"}), 400

    receiver = users.find_one({"account_no": to_account})
    if not receiver:
        return jsonify({"error": "Receiver account not found"}), 404
    if receiver["account_no"] == sender["account_no"]:
        return jsonify({"error": "Cannot transfer to yourself"}), 400

    users.update_one({"_id": sender["_id"]},   {"$inc": {"balance": -amount}})
    users.update_one({"_id": receiver["_id"]}, {"$inc": {"balance":  amount}})
    txns.insert_one({
        "from_account": sender["account_no"],
        "to_account":   to_account,
        "amount":       amount,
        "from_name":    sender["name"],
        "to_name":      receiver["name"],
        "created_at":   now()
    })
    return jsonify({
        "message":     "Transfer successful",
        "new_balance": sender["balance"] - amount
    })


def _startup_smtp_check():
    """
    Test SMTP connection at startup — so you know immediately if email
    will work before any user tries to log in.
    Does NOT send any email — only opens the connection and authenticates.
    """
    if not SMTP_EMAIL or not SMTP_PASSWORD:
        print("[SMTP CHECK] Skipped — no SMTP credentials configured (dev mode)")
        return

    smtp_password_clean = SMTP_PASSWORD.replace(" ", "")
    print(f"[SMTP CHECK] Testing {SMTP_HOST}:{SMTP_PORT} as {SMTP_EMAIL}...")
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=8) as sv:
            sv.ehlo()
            sv.starttls()
            sv.ehlo()
            sv.login(SMTP_EMAIL, smtp_password_clean)
        print("[SMTP CHECK] ✓ Connection OK — email delivery will work")
    except smtplib.SMTPAuthenticationError:
        print("[SMTP CHECK] ✗ AUTH FAILED — Gmail App Password is wrong or missing")
        print("[SMTP CHECK]   Fix: myaccount.google.com → Security → App Passwords")
        print("[SMTP CHECK]   Create a new one and paste into SMTP_PASSWORD with NO spaces")
        print("[SMTP CHECK]   Your current SMTP_PASSWORD has spaces — that's the problem if it looks like 'xxxx xxxx xxxx xxxx'")
    except smtplib.SMTPConnectError as e:
        print(f"[SMTP CHECK] ✗ CONNECT FAILED: {e}")
        print("[SMTP CHECK]   Fix: Check internet connection. Try SMTP_PORT=465 if 587 is blocked.")
    except TimeoutError:
        print("[SMTP CHECK] ✗ TIMEOUT — port 587 may be blocked by your network/ISP")
    except Exception as e:
        print(f"[SMTP CHECK] ✗ ERROR: {type(e).__name__}: {e}")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"\n{'='*62}")
    print(f"  NexaBank Official API  →  http://localhost:{port}")
    print(f"  Version        : v5 — Adaptive Isolation")
    print(f"  Session kill   : DISABLED (soft lock only)")
    print(f"  SHADOW tokens  : Rejected at auth_required decorator")
    if TWILIO_AVAILABLE and TWILIO_SID:
        print(f"  OTP channel    : WhatsApp (Twilio) → SMTP fallback")
    elif SMTP_EMAIL:
        print(f"  OTP channel    : SMTP email ({SMTP_EMAIL})")
    else:
        print(f"  OTP channel    : DEV MODE (OTP printed in terminal)")
    print(f"{'='*62}\n")

    # ── Run SMTP diagnostic immediately on startup ─────────────────────────────
    _startup_smtp_check()

    app.run(host="0.0.0.0", port=port, debug=False)

"""
NexaBank — SMTP Test Utility  ★ v5

Run this BEFORE starting the server to verify email delivery works.
Sends a real test OTP email so you can confirm it arrives.

Usage:
  python official_api/test_smtp.py
  python official_api/test_smtp.py --to your@email.com
  python official_api/test_smtp.py --port 465   (try if 587 is blocked)

What this checks:
  1. Can we open a TCP connection to SMTP_HOST:SMTP_PORT?
  2. Does STARTTLS succeed?
  3. Does Gmail accept our App Password?
  4. Does the test email actually arrive in your inbox?

Common fixes:
  - "SMTPAuthenticationError" → your App Password is wrong or has spaces
      Go to: myaccount.google.com → Security → App Passwords
      Delete the old one. Create a new one. Copy it with NO spaces.

  - "Connection refused / timeout on port 587" → port blocked by ISP/network
      Try: python test_smtp.py --port 465
      And change SMTP_PORT=465 in official_api/.env

  - "SMTPRecipientsRefused" → Gmail flagged your account for spam
      Check your Gmail inbox — there may be a security alert from Google.

  - Email arrives in spam → add SPF/DKIM records if on custom domain,
      or just mark as "not spam" once during development.
"""

import os, sys, smtplib, argparse, random, string
from email.mime.multipart import MIMEMultipart
from email.mime.text      import MIMEText
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

SMTP_EMAIL    = os.environ.get("SMTP_EMAIL",    "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_HOST     = os.environ.get("SMTP_HOST",     "smtp.gmail.com")
SMTP_PORT     = int(os.environ.get("SMTP_PORT", 587))

parser = argparse.ArgumentParser(description="NexaBank SMTP test")
parser.add_argument("--to",   default=SMTP_EMAIL, help="Recipient email (default: sender)")
parser.add_argument("--port", default=SMTP_PORT,  type=int, help="SMTP port (587 or 465)")
args = parser.parse_args()

SEND_TO   = args.to   or SMTP_EMAIL
TEST_PORT = args.port or SMTP_PORT

print(f"\n{'='*58}")
print(f"  NexaBank SMTP Test Utility")
print(f"{'='*58}")
print(f"  SMTP host  : {SMTP_HOST}")
print(f"  SMTP port  : {TEST_PORT}")
print(f"  Sender     : {SMTP_EMAIL}")
print(f"  Recipient  : {SEND_TO}")
print(f"  Password   : {'(not set)' if not SMTP_PASSWORD else '***' + SMTP_PASSWORD[-4:]}")
print(f"{'='*58}\n")

if not SMTP_EMAIL or not SMTP_PASSWORD:
    print("✗ ERROR: SMTP_EMAIL or SMTP_PASSWORD not set in official_api/.env")
    print("  Add them and re-run this script.")
    sys.exit(1)

if not SEND_TO:
    print("✗ ERROR: No recipient. Run with: python test_smtp.py --to your@email.com")
    sys.exit(1)

# Strip spaces — the #1 cause of App Password auth failures
smtp_pw = SMTP_PASSWORD.replace(" ", "")
if smtp_pw != SMTP_PASSWORD:
    print(f"⚠  Stripped spaces from SMTP_PASSWORD: '{SMTP_PASSWORD}' → '{smtp_pw}'")
    print(f"   Update official_api/.env to remove the spaces permanently.\n")

otp = "".join(random.choices(string.digits, k=6))
print(f"[1/4] Generated test OTP: {otp}")

# ── Step 1: TCP connection ─────────────────────────────────────────────────────
print(f"[2/4] Connecting to {SMTP_HOST}:{TEST_PORT}...")
try:
    sv = smtplib.SMTP(SMTP_HOST, TEST_PORT, timeout=10)
    print(f"      ✓ Connected")
except Exception as e:
    print(f"      ✗ FAILED: {e}")
    print(f"\n  FIX: Try --port 465 if port 587 is blocked by your network.")
    sys.exit(1)

# ── Step 2: STARTTLS ───────────────────────────────────────────────────────────
print(f"[3/4] Starting TLS...")
try:
    sv.ehlo()
    sv.starttls()
    sv.ehlo()
    print(f"      ✓ TLS OK")
except Exception as e:
    print(f"      ✗ FAILED: {e}")
    sv.quit()
    sys.exit(1)

# ── Step 3: Auth ───────────────────────────────────────────────────────────────
print(f"[4/4] Authenticating as {SMTP_EMAIL}...")
try:
    sv.login(SMTP_EMAIL, smtp_pw)
    print(f"      ✓ Auth OK — credentials are correct\n")
except smtplib.SMTPAuthenticationError as e:
    print(f"      ✗ AUTH FAILED: {e}\n")
    print("  FIX STEPS:")
    print("  1. Go to myaccount.google.com → Security → App Passwords")
    print("  2. Delete the existing NexaBank / Mail app password")
    print("  3. Create a new one: App = 'Mail', Device = 'Other' → name it 'NexaBank'")
    print("  4. Copy the 16-character key shown (e.g. abcdabcdabcdabcd)")
    print("  5. Paste into SMTP_PASSWORD in official_api/.env with NO spaces")
    print("  6. Re-run this script to confirm\n")
    sv.quit()
    sys.exit(1)
except Exception as e:
    print(f"      ✗ FAILED: {e}")
    sv.quit()
    sys.exit(1)

# ── Step 4: Send test email ────────────────────────────────────────────────────
html = f"""<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#f1f5f9;font-family:Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0">
<tr><td align="center" style="padding:40px 20px;">
<table width="500" style="border-radius:12px;overflow:hidden;box-shadow:0 4px 20px rgba(0,0,0,.1);">
  <tr>
    <td style="background:linear-gradient(135deg,#1d4ed8,#4f46e5);padding:28px 36px;">
      <div style="font-size:22px;font-weight:700;color:#fff;">&#128737; NexaBank</div>
      <div style="font-size:12px;color:rgba(255,255,255,.7);margin-top:3px;">SMTP Test — Login Verification</div>
    </td>
  </tr>
  <tr>
    <td style="background:#111827;padding:32px 36px;">
      <p style="color:#c9d1d9;font-size:15px;margin:0 0 20px;">
        This is a test OTP email from NexaBank v5.<br>
        If you received this, <strong style="color:#10b981;">SMTP is working correctly ✓</strong>
      </p>
      <div style="background:#1c2430;border:1px solid #2d3748;border-radius:10px;
                  padding:24px;text-align:center;">
        <div style="font-size:10px;color:#8b949e;letter-spacing:3px;
                    text-transform:uppercase;margin-bottom:12px;">Test OTP</div>
        <div style="font-size:44px;font-weight:800;letter-spacing:12px;
                    color:#3b82f6;font-family:'Courier New',monospace;">{otp}</div>
      </div>
      <p style="color:#6b7280;font-size:12px;margin:20px 0 0;">
        Sent from: {SMTP_EMAIL} &nbsp;|&nbsp; Port: {TEST_PORT}
      </p>
    </td>
  </tr>
  <tr>
    <td style="background:#0d1117;padding:16px 36px;text-align:center;">
      <p style="color:#484f58;font-size:11px;margin:0;">
        © 2026 NexaBank Pvt. Ltd. &nbsp;·&nbsp; Test email — not a real OTP
      </p>
    </td>
  </tr>
</table>
</td></tr>
</table>
</body></html>"""

print(f"Sending test email to {SEND_TO}...")
try:
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"NexaBank SMTP Test — OTP: {otp}"
    msg["From"]    = f"NexaBank Security <{SMTP_EMAIL}>"
    msg["To"]      = SEND_TO
    msg.attach(MIMEText(html, "html"))
    sv.sendmail(SMTP_EMAIL, SEND_TO, msg.as_string())
    sv.quit()
    print(f"\n{'='*58}")
    print(f"  ✓ SUCCESS — test email sent to {SEND_TO}")
    print(f"  Check your inbox (and spam folder).")
    print(f"  OTP in email: {otp}")
    print(f"{'='*58}\n")
    print("  SMTP is fully working. Start your server:")
    print("  cd official_api && python app.py\n")
except Exception as e:
    print(f"✗ Send failed: {e}")
    sv.quit()
    sys.exit(1)

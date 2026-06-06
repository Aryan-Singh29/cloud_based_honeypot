"""
manage_admins.py — BankSecure v6 Admin Account Manager
=======================================================
Securely create, list, and delete ThreatOps admin accounts.
Requires the superadmin credentials (from .env) to authenticate.

Roles:
  viewer     — read-only (view attacks, sessions, customers)
  analyst    — read + release session blocks
  superadmin — full access + can create/delete other admins

Usage:
    python manage_admins.py create
    python manage_admins.py list
    python manage_admins.py delete <username>
    python manage_admins.py --url http://your-ec2-ip create
"""

import sys, argparse, json, getpass
import urllib.request, urllib.error


def api(url, path, method="GET", body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body else None
    req  = urllib.request.Request(f"{url}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:    return e.code, json.loads(e.read())
        except: return e.code, {"error": f"HTTP {e.code}"}
    except Exception as ex:
        return 0, {"error": str(ex)}


def get_superadmin_token(base_url):
    """Authenticate as superadmin and return token."""
    print("\n  Superadmin login required to manage accounts.")
    username = input("  Superadmin username: ").strip()
    password = getpass.getpass("  Superadmin password: ")

    status, body = api(base_url, "/api/admin/login", method="POST",
                       body={"username": username, "password": password})
    if status != 200:
        print(f"\n  ✗ Login failed: {body.get('error', 'Unknown error')}")
        sys.exit(1)

    role = body.get("role", "")
    if role != "superadmin":
        print(f"\n  ✗ Account '{username}' has role '{role}' — only superadmin can manage accounts.")
        sys.exit(1)

    print(f"  ✓ Authenticated as superadmin '{username}'\n")
    return body["token"]


def cmd_create(base_url, token):
    print("  ─── Create New Admin Account ───────────────────────")
    new_username = input("  New username       : ").strip()
    new_name     = input("  Full name          : ").strip()
    new_email    = input("  Email (for OTP)    : ").strip()
    new_phone    = input("  Phone (WhatsApp, e.g. +919876543210, or blank): ").strip()
    new_password = getpass.getpass("  New password       : ")
    confirm_pw   = getpass.getpass("  Confirm password   : ")

    if new_password != confirm_pw:
        print("  ✗ Passwords do not match.")
        sys.exit(1)

    print("  Role options: viewer | analyst | superadmin")
    role = input("  Role               : ").strip().lower()

    # Validate before sending
    if len(new_username) < 4:
        print("  ✗ Username must be at least 4 characters.")
        sys.exit(1)
    if len(new_password) < 10:
        print("  ✗ Password must be at least 10 characters.")
        sys.exit(1)
    if role not in ("viewer", "analyst", "superadmin"):
        print("  ✗ Role must be: viewer | analyst | superadmin")
        sys.exit(1)
    if not new_name:
        print("  ✗ Full name is required.")
        sys.exit(1)
    if not new_email or "@" not in new_email:
        print("  ✗ A valid email is required (used for OTP security alerts).")
        sys.exit(1)

    payload = {
        "username": new_username,
        "password": new_password,
        "role":     role,
        "name":     new_name,
        "email":    new_email,
        "phone":    new_phone,
    }

    status, body = api(base_url, "/api/admin/create-admin", method="POST", token=token,
                       body=payload)

    if status == 201:
        print(f"\n  ✓ Admin account created:")
        print(f"    Username : {body['username']}")
        print(f"    Role     : {body['role']}")
        print(f"    Email    : {new_email}")
        if new_phone:
            print(f"    Phone    : {new_phone}  (OTP via WhatsApp if available)")
        print(f"\n  They can now log in at threat_site/index.html")
        print(f"  If their account is soft-locked, OTP will be sent to {new_email}")
    else:
        print(f"\n  ✗ Failed: {body.get('error', 'Unknown error')}")


def cmd_list(base_url, token):
    status, body = api(base_url, "/api/admin/list-admins", token=token)
    if status != 200:
        print(f"  ✗ {body.get('error', 'Unknown error')}")
        sys.exit(1)

    admins = body.get("admins", [])
    print(f"\n  ─── ThreatOps Admin Accounts ({len(admins)}) ──────────────────────")
    print(f"  {'USERNAME':<20} {'ROLE':<12} {'EMAIL':<30} {'PHONE':<16} {'LOCKED':<8} {'SOURCE'}")
    print(f"  {'─'*95}")
    for a in admins:
        source  = a.get("source", "db")
        locked  = "⚠ LOCKED" if a.get("require_reauth") else "—"
        email   = a.get("email", "—")
        phone   = a.get("phone", "—") or "—"
        note    = a.get("note", "")
        print(f"  {a['username']:<20} {a['role']:<12} {email:<30} {phone:<16} {locked:<8} {source}  {note}")
    print()


def cmd_delete(base_url, token, username):
    if not username:
        print("  ✗ Provide a username: python manage_admins.py delete <username>")
        sys.exit(1)

    confirm = input(f"  Delete admin '{username}'? This revokes all their sessions. [y/N]: ").strip()
    if confirm.lower() != "y":
        print("  Cancelled.")
        return

    status, body = api(base_url, f"/api/admin/delete-admin/{username}", method="DELETE", token=token)
    if status == 200:
        print(f"  ✓ {body['message']}")
    else:
        print(f"  ✗ {body.get('error', 'Unknown error')}")


def main():
    parser = argparse.ArgumentParser(description="BankSecure v6 — Admin Account Manager")
    parser.add_argument("command", choices=["create", "list", "delete"],
                        help="create | list | delete")
    parser.add_argument("username", nargs="?", default=None,
                        help="Username to delete (for 'delete' command)")
    parser.add_argument("--url", default="http://localhost:5001",
                        help="Honeypot API base URL")
    args = parser.parse_args()

    print(f"\n{'═'*60}")
    print(f"  BankSecure v6 — Admin Account Manager")
    print(f"  API: {args.url}")
    print(f"{'═'*60}")

    # Health check
    try:
        urllib.request.urlopen(f"{args.url}/api/health", timeout=3)
    except Exception:
        print(f"\n  ✗ Cannot reach {args.url}")
        print(f"    Start honeypot API: cd honeypot_api && python app.py\n")
        sys.exit(1)

    token = get_superadmin_token(args.url)

    if args.command == "create":
        cmd_create(args.url, token)
    elif args.command == "list":
        cmd_list(args.url, token)
    elif args.command == "delete":
        cmd_delete(args.url, token, args.username)


if __name__ == "__main__":
    main()

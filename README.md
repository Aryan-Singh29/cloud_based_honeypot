# NexaBank — Adaptive Isolation Architecture

A production-style banking honeypot system with ML anomaly detection,
session-first architecture, and a full deception backend for attackers.

---

## Project information

- **Project name:** NexaBank
- **Folder:** `banksecure_v9/`
- **Type:** Group project
- **Use:** University final year submission

### Group members
- Aryan Singh
- Harsh Kumar Singh
- Sudhanshu sekhar pradhan

### Supervisor / guide
- Dr. Srikant Kumar Sahoo

### Submission note
This repository contains the group final year project for an adaptive banking honeypot system.
The main implementation is located in the `banksecure_v9/` folder.

---

## Project objective

BankSecure is designed to detect and isolate suspicious banking traffic while
keeping legitimate users unaffected. It combines ML anomaly detection, session-
based risk scoring, and a decoy backend to reduce attacker visibility and
protect real account data.

---

## Quick start

1. Clone or download the repository.
2. Open the project folder `banksecure_v9/`.
3. Create a Python virtual environment.
4. Install dependencies with `pip install -r honeypot_api/requirements.txt` and
   `pip install -r official_api/requirements.txt`.
5. Configure `honeypot_api/.env` and `official_api/.env`.
6. Run the seed script and start both APIs.

---

## Important folders

- `banksecure_v9/` — main project folder
- `banksecure_v9/shared/` — shared helpers and risk engine
- `banksecure_v9/honeypot_api/` — honeypot backend and detection API
- `banksecure_v9/official_api/` — official banking API
- `banksecure_v9/honeypot_site/` — fake admin portal
- `banksecure_v9/official_site/` — real banking portal
- `banksecure_v9/threat_site/` — ThreatOps dashboard

---

## Details from the project

### What changed in v5

| Area | v4 behaviour | v5 behaviour |
|---|---|---|
| Session tags | `active/blocked` boolean | `LEGIT / MONITORED / THROTTLED / SHADOW` |
| Fingerprint | UA + accept-language + **username** | UA + accept-language **only** (username rotations no longer bypass tracking) |
| Escalation | Risk ≥ 80 → hard block immediately | Requires `hit_count` guard + `pattern_diversity ≥ 2` |
| SHADOW response | Hard 401 returned | Convincing decoy backend — fake tokens, fake dashboard, fake transfers |
| Real session kill | `terminate_user_sessions_by_username` killed live user sessions | `soft_lock_targeted_account` — sets `require_reauth` only; no sessions killed |
| Risk decay | None — sessions stayed blocked forever | Background thread decays -2 to -5 pts/hr; SHADOW never decays |
| ML boost | Re-boosted same session on every run | Idempotent — `ml_boosted_at` prevents re-boost within 6 hours |
| Session_tag updates | ML only set `action`/`status` | ML now also updates `session_tag` so middleware gates correctly |
| Pattern diversity | Not checked | SHADOW requires ≥ 2 distinct attack types from same fingerprint |
| Confidence scoring | All triggers equal weight | Each trigger weighted by `CONFIDENCE` factor (0.45–0.95) |

---

## Project structure

```
banksecure_v9/
├── shared/
│   ├── __init__.py
│   ├── config.py          ← all thresholds, weights, env vars
│   ├── db.py              ← MongoClient + all collection refs
│   ├── risk_engine.py     ← scoring, decay, session processor, soft_lock
│   ├── classifiers.py     ← SQL/XSS/UA regex patterns + classify()
│   └── utils.py           ← geoip, parse_platform, parse_browser, now()
│
├── honeypot_api/
│   ├── __init__.py
│   ├── app.py             ← Flask app + all routes
│   ├── middleware.py      ← before_request session gate
│   ├── decoy_backend.py   ← deterministic fake bank data per session
│   ├── ml_analyser.py     ← IsolationForest (idempotent v5)
│   ├── seed.py            ← DB reset + index creation
│   ├── run_demo_attacks.py← full attack simulation (9 phases)
│   ├── attack_ar432.py    ← quick personal attack script
│   ├── requirements.txt
│   └── .env
│
├── official_api/
│   ├── app.py             ← Real bank API (soft_lock aware)
│   ├── requirements.txt
│   └── .env
│
├── honeypot_site/
│   └── index.html         ← Fake admin portal (honeypot front door)
│
├── official_site/
│   └── index.html         ← Real bank customer portal
│
└── threat_site/
    └── index.html         ← ThreatOps intelligence dashboard
```

---

## Session tag system

```
Incoming request
    ↓
before_request middleware reads fingerprint → looks up session_tag
    ↓
┌─────────────┬──────────────────────────────────────────────────────────┐
│ LEGIT       │ Full real backend. Minimal logging.                      │
│ MONITORED   │ Full real backend. Silent extra telemetry. No friction.  │
│ THROTTLED   │ Real backend + jitter delay 1.5–4s before route runs.   │
│ SHADOW      │ Intercepted by middleware. Decoy backend only.           │
│             │ Never reaches real route. All actions fake-succeed.      │
└─────────────┴──────────────────────────────────────────────────────────┘
```

### Risk thresholds

| Risk score | Tag | Action |
|---|---|---|
| 0–19 | LEGIT | Silent monitoring |
| 20–39 | MONITORED | Silent extra logging |
| 40–59 | MONITORED | Elevated silent telemetry |
| 60–79 | THROTTLED | Jitter 1.5–4s on every response |
| 80–100 | SHADOW | Full decoy — no real backend touched |

### Escalation guards

Before upgrading a session's tag, two guards must pass:

1. **hit_count guard** — minimum number of attack hits required per tier:
   - MONITORED: `hit_count ≥ 1`
   - THROTTLED: `hit_count ≥ 2`
   - SHADOW: `hit_count ≥ 3`

2. **Pattern diversity guard** (SHADOW only) — session must have triggered
   ≥ 2 distinct attack patterns (e.g. SQL injection + XSS, or SQL + honeypot access).
   A single attack type, no matter how many times repeated, cannot alone trigger SHADOW.

### Risk decay (background thread)

| Tag | Decay rate |
|---|---|
| LEGIT | -5 pts/hr |
| MONITORED | -3 pts/hr |
| THROTTLED | -2 pts/hr |
| SHADOW | 0 (manual release only via `/api/threat-intel/release-shadow`) |

---

## Confidence-weighted scoring

Each attack pattern has a confidence factor. The risk delta is multiplied
by confidence so low-certainty signals (e.g. short password = dictionary attack)
contribute less to escalation than high-certainty signals (SQL injection).

| Pattern | Base | Confidence | Effective delta |
|---|---|---|---|
| sql_injection | 50 | 0.95 | +47 |
| xss_attempt | 40 | 0.90 | +36 |
| honeypot_access | 30 | 0.85 | +25 |
| session_hijacking | 30 | 0.80 | +24 |
| endpoint_scanning | 20 | 0.65 | +13 |
| high_request_rate | 20 | 0.60 | +12 |
| suspicious_ua | 10 | 0.70 | +7 |
| brute_force | 10 | 0.55 | +5 |
| credential_stuffing | 20 | 0.50 | +10 |
| dictionary_attack | 10 | 0.45 | +4 |
| ml_anomaly | 30 | 0.80 | +24 |

---

## Decoy backend

SHADOW sessions receive convincing fake responses generated by `DecoyBackend`.

- **Deterministic per session**: same `session_id` always produces the same
  fake name, balance, account number, and transaction history.
  Attackers probing for inconsistencies find none.
- **Always succeeds**: fake transfers return a reference ID and a decreasing
  balance. Fake logins return a session token starting with `DECOY_`.
- **Never touches real collections**: all data comes from `banksecure_decoy`
  or is generated in memory. Production data is physically unreachable.
- **Full telemetry**: every SHADOW interaction is logged to `session_events`
  with `in_decoy_mode: true` for the ThreatOps intelligence feed.

---

## Protecting legitimate users

Three mechanisms ensure real users are never affected:

1. **No IP blocking** — all punishment is fingerprint-scoped.
   Two people on the same network/VPN are never both affected.

2. **Soft lock instead of session kill** — when an attacker targets a real
   account, `soft_lock_targeted_account()` sets `require_reauth: true` on
   the account. Existing active sessions keep working. The user simply gets
   an OTP re-verification on their next login, which auto-clears the flag.

3. **SHADOW tokens rejected silently** — if an attacker somehow obtains a
   `DECOY_*` token and tries it against the official API, `auth_required`
   rejects it with a standard 401. No information is leaked.

---

## Local setup from a fresh system

These steps run the project directly on the machine that hosts it using the
local Flask APIs and a local MongoDB service.

### 1. Install required software

Install these first:

- Python 3.12
- MongoDB Community Server
- VS Code with the Live Server extension, or any simple static file server

After installing MongoDB, make sure the MongoDB service is running. On Windows,
open Services and start `MongoDB Server`, or run MongoDB from its installed
`bin` folder.

### 2. Open the project folder

```powershell
cd "C:\path\to\banksecure_v9"
```

If you copied the project to a new system, keep this folder structure unchanged.
The APIs import shared modules using the current layout.

### 3. Create and activate a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

If PowerShell blocks activation, run this once in PowerShell as your user:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Then activate the virtual environment again.

### 4. Install Python packages

```powershell
pip install -r .\honeypot_api\requirements.txt
pip install -r .\official_api\requirements.txt
```

### 5. Configure `.env` files

Check these files:

- `honeypot_api/.env`
- `official_api/.env`

For local running, both should use MongoDB on the same system:

```env
MONGO_URI=mongodb://localhost:27017
```

The honeypot API also requires:

```env
ADMIN_USERNAME=threatops
ADMIN_PASSWORD=your_password_here
PORT=5001
```

The official API should use:

```env
PORT=5000
```

SMTP and Twilio values are optional for local testing. If SMTP is not set, admin
OTP fallback is printed in the backend terminal during development.

### 6. Seed the local database

Run this from the `banksecure_v9` folder:

```powershell
python .\honeypot_api\seed.py
```

This creates the demo bank users, honeypot collections, indexes, and admin data
inside your local MongoDB.

### 7. Start both APIs

Open two terminals.

Terminal 1:

```powershell
cd "C:\path\to\banksecure_v9\official_api"
..\.venv\Scripts\Activate.ps1
python app.py
```

Terminal 2:

```powershell
cd "C:\path\to\banksecure_v9\honeypot_api"
..\.venv\Scripts\Activate.ps1
python app.py
```

Confirm both health URLs work on the same machine:

```txt
http://localhost:5000/api/health
http://localhost:5001/api/health
```

### 8. Open the frontends

Open these files with Live Server or directly in a browser:

- `official_site/index.html` - customer portal
- `honeypot_site/index.html` - fake admin honeypot login
- `threat_site/index.html` - ThreatOps dashboard

The frontend pages now call the APIs directly on the same host:

```txt
http://<host>:5000
http://<host>:5001
```

So if another device opens Live Server at `http://192.168.1.20:5500`, that
device will call:

```txt
http://192.168.1.20:5000
http://192.168.1.20:5001
```

Make sure Windows Firewall allows inbound connections to ports `5000`, `5001`,
and your Live Server port, usually `5500`.

### 9. Optional test scripts

```powershell
python .\honeypot_api\run_demo_attacks.py
python .\honeypot_api\run_demo_attacks.py --validate-shadow
python .\honeypot_api\ml_analyser.py
python .\honeypot_api\ml_analyser.py --collect-only
```

For ML evaluation with the template dataset:

```powershell
python .\honeypot_api\evaluate_ml.py --dataset .\honeypot_api\ml_dataset_template.csv
```

The ML layer is an IsolationForest behavioral risk prioritizer beside the rule
classifier. It uses synthetic normal windows plus rolling feature history. See
`docs/ML_EVALUATION.md` for the two-day collection and labeled CSV evaluation
workflow.

---

## ThreatOps API reference

All admin endpoints require `Authorization: Bearer <token>` from `/api/admin/login`.

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | System health + feature flags |
| POST | `/api/admin/login` | ThreatOps login |
| POST | `/api/admin/logout` | Logout |
| GET | `/api/admin/dashboard` | Full stats overview |
| GET | `/api/admin/customers` | All bank customers |
| GET | `/api/admin/customer/<id>` | Customer detail + sessions |
| GET | `/api/admin/transactions` | All transactions |
| GET | `/api/admin/attack-log` | Raw attack log |
| GET | `/api/threat-intel/attacker-sessions` | Live attacker sessions |
| GET | `/api/threat-intel/session/<id>` | Full session detail + decoy interactions |
| GET | `/api/threat-intel/risk-history/<id>` | Risk score evolution chart data ★ v5 |
| GET | `/api/threat-intel/blocked-sessions` | Soft-locked accounts |
| POST | `/api/threat-intel/release-shadow` | Release session from SHADOW → THROTTLED ★ v5 |
| POST | `/api/threat-intel/unblock-session` | Clear soft lock |
| POST | `/api/threat-intel/whitelist-session` | Mark as false positive |
| POST | `/api/threat-intel/extend-block` | Extend soft lock window |
| GET | `/api/threat-intel/honeypot-hits` | Trap endpoint hit counts |
| GET | `/api/threat-intel/ml-results` | ML anomaly results |
| GET | `/api/threat-intel/analytics` | Tag distribution + hourly chart data |
| GET | `/api/honeypot/stats` | Public stats (no auth needed) |

---

## Demo accounts

Password for all: `Demo@1234`

| Username | Account | Balance |
|---|---|---|
| harsh99 | 8947403847 | ₹50,000 |
| aryan22 | 7632910485 | ₹75,000 |
| sudhansu | 3318490217 | ₹30,000 |

ThreatOps superadmin credentials come from `honeypot_api/.env`.

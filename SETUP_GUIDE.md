# RADAR Complete Setup, Telegram, Testing & GitHub Guide

A beginner-friendly, end-to-end guide for setting up **RADAR (Real-time Autonomous Defense And Response)** on Windows, configuring optional Telegram alerts, running and testing live detections, and safely pushing your code to GitHub.

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Project Folder Layout](#2-project-folder-layout)
3. [First-Time Project Setup (Windows PowerShell)](#3-first-time-project-setup-windows-powershell)
4. [Optional Environment Settings (AI & Geolocation)](#4-optional-environment-settings-ai--geolocation)
5. [Running RADAR](#5-running-radar)
6. [Telegram Alerts Setup (Beginner Guide)](#6-telegram-alerts-setup-beginner-guide)
7. [Testing Attack Detection (Windows & Kali)](#7-testing-attack-detection-windows--kali)
8. [Troubleshooting](#8-troubleshooting)
9. [Safely Pushing to GitHub](#9-safely-pushing-to-github)

---

## 1. Prerequisites

Make sure the following are installed on your machine:

| Tool | Recommended Version | Verify Command |
| :--- | :--- | :--- |
| **Python** | 3.10+ (3.12 recommended; 3.14 also works) | `python --version` |
| **Node.js** | 18.0+ | `node --version` |
| **npm** | 9.0+ | `npm --version` |
| **Git** | Latest | `git --version` |

> **Why bare-metal instead of Docker?**
> RADAR monitors inbound network ports directly on your host adapter (`22`, `80`, `443`, `445`, `3389`, `8080`). Container networking restricts raw/host port capture, so running directly on localhost is recommended.

---

## 2. Project Folder Layout

When extracted from GitHub as a zip, the project sits inside a nested folder:

```text
RADAR-main/
└── RADAR-main/                 <-- Git repo root (.gitignore, README.md, SETUP_GUIDE.md)
    └── radar/                  <-- Application root (.env, .venv, backend/, frontend/)
        ├── .env                <-- Your private secrets (NEVER commit this!)
        ├── .env.example        <-- Safe template to copy into .env
        ├── attack_tools/       <-- Built-in attack simulation scripts
        ├── backend/            <-- FastAPI backend, live capture, Telegram notifier
        ├── frontend/           <-- React + Vite + Three.js 3D Globe dashboard
        └── tests/              <-- Unit tests
```

Throughout this guide, PowerShell commands assume you start from:

```powershell
cd C:\Users\pavan\Downloads\RADAR-main\RADAR-main\radar
```

*(Adjust the path if you moved or cloned the folder somewhere else.)*

---

## 3. First-Time Project Setup (Windows PowerShell)

You only need to do these steps **once**.

### Step 1: Create your `.env` file

```powershell
cd C:\Users\pavan\Downloads\RADAR-main\RADAR-main\radar
if (!(Test-Path .env)) { Copy-Item .env.example .env }
```

### Step 2: Create Python virtual environment & install backend packages

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

### Step 3: Install frontend Node packages

```powershell
cd frontend
npm install
cd ..
```

*(Optional)* Check which ports are available for RADAR's live capture listener and run unit tests:

```powershell
.\.venv\Scripts\python.exe -m backend.live_capture --check-ports
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## 4. Optional Environment Settings (AI & Geolocation)

Open `radar\.env` in a text editor (`notepad .env`). RADAR works out of the box with defaults, but you can customize:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | placeholder | Needed only if you want Gemini AI incident reports |
| `ANTHROPIC_API_KEY` | placeholder | Optional Claude fallback (`AI_PROVIDER=claude`) |
| `GEO_PROVIDER` | `ipapi` | Free IP geolocation (`ip-api.com`, no key required, 45 req/min). Set `ipinfo` + `GEO_API_KEY` to switch |
| `BACKEND_PORT` | `8080` | FastAPI backend port |
| `FRONTEND_ORIGIN` | `http://localhost:5173` | Frontend URL used in CORS and Telegram incident links |
| `DATABASE_PATH` | `./radar.db` | Local SQLite database path (auto-created on first run) |

> **Security rule:** Never put real API keys or tokens in `.env.example`, `README.md`, or source code. Keep them strictly inside `.env`.

---

## 5. Running RADAR

Open **two** PowerShell windows.

### Window 1 — Backend (FastAPI + Live Capture)

```powershell
cd C:\Users\pavan\Downloads\RADAR-main\RADAR-main\radar
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 0.0.0.0 --port 8080 --reload
```

On first launch, this automatically:
- Creates and seeds `radar.db`
- Starts the synthetic event generator
- Starts the live capture engine
- Starts the Telegram notifier (only if both `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are set)

*(Tip: use `--host 127.0.0.1` instead of `0.0.0.0` if you only want local-machine access to the API.)*

### Window 2 — Frontend (React + Vite)

```powershell
cd C:\Users\pavan\Downloads\RADAR-main\RADAR-main\radar\frontend
npm run dev
```

### URLs Once Running

| Service | URL |
| :--- | :--- |
| **Dashboard (3D Globe & Live Feed)** | `http://localhost:5173` |
| **Backend API** | `http://localhost:8080` |
| **Interactive API Docs (Swagger)** | `http://localhost:8080/api/docs` |
| **Live Capture Status** | `http://localhost:8080/api/live/status` |

---

## 6. Telegram Alerts Setup (Beginner Guide)

### Do I need Telegram or a Chat ID?

- **To run RADAR without Telegram:** **No.** Leave `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` blank. Every dashboard feature still works.
- **To receive Telegram alerts:** **Yes — you need BOTH.** If either is blank, RADAR disables the Telegram sender and `/api/notify/test` returns HTTP `503`.

### What is a Chat ID?

Think of sending an alert like mailing a letter:
- **`TELEGRAM_BOT_TOKEN`** = your bot's secret key (identifies *which bot* sends the message).
- **`TELEGRAM_CHAT_ID`** = your numeric mailbox address (identifies *which chat* receives the message, e.g. `123456789`).

It is **not** your `@username` or phone number. Bots also cannot message you first until you send them `/start` in a private chat.

### Step-by-Step Setup

1. **Create a bot with `@BotFather`:**
   - Open Telegram and search for **`@BotFather`** (verified blue checkmark).
   - Send `/newbot`.
   - Choose a display name (e.g., `My RADAR Alerts`) and a unique username ending in `bot` (e.g., `pavan_radar_alerts_bot`).
   - Copy the **token** it returns (looks like `1234567890:AAH...`).
   - *Keep it private!* If exposed, send `/revoke` to `@BotFather` immediately.

2. **Add the token to `radar\.env`:**
   ```env
   TELEGRAM_BOT_TOKEN=1234567890:AAHxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
   ```
   No quotes, no extra spaces. Save the file.

3. **Start a private chat with your new bot:**
   - Open your bot's link (`t.me/<your_bot_username>`) in Telegram.
   - Click **Start** (or send `/start`).

4. **Discover your Chat ID:**
   ```powershell
   cd C:\Users\pavan\Downloads\RADAR-main\RADAR-main\radar
   .\.venv\Scripts\python.exe -m backend.telegram_setup
   ```
   It prints:
   ```text
   Private chat ID: 987654321
   ```
   *(Your number will be different. The script never prints message contents.)*

5. **Add the Chat ID to `radar\.env`:**
   ```env
   TELEGRAM_CHAT_ID=987654321
   ```
   Save the file.

6. **Restart the backend** (Window 1: press `Ctrl+C`, then start Uvicorn again) so it loads the new `.env` values.

7. **Test Telegram delivery:**
   ```powershell
   Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/api/notify/test
   ```
   Expected response:
   ```text
   status
   ------
   sent
   ```
   You should receive **`RADAR test notification`** in Telegram.

8. **Enable automatic alerts in the UI:**
   - Open `http://localhost:5173`.
   - Turn on **Deploy Shield** (automatic Telegram alerts only send while monitoring is enabled).

### Default Telegram Trigger Thresholds

Edit these in `radar\.env` if desired (then restart the backend):

| Variable | Default | Trigger |
| :--- | :--- | :--- |
| `TELEGRAM_WINDOW_SECONDS` | `60` | Sliding correlation window per source IP |
| `TELEGRAM_SCAN_PORTS` | `4` | Distinct destination ports within window → **Port scan (`T1046`)** |
| `TELEGRAM_BRUTE_CONNECTIONS` | `5` | Hits to port `22`, `3389`, or `445` within window → **Brute force (`T1110`)** |
| `TELEGRAM_WEB_CONNECTIONS` | `100` | Combined hits to ports `80`, `443`, `8080` → **Web flood (`T1499.003`)** |
| `TELEGRAM_MIN_SEVERITY` | `critical` | Non-connection events or events missing `dst_port` (`info` / `warning` / `critical`) |
| `TELEGRAM_COOLDOWN_SECONDS` | `300` | Minimum cooldown per source IP + attack type |
| `TELEGRAM_PER_MINUTE` | `10` | Rolling max Telegram messages per minute |

> **Note:** Synthetic and replay events are intentionally excluded from Telegram alerts so you aren't spammed.

---

## 7. Testing Attack Detection (Windows & Kali)

> **Authorized testing only:** Run these tests strictly against your **own local RADAR machine**. Replace `192.168.137.20` with your Windows host's local IP shown in the backend startup logs.

### Understanding Live Capture on Windows

When `tcpdump` is not installed (typical on Windows), RADAR automatically starts a **Python multi-port fallback socket listener**:
- It opens TCP listeners on available ports among `22`, `80`, `443`, `445`, `3389`, `8080`.
- On many Windows machines, ports **`22`** and **`445`** print `unavailable (13)` (restricted/in use), while **`80`**, **`443`**, **`3389`**, and **`8080`** are available.
- The fallback listener accepts and immediately closes TCP connections — it does **not** run real SSH/RDP/HTTP services.

Check your live capture counter anytime:

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8080/api/live/status | ConvertTo-Json -Compress
```

### Option A: Built-in Attack Simulators (Windows PowerShell)

**SSH Brute Force (`T1110`) — triggers critical alert + redacted password + Telegram:**
```powershell
cd C:\Users\pavan\Downloads\RADAR-main\RADAR-main\radar
.\.venv\Scripts\python.exe attack_tools\run_ssh_brute.py --target 192.168.137.20
```

**Nmap Port Scan simulator (`T1046`):**
```powershell
.\.venv\Scripts\python.exe attack_tools\run_nmap_scan.py --target 192.168.137.20
```

### Option B: Real TCP Probes (Windows PowerShell)

**Brute Force (`T1110`) on port `3389` (5 hits):**
```powershell
1..5 | ForEach-Object { Test-NetConnection -ComputerName 192.168.137.20 -Port 3389 -InformationLevel Quiet }
```

**Port Scan (`T1046`) across 4 available ports:**
```powershell
80,443,3389,8080 | ForEach-Object { Test-NetConnection -ComputerName 192.168.137.20 -Port $_ -InformationLevel Quiet }
```

### Option C: From Kali Linux / WSL

**Brute Force (`T1110`) on port `3389` (reliable with fallback listener):**
```bash
for i in {1..6}; do nc -zv -w 1 192.168.137.20 3389; sleep 0.2; done
```

**Port Scan (`T1046`) across all 4 open RADAR ports:**
```bash
nmap -Pn -p 80,443,3389,8080 192.168.137.20
```

**Web Flood (`T1499.003`) on port `80` (100+ connections):**
```bash
for i in $(seq 1 105); do nc -zw1 192.168.137.20 80 >/dev/null 2>&1; done
```

**Why does `hydra ... rdp://192.168.137.20:3389` stop early?**
Hydra v9.9's `rdp` module checks for **NLA/CredSSP** on the first probe and aborts with *"does not enforce NLA/CredSSP"* because RADAR's fallback listener isn't a real Windows RDP service. You can still use `nc` or `nmap` above to trigger alerts reliably, or try `http-get` against port `80`:
```bash
printf "pass1\npass2\npass3\npass4\npass5\npass6\n" > test_pass.txt
hydra -l admin -P test_pass.txt -s 80 -t 1 -V 192.168.137.20 http-get /
```
*(To test full Hydra brute forcing against a real SSH/RDP service, run RADAR on Linux with `tcpdump` so it passively sniffs SYNs while the real service answers Hydra.)*

---

## 8. Troubleshooting

| Problem | Cause & Fix |
| :--- | :--- |
| `503 Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID and restart RADAR.` | One of the values in `radar\.env` is blank, or the backend wasn't restarted after saving `.env`. |
| `Send /start privately to your bot, then run this command again.` | Send `/start` to **your bot** (not `@BotFather`) in a 1-on-1 chat, then re-run `backend.telegram_setup`. |
| `Set TELEGRAM_BOT_TOKEN in .env first.` | Check `radar\.env` exists, has no typo in `TELEGRAM_BOT_TOKEN`, and is saved. |
| No automatic Telegram alerts during tests | Make sure **Deploy Shield** is ON in `http://localhost:5173`. Check if the `300s` cooldown is active for that IP + attack type. |
| `http://127.0.0.1:5173` fails to connect | Vite binds to `localhost` (often IPv6 `::1` on Windows). Open `http://localhost:5173` instead. |
| `22` or `445` prints `unavailable (13)` | Normal on Windows without stopping existing OS services / admin privileges. Test with `3389`, `80`, `443`, `8080`. |
| Port `8080` already in use | Stop any previous Uvicorn process before starting a new one. |
| Telegram test timed out (`504`) | Check internet connectivity/firewall; delivery may still arrive shortly. |

---

## 9. Safely Pushing to GitHub

### Step 1: Verify secrets are NOT going to be committed

The repo already includes `.gitignore` files at both `RADAR-main/.gitignore` and `radar/.gitignore` that ignore:
- `.env`, `*.env`, `*.env.local`
- `.venv/`, `venv/`, `env/`
- `node_modules/`, `dist/`, `.next/`
- `*.db`, `*.sqlite`, `*.sqlite3`, `radar.db`
- `__pycache__/`, `*.pyc`, `*.log`, `.vscode/`, `.idea/`

Always run `git status` before committing and confirm **none** of the following appear in the staged/untracked list:
- `radar/.env`
- `radar/.venv/`
- `radar/frontend/node_modules/`
- `radar/radar.db`

### Step 2A: Push to a NEW GitHub Repository

1. Create a new empty repository on [GitHub](https://github.com/new) (do **not** initialize with README/license if pushing existing files).
2. In PowerShell, go to the repo root (`RADAR-main\RADAR-main`):

```powershell
cd C:\Users\pavan\Downloads\RADAR-main\RADAR-main

# Initialize git (if not already a git repo)
git init

# Make sure default branch is main
git branch -M main

# Stage files (respects .gitignore)
git add .

# Double-check what will be committed — verify .env is NOT listed!
git status

# Commit
git commit -m "Initial commit: RADAR platform with setup guide"

# Link your GitHub repository (replace with your actual repo URL)
git remote add origin https://github.com/<your-username>/<your-repo>.git

# Push to GitHub
git push -u origin main
```

### Step 2B: Push Updates to an Existing GitHub Repository

If the folder is already connected to a remote (`git remote -v` shows `origin`):

```powershell
cd C:\Users\pavan\Downloads\RADAR-main\RADAR-main

git status
git add .
git status   # verify .env is NOT listed!
git commit -m "Add complete setup, Telegram, testing, and GitHub guide"
git push origin main
```

*(If you cloned from `https://github.com/pavankumar022/radar.git` or your own fork, replace `main` with your active branch name.)*

### Step 3: Check GitHub After Pushing

Open your repo on GitHub and verify:
- `radar/.env.example` **IS** visible (template only, no real keys)
- `radar/.env` is **NOT** visible
- `radar/.venv/` and `radar/frontend/node_modules/` are **NOT** visible
- `radar/radar.db` is **NOT** visible

### What If You Accidentally Committed `.env` or a Secret?

1. **Rotate/revoke secrets immediately** (changing `.env` locally is not enough once pushed):
   - Telegram: send `/revoke` to `@BotFather`, then update local `radar/.env` with the new token.
   - Gemini / Anthropic: delete the exposed key in Google AI Studio / Anthropic Console and create a new one.
2. **Untrack `.env` from Git** (keeps your local file):
   ```powershell
   git rm --cached radar/.env
   git commit -m "Remove accidentally tracked .env file"
   git push
   ```
3. If a real secret was already pushed to a public repo, treat that key as compromised and keep the revoked key disabled permanently.

<div align="center">

# 🛰️ RADAR — Real-time Autonomous Defense And Response
### *Enterprise-Grade Real-Time Cyber Threat Intelligence, Live Packet Capture & Autonomous Incident Response Platform*

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18.0+-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev)
[![Three.js](https://img.shields.io/badge/Three.js-3D_Globe-000000?style=for-the-badge&logo=three.js&logoColor=white)](https://threejs.org)
[![TailwindCSS](https://img.shields.io/badge/Tailwind_CSS-3.0+-38BDF8?style=for-the-badge&logo=tailwind-css&logoColor=white)](https://tailwindcss.com)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK_v14-RED?style=for-the-badge&logo=mitre&logoColor=white)](https://attack.mitre.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg?style=for-the-badge)](LICENSE)

---

```
  ██████╗  █████╗ ██████╗  █████╗ ██████╗ 
  ██╔══██╗██╔══██╗██╔══██╗██╔══██╗██╔══██╗
  ██████╔╝███████║██║  ██║███████║██████╔╝
  ██╔══██╗██╔══██║██║  ██║██╔══██║██╔══██╗
  ██║  ██║██║  ██║██████╔╝██║  ██║██║  ██║
  ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝
  Real-time Autonomous Defense And Response
```

</div>

---

## ⚡ Overview

**RADAR** is an autonomous cybersecurity Operations Center (SOC) platform engineered to detect, visualize, and remediate network cyber threats in real time. Combining **live network packet sniffing**, **interactive 3D threat intelligence visualization**, and **autonomous MITRE ATT&CK incident playbook generation**, RADAR bridges the gap between raw network telemetry and instant security response.

---

## 🌟 Key Features

### 🌍 1. Interactive 3D Threat Intelligence Globe
- **360° Full Spatial Control**: Fully rotatable spherical Earth rendered using **Three.js** and **OrbitControls** with smooth inertia damping.
- **Exact IP Geolocation (Zero Synthetic Coordinates)**: Incoming threat vectors are mapped to their exact latitude and longitude via real-time IP Geolocation API lookups.
- **Dynamic 3D Threat Arcs**: Quadratic 3D Bezier curves connect origin attacker IPs to target protected SOC nodes, featuring animated traveling energy pulses.
- **Raycaster Inspection**: Interactive hover/click inspection tooltips displaying attacker IP, city, country, event type, and MITRE Technique IDs.

### 🛡️ 2. Automated Live Packet Capture Engine
- **Live capture**: Monitors inbound IPv4 TCP SYNs with tcpdump, or accepts connections on available fallback ports. See the Telegram section for limits.
- **Zero Configuration**: Starts seamlessly alongside the FastAPI backend process with zero manual steps required.
- **Real-Time Classification**: Automatically tags live events with **`⚡ LIVE CAPTURE`** badges across WebSocket alert streams.

### 🧠 3. Autonomous MITRE ATT&CK Incident Playbooks
- **MITRE Technique Mapping**: Automatic correlation to standard ATT&CK matrix techniques (e.g., `T1046 Network Service Discovery`, `T1110 Brute Force`, `T1190 Exploit Public-Facing Application`).
- **Instant Response Playbooks**: Autonomous generation of step-by-step Containment, Eradication, and Recovery Playbooks for Critical and High severity incidents.

### 📊 4. Full-Featured SOC Dashboard
- **Live WebSocket Feed**: Real-time event streaming without page refreshes.
- **Threat Filter Controls**: Filter alerts by severity (`Critical`, `Warning`, `Info`), source (`Synthetic`, `Target IP`, `Live Capture`), or MITRE technique.
- **System Health & Replay Engine**: Built-in event replay engine to simulate enterprise-scale SOC workloads (up to 500+ EPS).

---

## 🏗️ Architecture

```
+------------------------------------+      +-----------------------------------+
| Attacker / Nmap Scanner / Payload  | ---> |   Live Network Capture Engine     |
+------------------------------------+      +-----------------------------------+
                                                          |
                                                          v
                                            +-----------------------------------+
                                            |   FastAPI Backend Ingestion       |
                                            +-----------------------------------+
                                              /             |             \
                                             v              v              v
                                      +------------+ +-------------+ +------------+
                                      | IP Geo API | | MITRE Engine| | SQLite DB  |
                                      +------------+ +-------------+ +------------+
                                                            |
                                                            v
                                            +-----------------------------------+
                                            |   WebSocket Event Stream         |
                                            +-----------------------------------+
                                                            |
                                                            v
                                            +-----------------------------------+
                                            |  Three.js Interactive 3D Globe    |
                                            |   & React SOC Dashboard           |
                                            +-----------------------------------+
```

---

## 🚀 Quickstart Guide

> [!IMPORTANT]
> **Docker & Container Deployment Limitations:**
> This platform utilizes raw network socket listening and packet sniffing to monitor traffic on security-sensitive ports (e.g. SSH 22, HTTP 80, SMB 445). These raw packet captures require direct administrative access to the host's physical network adapters. Because container runtimes (like Docker) virtualize and restrict network interface access, live packet capture will not function inside Docker. Therefore, **running the application directly on localhost (bare-metal) is required**.

### 📋 Prerequisites
- **Python**: `3.10` or higher
- **Node.js**: `18.0` or higher
- **npm**: `9.0` or higher

---

### 1️⃣ Clone the Repository & Configure Environment

```bash
# Clone the repository
git clone https://github.com/pavankumar022/radar.git
cd radar

# Navigate to application root
cd radar

# Copy environment variables file
# Windows (PowerShell):
Copy-Item .env.example .env
# Linux / macOS:
cp .env.example .env
```

Open `.env` in a text editor to add your **Gemini API key** and customize ports if needed.  
The app works out-of-the-box with default settings (no key required for synthetic mode).

---

### 2️⃣ Backend Setup

```bash
# Create virtual environment
python -m venv .venv

# Activate virtual environment
# Windows (PowerShell):
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

# Install Python dependencies
pip install -r backend/requirements.txt

# Start FastAPI backend (with hot-reload for development)
# Windows (PowerShell) — use the venv python directly:
.venv\Scripts\python.exe -m uvicorn backend.main:app --host 0.0.0.0 --port 8080 --reload
# Linux / macOS:
uvicorn backend.main:app --host 0.0.0.0 --port 8080 --reload
```

> [!TIP]
> On the first startup, the server automatically initializes SQLite (`radar.db`) and seeds it with synthetic security events.
> Live packet capture also starts automatically alongside the server — no extra steps required.

Backend API docs available at: **`http://localhost:8080/api/docs`**

---

### 3️⃣ Frontend Setup

Open a **new terminal window**:

```bash
# Navigate to frontend directory
cd radar/frontend

# Install Node dependencies (only needed once)
npm install

# Start Vite dev server
npm run dev
```

Open your browser at: **`http://localhost:5173`**

---

### ✅ You're Running!

| Service | URL |
|---------|-----|
| 🖥️ Frontend Dashboard | http://localhost:5173 |
| ⚙️ Backend API | http://localhost:8080 |
| 📖 Swagger Docs | http://localhost:8080/api/docs |

---

## 💣 Testing Real Security Attacks

RADAR comes bundled with runnable attack simulation tools in `radar/attack_tools/` to test live detection:

### 🎯 1. Nmap Port Scan Simulation
```bash
python attack_tools/run_nmap_scan.py --target 192.168.1.5
```
Triggers real-time **`NMAP_PORT_SCAN (T1046)`** alerts on the 3D Globe and Live Alert Feed.

### 🔑 2. SSH Brute Force Simulation
```bash
python attack_tools/run_ssh_brute.py --target 192.168.1.5
```
Triggers **`SSH_BRUTE_FORCE (T1110)`** critical alerts and generates an Incident Response Playbook.

---

## 📡 API Reference

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/api/live/start` | `POST` | Starts the live packet capture process |
| `/api/live/stop` | `POST` | Stops the live packet capture process |
| `/api/live/status` | `GET` | Returns capture status, PID, and live alert counters |
| `/api/live/ingest` | `POST` | Ingests custom network alerts (JSON dict or list) |
| `/ingest` | `POST` | Ingestion alias for custom attack tools |
| `/api/alerts/latest` | `GET` | Fetches recent security alerts |
| `/api/mitre` | `GET` | Returns MITRE ATT&CK matrix statistics |

---

## 💻 Tech Stack

- **Frontend**: React 18, Vite, Three.js (WebGL), TailwindCSS, Lucide Icons, Recharts
- **Backend**: Python 3.11, FastAPI, Uvicorn, Asyncio, WebSockets
- **Database**: SQLite (WAL mode) + In-memory L1 cache
- **Network Capture**: Python Socket Listener / Raw Packet Parsing

---

## 📝 Changelog

### v1.2.0 — Enriched Telegram Alerts & Telemetry
- **Rich plain-text Telegram alerts** — Upgraded `backend/services/telegram_notifier.py` to include alert severity badge, event type, source feed, MITRE ATT&CK technique name & tactic ID (loaded from `backend/data/mitre_techniques.json` plus `T1021.001`, `T1210`, and `T1499.003`), source/target IP & port with service names, protocol & layer, geolocation (clearly marking RFC1918/loopback IPs as private instead of showing random map fallback coordinates), sliding-window telemetry (matched threshold, window hit count, distinct ports seen, window span, cooldown, UTC & local timestamps), extra payload fields with sensitive keys automatically redacted (`[redacted]`), attack-specific recommended action, playbook status, and a direct link to `/incidents/<alert_id>`.
- **Socket listener telemetry** — `backend/live_capture.py` fallback listener now attaches `protocol` (`TCP`), `layer` (`network`), `capture_mode` (`socket_listener`), and `burst_5s_hits` to captured events.
- **Safety preserved** — Messages remain plain-text (no `parse_mode`), link previews disabled, and capped at 3,900 characters (leaving headroom for `Held back: N` within Telegram's 4,096-character limit).

### v1.1.0 — Bug Fixes & Stability
- **Fix: Generate Report no longer resets on new events** — The `Incidents` page `useEffect` previously depended on `state.alerts`, causing it to re-run (and call `setReport(null)`) every time a new WebSocket event arrived. Fixed by tracking initialised alert IDs via a `useRef` so the effect only fires on actual URL navigation, not on incoming events. A second lightweight effect keeps the selected alert data fresh without touching report or playbook state.

---

## 🛡️ License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

## Telegram alerts on Windows

RADAR uses the free Telegram Bot API directly. Rotate any exposed bot token in
BotFather with `/revoke`. Keep the replacement only in your local `.env`.
Anyone with bot access may see event details. Review what your sources put in
descriptions before enabling delivery. Keep the API private, including its test route.

Run PowerShell in the extracted `RADAR-main\radar` folder with Python 3.12 installed.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
if (!(Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

Set TELEGRAM_BOT_TOKEN in the editor and save. Send /start privately to your
bot. Run the following commands. If several private IDs appear, confirm your
own before enabling delivery. getUpdates requires no active webhook or competing poller.

```powershell
.\.venv\Scripts\python.exe -m backend.telegram_setup
notepad .env
```

Set TELEGRAM_CHAT_ID to your numeric ID and save. Missing or blank credentials
disable automatic messages. Restart after changing environment variables.
Check ports before starting RADAR. The check briefly listens and releases each port.

```powershell
.\.venv\Scripts\python.exe -m backend.live_capture --check-ports
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

In a second PowerShell window in the same folder, test delivery and start the
dashboard with Node.js and npm installed.

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/api/notify/test
Set-Location frontend
npm.cmd ci
npm.cmd run dev
```

Open http://localhost:5173 and enable Deploy Shield. The explicit test sends a
fixed message even when monitoring is off. It waits up to 30 seconds for
confirmation. A timeout can mean delivery is still pending.

### What triggers automatic notifications

The detector uses receipt time per source IP. For SSH_ATTEMPT, RDP_ATTEMPT,
SMB_EXPLOIT_PROBE, HTTP_TRAFFIC, PORT_SCAN and LIVE_NETWORK_PROBE with a
destination port, severity alone never triggers a message.

### Alert Format & Telemetry

Each automatic Telegram alert is sent as plain text (`parse_mode` omitted,
link previews disabled, capped at 3,900 chars) and includes:

- **Alert Summary**: Attack type, severity badge (`🔴 CRITICAL`, `🟠 WARNING`, `🔵 INFO`), event type, and source feed.
- **MITRE ATT&CK**: Full technique name & tactic ID from `backend/data/mitre_techniques.json` (plus built-in `T1021.001`, `T1210`, `T1499.003`), showing both the correlated attack technique and the raw event technique when they differ.
- **Network**: Source IP/port, target IP/port with service label (`SSH`, `HTTP`, `HTTPS`, `SMB`, `RDP`, etc.), protocol, and layer.
- **Geolocation**: City, country, and `(lat, lon)` for public IPs, or `Private / Local Network (RFC1918 / loopback)` for private/local IPs (skipping the random map fallback node).
- **Detection Window**: Matched threshold (`X/Y`), sliding-window hit count for the source IP, distinct ports seen (with service labels), window span (`elapsed / window`), cooldown, UTC timestamp, and local timestamp.
- **Payload Details**: Extra fields from `raw_payload` (e.g., `capture_mode`, `burst_5s_hits`, HTTP method/endpoint/status, `raw_line`). Keys containing `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `apikey`, `authorization`, or `cookie` are redacted as `[redacted]`.
- **Response & Tracking**: `Evidence` description, `Alert ID`, `Playbook Generated` status, attack-specific `Recommended Action`, and a direct `Inspect` link to `<FRONTEND_ORIGIN>/incidents/<alert_id>`.

Example output:

```text
🚨 RADAR SECURITY ALERT
Attack: Brute force
Severity: 🔴 CRITICAL
Event Type: RDP_ATTEMPT
Source Feed: live_capture

[MITRE ATT&CK]
MITRE: T1110 — Brute Force [Credential Access (TA0006)]
Event Technique: T1021.001 — Remote Services: Remote Desktop Protocol [Lateral Movement (TA0008)]
Tactic: Lateral Movement

[Network]
Source IP: 192.168.137.20:62100
Target IP: 192.168.137.20:3389 (RDP)
Protocol: TCP | Layer: network

[Geolocation]
Location: Private / Local Network (RFC1918 / loopback)

[Detection Window]
Matched Threshold: 5/5 connections
Window Hits (source): 5
Distinct Ports (1): 3389(RDP)
Window Span: 1.6s / 60s
Cooldown: 300s
Time: 2026-12-29T06:58:48.773792+00:00
Local Time: 2026-12-29 12:28:48 India Standard Time

[Payload Details]
capture_mode: socket_listener
burst_5s_hits: 5
attempted_password: [redacted]

[Response & Tracking]
Evidence: At least 5 connections to 3389 — Live inbound network probe on port 3389 from 192.168.137.20:62100
Alert ID: live-1798527528775866100
Playbook Generated: No
Recommended Action: Block or rate-limit source IP at firewall, enforce MFA/key auth, and check auth logs for successful logins.
Inspect: http://localhost:5173/incidents/live-1798527528775866100
```

| Setting | Default | Meaning |
| --- | --- | --- |
| TELEGRAM_WINDOW_SECONDS | 60 | Sliding window |
| TELEGRAM_SCAN_PORTS | 4 | Distinct destination ports |
| TELEGRAM_BRUTE_CONNECTIONS | 5 | Connections to the same port, 22, 3389 or 445 |
| TELEGRAM_WEB_CONNECTIONS | 100 | Connections across 80, 443 and 8080 combined |
| TELEGRAM_MIN_SEVERITY | critical | Other events or missing ports, one of info, warning, critical |
| TELEGRAM_COOLDOWN_SECONDS | 300 | Minimum interval per source and attack type |
| TELEGRAM_PER_MINUTE | 10 | Rolling message budget including manual tests |

These are indicators. A TCP connection does not prove a failed login.
Automatic messages require monitoring and exclude ip_whitelist sources,
synthetic and replay broadcasts, and archive-only uploads. Upload grouping
can reduce observed counts. The worker retries network failures, 5xx and
429 once, honoring retry_after. Excess messages are dropped and reported
on the next successful message. In-memory state resets on restart. Use one
backend worker. The queue holds 256 messages and the detector tracks the
16,384 most recently active connection sources.

### Capture limits

Linux uses tcpdump on any interface with inbound direction and SYN set,
ACK clear, on any port. The parser handles IPv4 and skips loopback.
Retransmitted SYNs may count again. Missing tcpdump or a nonzero exit
starts the fallback. The fallback opens TCP listeners on the selected local
IPv4 address (all IPv4 addresses if route detection fails) and accepts then
closes connections. It sees only completed connections reaching those
listeners. Windows firewall rules, reserved ports or existing services can
prevent coverage. SMB often owns 445 and Remote Desktop can own 3389.
Binding the backend to all interfaces consumes 8080. Check backend console
output for actual availability at startup. Do not stop existing services to
free ports. With fewer than four available ports the default scan threshold
cannot be reached through fallback alone.

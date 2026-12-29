"""Process-local correlation and bounded, asynchronous Telegram delivery."""
import asyncio
import ipaddress
import json
import logging
import time
from collections import OrderedDict, deque
from contextlib import suppress
from datetime import datetime
from pathlib import Path

import httpx
from fastapi import HTTPException

from backend import database as db
from backend.config import settings as cfg
from backend.state import app_state

for name in ("httpx", "httpcore"):
    logging.getLogger(name).setLevel(logging.WARNING)

log = logging.getLogger(__name__)
CONNECTIONS = {"SSH_ATTEMPT", "RDP_ATTEMPT", "SMB_EXPLOIT_PROBE",
               "HTTP_TRAFFIC", "PORT_SCAN", "LIVE_NETWORK_PROBE"}
LEVEL = {"info": 0, "warning": 1, "critical": 2}
SEVERITY_BADGE = {"critical": "🔴 CRITICAL", "warning": "🟠 WARNING", "info": "🔵 INFO"}
PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}
BUILTIN_MITRE = {
    "T1021.001": {"name": "Remote Services: Remote Desktop Protocol", "tactic": "Lateral Movement", "tactic_id": "TA0008"},
    "T1210": {"name": "Exploitation of Remote Services", "tactic": "Lateral Movement", "tactic_id": "TA0008"},
    "T1499.003": {"name": "Endpoint Denial of Service: Application Exhaustion Flood", "tactic": "Impact", "tactic_id": "TA0040"},
}
ACTIONS_BY_ATTACK = {
    "BRUTE FORCE": "Block or rate-limit source IP at firewall, enforce MFA/key auth, and check auth logs for successful logins.",
    "PORT SCAN": "Inspect firewall rules for exposed services, monitor source IP for follow-on exploitation, and consider temporary block.",
    "WEB FLOOD": "Enable rate limiting/WAF rules, inspect target endpoint load, and verify service availability.",
}
SENSITIVE_KEYS = ("password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "authorization", "cookie")
SKIP_PAYLOAD_KEYS = {
    "id", "uuid", "timestamp", "src_ip", "source_ip", "dst_ip", "destination_ip",
    "src_port", "source_port", "sport", "dst_port", "destination_port", "dest_port", "dport", "port",
    "protocol", "layer", "event_type", "severity", "technique_id", "tactic",
    "description", "source", "lat", "lon", "country", "city", "geolocation",
}
MAX_TELEGRAM_CHARS = 3900


def _load_mitre():
    data = dict(BUILTIN_MITRE)
    path = Path(__file__).resolve().parent.parent / "data" / "mitre_techniques.json"
    with suppress(OSError, ValueError):
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            data.update(loaded)
    return data


MITRE_DB = _load_mitre()


def token():
    return cfg.telegram_bot_token.get_secret_value().strip()


async def telegram(method, body, *, automatic=False):
    """Return (result, sanitized error). Never expose the request URL."""
    try:
        async with httpx.AsyncClient(timeout=8, trust_env=False) as client:
            for attempt in range(2):
                if automatic and not app_state.monitoring_active:
                    return None, "Monitoring disabled."
                delay = 1
                try:
                    response = await client.post(
                        f"https://api.telegram.org/bot{token()}/{method}", json=body)
                    status = response.status_code
                    if status == 200:
                        data = response.json()
                        if data.get("ok"):
                            return data.get("result"), None
                        status = int(data.get("error_code", 400))
                    error = f"Telegram error {status}. Check bot credentials and chat access."
                    if status == 429:
                        with suppress(ValueError, TypeError, AttributeError, KeyError):
                            delay = max(1, float(response.json()["parameters"]["retry_after"]))
                    elif status < 500:
                        return None, error
                except httpx.RequestError:
                    error = "Telegram network failure. Check connectivity."
                if not attempt:
                    await asyncio.sleep(delay)
            return None, error
    except Exception:
        return None, "Telegram request failed. Check configuration and API response."


def _field_of(event, keys):
    for fields in (event, event.get("raw_payload") or {}):
        if isinstance(fields, dict):
            for key in keys:
                value = fields.get(key)
                if value is not None and str(value).strip() != "":
                    return str(value).strip()
    return None


def port_of(event):
    for fields in (event, event.get("raw_payload") or {}):
        for key in ("dst_port", "destination_port", "dest_port", "dport", "port"):
            value = str(fields.get(key, "")).strip()
            if value.isdecimal() and len(value) <= 5 and int(value) <= 65535:
                return int(value)


def _src_port_of(event):
    value = _field_of(event, ("src_port", "source_port", "sport"))
    if value and value.isdecimal() and len(value) <= 5 and int(value) <= 65535:
        return int(value)
    return None


def _is_private_ip(ip_str):
    try:
        ip = ipaddress.ip_address(str(ip_str).strip())
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def _format_local_time(ts):
    if not ts:
        return None
    with suppress(ValueError, TypeError):
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    return None


def _format_mitre(tech_id):
    if not tech_id:
        return None
    info = MITRE_DB.get(str(tech_id).strip())
    if not info:
        return str(tech_id).strip()
    tactic = info.get("tactic", "Unknown")
    tactic_id = info.get("tactic_id")
    tactic_str = f"{tactic} ({tactic_id})" if tactic_id else tactic
    return f"{tech_id} — {info.get('name', 'Unknown')} [{tactic_str}]"


def _payload_details(event, clean):
    raw = event.get("raw_payload")
    if not isinstance(raw, dict):
        return []
    lines = []
    for k, v in raw.items():
        key = str(k).strip()
        kl = key.lower()
        if kl in SKIP_PAYLOAD_KEYS or v is None or v == "":
            continue
        if any(s in kl for s in SENSITIVE_KEYS):
            lines.append(f"{key}: [redacted]")
            continue
        if isinstance(v, (dict, list)):
            rendered = json.dumps(v, ensure_ascii=True)
        else:
            rendered = str(v)
        lines.append(f"{key}: {clean(rendered, 220)}")
        if len(lines) >= 12:
            break
    return lines


class Detector:
    def __init__(self):
        self.windows = OrderedDict()
        self.sent = OrderedDict()

    def detect(self, event, now):
        src = event["source_ip"]
        kind = str(event["event_type"]).upper()
        port = port_of(event)
        candidates = []
        cutoff = now - cfg.telegram_window_seconds
        while self.windows and next(iter(self.windows.values()))[-1] <= cutoff:
            self.windows.popitem(last=False)
        context = None
        if kind in CONNECTIONS and port is not None:
            # Keep distinct recent ports and per-group connection timestamps
            # within the sliding window, bounded to 16,384 active sources.
            entry = self.windows.pop(src, None)
            if entry is None:
                ports, counts, hit_times = OrderedDict(), {}, deque(maxlen=max(cfg.telegram_web_connections, 100))
            elif len(entry) == 4:
                ports, counts, hit_times, _ = entry
            else:
                ports, counts, _ = entry
                hit_times = deque(maxlen=max(cfg.telegram_web_connections, 100))
            while ports and next(iter(ports.values())) <= cutoff:
                ports.popitem(last=False)
            while hit_times and hit_times[0] <= cutoff:
                hit_times.popleft()
            ports.pop(port, None)
            ports[port] = now
            max_ports = max(cfg.telegram_scan_ports, 20)
            if len(ports) > max_ports:
                ports.popitem(last=False)
            hit_times.append(now)
            self.windows[src] = ports, counts, hit_times, now
            if len(self.windows) > 16384:
                self.windows.popitem(last=False)
            context = {
                "window_seconds": cfg.telegram_window_seconds,
                "cooldown_seconds": cfg.telegram_cooldown_seconds,
                "ports_seen": list(ports.keys()),
                "distinct_ports": len(ports),
                "total_hits": len(hit_times),
                "elapsed_seconds": max(0.0, now - hit_times[0]),
                "group_hits": None,
                "group_limit": None,
            }
            if len(ports) >= cfg.telegram_scan_ports:
                candidates.append(("Port scan", "T1046", f"At least {len(ports)} distinct ports", dict(context)))
            if port in (22, 3389, 445):
                group, limit = port, cfg.telegram_brute_connections
                attack, technique, label = "Brute force", "T1110", f"connections to {port}"
            elif port in (80, 443, 8080):
                group, limit = "web", cfg.telegram_web_connections
                attack, technique, label = "Web flood", "T1499.003", "web connections"
            else:
                group = None
            if group is not None:
                times = counts.setdefault(group, deque(maxlen=limit))
                times.append(now)
                group_hits = sum(1 for t in times if t > cutoff)
                if len(times) == limit and times[0] > cutoff:
                    ctx = dict(context, group_hits=group_hits, group_limit=limit)
                    candidates.append((attack, technique, f"At least {limit} {label}", ctx))
        elif LEVEL.get(event.get("severity"), -1) >= LEVEL[cfg.telegram_min_severity]:
            candidates.append((kind, event.get("technique_id") or "Unknown", "", {
                "window_seconds": cfg.telegram_window_seconds,
                "cooldown_seconds": cfg.telegram_cooldown_seconds,
            }))

        while self.sent and next(iter(self.sent.values())) <= now - cfg.telegram_cooldown_seconds:
            self.sent.popitem(last=False)
        for attack, technique, evidence, ctx in candidates:
            key = src, attack.upper()
            if key not in self.sent:
                self.sent[key] = now
                yield message(event, attack, technique, evidence, ctx)


def message(event, attack, technique, evidence, context=None):
    def clean(value, limit=160):
        return " ".join(str(value or "Unknown").split())[:limit]

    context = context or {}
    severity = str(event.get("severity") or "unknown").lower()
    badge = SEVERITY_BADGE.get(severity, severity.upper())
    src_ip = clean(event.get("source_ip"))
    dst_ip = clean(event.get("destination_ip"))
    src_port = _src_port_of(event)
    dst_port = port_of(event)
    dst_svc = PORT_SERVICES.get(dst_port) if dst_port is not None else None
    protocol = _field_of(event, ("protocol",))
    layer = _field_of(event, ("layer",))
    source_feed = _field_of(event, ("source",)) or "unknown"
    event_type = clean(event.get("event_type"))
    event_tech = event.get("technique_id")
    tactic = event.get("tactic")
    alert_id = clean(event.get("id"))
    timestamp = clean(event.get("timestamp"))
    local_time = _format_local_time(event.get("timestamp"))
    playbook = "Yes" if event.get("playbook_generated") else "No"

    # Build structured sections
    lines = [
        "🚨 RADAR SECURITY ALERT",
        f"Attack: {clean(attack)}",
        f"Severity: {badge}",
        f"Event Type: {event_type}",
        f"Source Feed: {clean(source_feed)}",
        "",
        "[MITRE ATT&CK]",
        f"MITRE: {clean(_format_mitre(technique) or technique, 220)}",
    ]
    if event_tech and str(event_tech).strip() != str(technique).strip():
        lines.append(f"Event Technique: {clean(_format_mitre(event_tech) or event_tech, 220)}")
    if tactic:
        lines.append(f"Tactic: {clean(tactic)}")

    lines.extend([
        "",
        "[Network]",
        f"Source IP: {src_ip}" + (f":{src_port}" if src_port is not None else ""),
        f"Target IP: {dst_ip}" + (
            f":{dst_port}" + (f" ({dst_svc})" if dst_svc else "") if dst_port is not None else ""
        ),
    ])
    if protocol or layer:
        net_meta = []
        if protocol:
            net_meta.append(f"Protocol: {clean(protocol, 32)}")
        if layer:
            net_meta.append(f"Layer: {clean(layer, 32)}")
        lines.append(" | ".join(net_meta))

    # Geolocation (avoid showing random fallback coordinates for private/local IPs)
    lines.extend(["", "[Geolocation]"])
    if _is_private_ip(event.get("source_ip")):
        lines.append("Location: Private / Local Network (RFC1918 / loopback)")
    else:
        city = event.get("city")
        country = event.get("country")
        lat = event.get("lat")
        lon = event.get("lon")
        loc_parts = [clean(p, 80) for p in (city, country) if p]
        loc_str = ", ".join(loc_parts) if loc_parts else "Unknown"
        if lat is not None and lon is not None:
            loc_str += f" ({lat}, {lon})"
        lines.append(f"Location: {loc_str}")

    # Detection window telemetry
    lines.extend(["", "[Detection Window]"])
    if context.get("group_hits") is not None and context.get("group_limit") is not None:
        lines.append(f"Matched Threshold: {context['group_hits']}/{context['group_limit']} connections")
    if context.get("total_hits") is not None:
        lines.append(f"Window Hits (source): {context['total_hits']}")
    if context.get("ports_seen"):
        port_list = ", ".join(
            f"{p}({PORT_SERVICES[p]})" if p in PORT_SERVICES else str(p)
            for p in context["ports_seen"][:12]
        )
        extra = len(context["ports_seen"]) - 12
        if extra > 0:
            port_list += f" (+{extra} more)"
        lines.append(f"Distinct Ports ({context.get('distinct_ports', len(context['ports_seen']))}): {port_list}")
    if context.get("elapsed_seconds") is not None:
        lines.append(f"Window Span: {context['elapsed_seconds']:.1f}s / {context.get('window_seconds', cfg.telegram_window_seconds)}s")
    else:
        lines.append(f"Window: {context.get('window_seconds', cfg.telegram_window_seconds)}s")
    lines.append(f"Cooldown: {context.get('cooldown_seconds', cfg.telegram_cooldown_seconds)}s")
    lines.append(f"Time: {timestamp}")
    if local_time:
        lines.append(f"Local Time: {local_time}")

    # Extra payload fields (redacting credentials/tokens)
    payload_lines = _payload_details(event, clean)
    if payload_lines:
        lines.extend(["", "[Payload Details]"])
        lines.extend(payload_lines)

    # Evidence, tracking & recommended action
    detail = (evidence + " — " if evidence else "") + str(event.get("description") or "")
    action = ACTIONS_BY_ATTACK.get(
        str(attack).upper(),
        "Inspect the alert and raw telemetry in RADAR, confirm legitimacy, and contain the source if malicious.",
    )
    origin = str(cfg.frontend_origin or "http://localhost:5173").rstrip("/")
    lines.extend([
        "",
        "[Response & Tracking]",
        f"Evidence: {clean(detail, 300)}",
        f"Alert ID: {alert_id}",
        f"Playbook Generated: {playbook}",
        f"Recommended Action: {action}",
        f"Inspect: {origin}/incidents/{alert_id}",
    ])

    text = "\n".join(lines)
    if len(text) > MAX_TELEGRAM_CHARS:
        text = text[:MAX_TELEGRAM_CHARS - 20].rstrip() + "\n...(truncated)"
    return text


class Notifier:
    def __init__(self):
        self.detector = Detector()
        self.queue = asyncio.Queue(maxsize=256)
        self.task = None
        self.times = deque()
        self.held = 0

    def start(self):
        if token() and cfg.telegram_chat_id.strip() and not self.task:
            self.task = asyncio.create_task(self.worker())

    async def stop(self):
        if self.task:
            self.task.cancel()
            with suppress(asyncio.CancelledError):
                await self.task
            self.task = None

    async def submit(self, event):
        if not self.task or not app_state.monitoring_active:
            return
        try:
            raw = event.get("raw_payload") or {}
            if any(str(obj.get("source", "")).lower() in ("synthetic", "replay")
                   for obj in (event, raw)):
                return
            if await excluded(event["source_ip"]):
                return
            for text in self.detector.detect(event, time.monotonic()):
                if self.queue.full():
                    self.held += 1
                else:
                    self.queue.put_nowait((text, event["source_ip"], None))
        except Exception:
            log.warning("Notification evaluation failed")

    async def worker(self):
        while True:
            text, src, future = await self.queue.get()
            error = None
            try:
                if future is not None and future.cancelled():
                    continue
                if src is not None and await excluded(src):
                    continue
                now = time.monotonic()
                while self.times and self.times[0] <= now - 60:
                    self.times.popleft()
                if len(self.times) >= cfg.telegram_per_minute:
                    if future is None:
                        self.held += 1
                    error = "Telegram message limit reached. Retry in a minute."
                    continue
                held = self.held
                if held:
                    text += f"\nHeld back: {held}"
                _, error = await telegram("sendMessage", {
                    "chat_id": cfg.telegram_chat_id.strip(), "text": text,
                    "link_preview_options": {"is_disabled": True},
                }, automatic=src is not None)
                self.times.append(time.monotonic())
                if not error:
                    self.held -= held
                else:
                    log.warning("Telegram delivery failed")
            except Exception:
                error = "Notification worker failed."
                log.warning("Notification worker failed")
            finally:
                if future is not None and not future.done():
                    future.set_result(error)
                self.queue.task_done()


async def excluded(src):
    prefs = await db.get_settings()
    return not app_state.monitoring_active or src in {
        str(ip).strip() for ip in prefs.get("ip_whitelist", [])
    }


notifier = Notifier()


async def send_test():
    if not notifier.task:
        raise HTTPException(503, "Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID and restart RADAR.")
    future = asyncio.get_running_loop().create_future()
    try:
        notifier.queue.put_nowait(("RADAR test notification", None, future))
        error = await asyncio.wait_for(future, timeout=30)
    except asyncio.QueueFull:
        raise HTTPException(503, "Notification queue full.") from None
    except asyncio.TimeoutError:
        raise HTTPException(504, "Telegram confirmation timed out.") from None
    if error:
        raise HTTPException(502, error)
    return {"status": "sent"}

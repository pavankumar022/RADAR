import asyncio
import logging
import secrets
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from pydantic import SecretStr

from backend import live_capture
from backend.routers import alerts, live, logs
from backend.services import telegram_notifier as tg


def event(port=22, src="10.0.0.2", kind="SSH_ATTEMPT"):
    return dict(source_ip=src, destination_ip="10.0.0.1", event_type=kind,
                severity="critical", raw_payload={"dst_port": port},
                description="<test>\n" + "x" * 500, id="a", timestamp="now")


class Detection(unittest.TestCase):
    def setUp(self):
        self.detector = tg.Detector()
        self.enterContext(patch.object(tg, "cfg", tg.cfg.model_copy(update={
            "telegram_window_seconds": 60, "telegram_brute_connections": 5,
            "telegram_web_connections": 100, "telegram_scan_ports": 4,
            "telegram_min_severity": "critical", "telegram_cooldown_seconds": 300})))

    def feed(self, ports, now=0, **kw):
        return [msg for p in ports for msg in self.detector.detect(event(p, **kw), now)]

    def test_single_ssh_silent(self):
        for kind in tg.CONNECTIONS:
            self.detector = tg.Detector()
            self.assertEqual([], self.feed([22], kind=kind))

    def test_five_ssh_one_brute_force(self):
        for port in (22, 3389, 445):
            self.detector = tg.Detector()
            self.assertFalse(self.feed([port] * 4))
            msg, = self.feed([port] * 12)
            self.assertIn("Brute force", msg)
            self.assertEqual(300, len(msg.split("Evidence: ")[1].splitlines()[0]))
            self.assertFalse(self.feed([port] * 5, 299))
            self.assertTrue(self.feed([port], 300))

    def test_four_distinct_ports_one_scan(self):
        self.assertFalse(self.feed([1, 2, 2, 3]))
        msg, = self.feed([4, 5, 6])
        self.assertIn("Port scan", msg)

    def test_web_flood(self):
        self.assertFalse(self.feed([80, 443, 8080] * 33, kind="HTTP_TRAFFIC"))
        msg, = self.feed([80], kind="HTTP_TRAFFIC")
        self.assertIn("Web flood", msg)

    def test_window_and_source_isolation(self):
        self.assertFalse(self.feed([22] * 4))
        self.assertFalse(self.feed([22], src="10.0.0.3"))
        self.assertFalse(self.feed([22], 60))

    def test_severity_and_missing_port(self):
        self.assertTrue(self.feed([None]))
        self.assertTrue(self.feed([22], kind="MALWARE"))
        ev = dict(event(None, kind="OTHER"), severity="warning")
        self.assertFalse(list(self.detector.detect(ev, 1)))
        tg.cfg.telegram_min_severity = "warning"
        self.assertTrue(list(self.detector.detect(ev, 2)))

    def test_tcpdump_nonzero_requests_fallback(self):
        with patch.object(live_capture.subprocess, "Popen") as popen:
            popen.return_value.wait.return_value = 1
            self.assertFalse(live_capture.run_tcpdump_capture())
            args = popen.call_args.args[0]
            self.assertIn("in", args)
            self.assertIn("tcp-syn|tcp-ack", args[-1])
            if live_capture.sys.platform.startswith("linux"):
                self.assertIn("any", args)


class Delivery(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.secret = secrets.token_hex()
        self.enterContext(patch.object(tg, "cfg", tg.cfg.model_copy(update={
            "telegram_bot_token": SecretStr(self.secret), "telegram_chat_id": "1",
            "telegram_per_minute": 10, "telegram_brute_connections": 5})))
        self.enterContext(patch.object(tg.app_state, "monitoring_active", True))
        self.prefs = self.enterContext(patch.object(tg.db, "get_settings", return_value={}))
        self.n = tg.Notifier()
        for mod in (live, logs, tg):
            self.enterContext(patch.object(mod, "notifier", self.n))
        self.n.start()
        self.addAsyncCleanup(self.n.stop)
        self.send = self.enterContext(patch.object(tg, "telegram", return_value=(True, None)))

    async def test_synthetic_replay_and_archive_silent(self):
        with patch.object(alerts.manager, "broadcast"), patch.object(tg.db, "get_stats"), \
                patch.object(tg.db, "insert_event"):
            for source in ("synthetic", "replay"):
                ev = dict(event(None), source=source)
                await alerts.broadcast_event(ev)
                await self.n.submit(ev)
            await logs._enrich_and_store(event(None), broadcast=False)
        await self.n.queue.join()
        self.send.assert_not_called()

    async def test_live_and_logs_hooks(self):
        request = MagicMock()
        request.json = AsyncMock(return_value=[dict(event(), dst_port=22)] * 4)
        with patch.object(tg.db, "insert_event"), patch.object(live, "broadcast_event"), \
                patch.object(logs, "broadcast_event"):
            await live.ingest_live_alert(request)
            await self.n.queue.join()
            self.send.assert_not_called()
            await logs._enrich_and_store(logs._normalize_uploaded_event(dict(event(), dst_port=22)))
        await self.n.queue.join()
        self.send.assert_awaited_once()
        body = self.send.call_args.args[1]
        self.assertIn("Brute force", body["text"])
        self.assertNotIn("parse_mode", body)
        self.assertTrue(body["link_preview_options"]["is_disabled"])

    async def test_whitelist_and_shield(self):
        tg.app_state.monitoring_active = False
        await self.n.submit(event(None))
        tg.app_state.monitoring_active = True
        self.prefs.return_value = {"ip_whitelist": ["10.0.0.2"]}
        await self.n.submit(event(None))
        await self.n.queue.join()
        self.send.assert_not_called()

    async def test_rate_limit_and_summary(self):
        for i in range(12):
            await self.n.submit(event(None, src=f"10.0.1.{i}"))
        await self.n.queue.join()
        self.assertEqual(10, self.send.await_count)
        self.n.times.clear()
        await self.n.submit(event(None))
        await self.n.queue.join()
        self.assertIn("Held back: 2", self.send.call_args.args[1]["text"])

    async def test_missing_configuration_is_silent(self):
        for key, blank in (("telegram_chat_id", ""), ("telegram_bot_token", SecretStr(""))):
            with patch.object(tg.cfg, key, blank):
                disabled = tg.Notifier()
                disabled.start()
                await disabled.submit(event(None))
                self.assertIsNone(disabled.task)
        self.send.assert_not_called()

    async def test_slow_delivery_does_not_block_ingestion(self):
        release = asyncio.Event()
        started = asyncio.Event()

        async def slow(*args, **kwargs):
            started.set()
            await release.wait()
            return True, None

        self.send.side_effect = slow
        await asyncio.wait_for(self.n.submit(event(None)), 1)
        await asyncio.wait_for(started.wait(), 1)
        await asyncio.wait_for(self.n.submit(event(None, src="10.0.0.3")), 1)
        self.assertEqual(self.n.queue.qsize(), 1)
        release.set()
        await self.n.queue.join()

    async def test_test_endpoint(self):
        self.assertEqual({"status": "sent"}, await tg.send_test())
        self.send.return_value = None, "Delivery failure"
        with self.assertRaises(tg.HTTPException) as ctx:
            await tg.send_test()
        self.assertEqual(502, ctx.exception.status_code)


class Transport(unittest.IsolatedAsyncioTestCase):
    async def test_retries_and_no_token_in_logs(self):
        secret = secrets.token_hex()
        self.enterContext(patch.object(tg.cfg, "telegram_bot_token", SecretStr(secret)))
        client = httpx.AsyncClient
        for code, attempts in ((429, 2), (503, 2), (401, 1), (0, 2), (200, 1)):
            def reply(request):
                if not code:
                    raise httpx.ConnectError(str(request.url))
                return httpx.Response(code, json={"ok": code == 200, "parameters": {"retry_after": 7}})
            transport = httpx.MockTransport(reply)
            with patch.object(httpx, "AsyncClient", side_effect=lambda **kw: client(transport=transport, **kw)), \
                    patch.object(asyncio, "sleep") as sleep, self.assertLogs(level=logging.DEBUG) as logs:
                logging.info("Transport test")
                _, error = await tg.telegram("sendMessage", {})
            self.assertEqual(attempts - 1, sleep.await_count)
            if code == 429:
                sleep.assert_awaited_once_with(7)
            self.assertEqual(bool(error), code != 200)
            self.assertNotIn(secret, str(logs.output) + str(error))

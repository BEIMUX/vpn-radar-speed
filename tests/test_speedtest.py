"""测速筛选（副本）自动化测试：解析、筛选、阈值、排序、分类、空结果保护。"""
import base64
import json
import tempfile
import unittest
from pathlib import Path

import speedtest

UUID = "11111111-2222-3333-4444-555555555555"
VLESS_REALITY = (
    f"vless://{UUID}@example.com:443?security=reality&sni=www.microsoft.com"
    "&fp=chrome&pbk=abc123&sid=01&flow=xtls-rprx-vision&type=tcp#%E8%8A%82%E7%82%B9A"
)
VLESS_WS = (
    f"vless://{UUID}@ws.example.com:443?security=tls&sni=ws.example.com"
    "&type=ws&host=cdn.example.com&path=%2Fws#节点B"
)
SS = "ss://" + base64.b64encode(b"aes-256-gcm:secretpw").decode() + "@ss.example.com:8388#节点C"
HY2 = "hysteria2://pw123@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw#节点D"
TROJAN_AMP = "trojan://pw123@tj.example.com:443?security=tls&amp;sni=tj.example.com&amp;allowInsecure=1#节点E"


def vmess_uri(name="节点F"):
    data = {
        "v": "2", "ps": name, "add": "vm.example.com", "port": "443", "id": UUID,
        "aid": "0", "scy": "auto", "net": "ws", "type": "none",
        "host": "cdn.example.com", "path": "/vm", "tls": "tls", "sni": "vm.example.com",
    }
    return "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()


class ParseTests(unittest.TestCase):
    def test_vless_reality(self):
        proxy = speedtest.uri_to_proxy(VLESS_REALITY)
        self.assertEqual(proxy["type"], "vless")
        self.assertEqual(proxy["reality-opts"]["public-key"], "abc123")
        self.assertEqual(proxy["flow"], "xtls-rprx-vision")
        self.assertTrue(proxy["tls"])

    def test_vless_ws(self):
        proxy = speedtest.uri_to_proxy(VLESS_WS)
        self.assertEqual(proxy["network"], "ws")
        self.assertEqual(proxy["ws-opts"]["headers"]["Host"], "cdn.example.com")

    def test_ss_hy2_trojan_amp_vmess(self):
        self.assertEqual(speedtest.uri_to_proxy(SS)["cipher"], "aes-256-gcm")
        hy2 = speedtest.uri_to_proxy(HY2)
        self.assertEqual(hy2["obfs"], "salamander")
        trojan = speedtest.uri_to_proxy(TROJAN_AMP)
        self.assertEqual(trojan["sni"], "tj.example.com")
        self.assertTrue(trojan["skip-cert-verify"])
        vmess = speedtest.uri_to_proxy(vmess_uri())
        self.assertEqual(vmess["network"], "ws")
        self.assertEqual(speedtest.node_name(vmess_uri()), "节点F")

    def test_unsupported_and_parse_failed_are_separate(self):
        text = "\n".join([
            VLESS_REALITY,
            "socks5://user:pass@127.0.0.1:1080#不支持",
            "vless://not-a-uuid@bad.example.com:443?security=tls#坏节点",
            "vmess://!!!not-base64!!!",
        ])
        entries, duplicates = speedtest.parse_subscription_text(text)
        self.assertEqual(duplicates, 0)
        categories = [e["category"] for e in entries]
        self.assertIn("unsupported_protocol", categories)
        # UUID 格式不在解析阶段校验（交给内核），坏 vmess 才是 parse_failed
        self.assertIn("parse_failed", categories)

    def test_base64_subscription_and_dedupe(self):
        text = base64.b64encode(("\n".join([VLESS_REALITY, VLESS_REALITY, SS]) + "\n").encode()).decode()
        entries, duplicates = speedtest.parse_subscription_text(text)
        self.assertEqual(len(entries), 2)
        self.assertEqual(duplicates, 1)


class FilterTests(unittest.TestCase):
    def _entries(self):
        entries, _ = speedtest.parse_subscription_text(
            "\n".join([VLESS_REALITY, VLESS_WS, SS, HY2])
        )
        results = [("kept", 800), ("kept", 120), ("too_slow", 4500), ("timeout", None)]
        for entry, (category, latency) in zip(entries, results):
            entry["category"] = category
            entry["latency_ms"] = latency
            entry["attempts"] = 1
        return entries

    def test_kept_sorted_fastest_first_with_tag(self):
        entries = self._entries()
        kept = speedtest.kept_entries(entries)
        self.assertEqual([e["latency_ms"] for e in kept], [120, 800])
        content = speedtest.build_subscription(entries)
        lines = base64.b64decode(content).decode().strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("⚡120ms", speedtest.node_name(lines[0]))
        self.assertIn("节点B", speedtest.node_name(lines[0]))

    def test_tag_does_not_stack(self):
        entry = {"uri": VLESS_WS, "name": "节点B", "latency_ms": 99}
        once = speedtest.tagged_uri(entry)
        entry2 = {"uri": once, "name": speedtest.node_name(once), "latency_ms": 88}
        twice = speedtest.tagged_uri(entry2)
        self.assertEqual(speedtest.node_name(twice).count("⚡"), 1)
        self.assertIn("⚡88ms", speedtest.node_name(twice))

    def test_classify_error(self):
        self.assertEqual(speedtest.classify_error("context deadline exceeded"), "timeout")
        self.assertEqual(speedtest.classify_error("dial tcp: connection refused"), "connect_failed")
        self.assertEqual(speedtest.classify_error("x509: certificate expired"), "tls_failed")
        self.assertEqual(speedtest.classify_error("no such host"), "dns_failed")
        self.assertEqual(speedtest.classify_error("unexpected status 403"), "forwarding_failed")

    def test_settings_validation(self):
        settings = speedtest.validate_settings({"max_latency_ms": 2000})
        self.assertEqual(settings["max_latency_ms"], 2000)
        self.assertEqual(settings["concurrency"], speedtest.DEFAULT_SETTINGS["concurrency"])
        with self.assertRaises(ValueError):
            speedtest.validate_settings({"concurrency": 0})
        with self.assertRaises(ValueError):
            speedtest.validate_settings({"timeout_ms": "快"})


class OutputTests(unittest.TestCase):
    META = {"generated_at": "2026-12-28 16:00:00", "fetched_at": "2026-12-28 15:59:00", "source": "test"}

    def test_empty_result_keeps_previous_subscription(self):
        entries, _ = speedtest.parse_subscription_text(VLESS_REALITY)
        entries[0]["category"] = "timeout"
        entries[0]["latency_ms"] = None
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sub-speedtest.txt"
            target.write_text("previous-good-content\n", encoding="ascii")
            report = speedtest.write_outputs(
                entries, 0, speedtest.DEFAULT_SETTINGS, self.META, tmp
            )
            self.assertEqual(report["status"], "empty")
            self.assertIn("error", report)
            self.assertEqual(target.read_text(encoding="ascii"), "previous-good-content\n")
            self.assertTrue((Path(tmp) / "speedtest-report.json").exists())
            self.assertTrue((Path(tmp) / "speedtest-report.html").exists())

    def test_report_has_no_node_secrets(self):
        entries, _ = speedtest.parse_subscription_text("\n".join([VLESS_REALITY, SS]))
        for entry, latency in zip(entries, [100, 200]):
            entry["category"] = "kept"
            entry["latency_ms"] = latency
            entry["attempts"] = 1
        report = speedtest.build_report(entries, 0, speedtest.DEFAULT_SETTINGS, self.META)
        blob = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("example.com", blob)
        self.assertNotIn("secretpw", blob)
        self.assertNotIn(UUID, blob)
        self.assertEqual(report["totals"]["kept"], 2)
        self.assertEqual(report["latency_ms"]["median"], 150)
        self.assertEqual(report["fastest"][0]["latency_ms"], 100)


if __name__ == "__main__":
    unittest.main()


def cn_entry(name, protocol="vless", latency=100):
    return {
        "name": name,
        "protocol": protocol,
        "category": "kept",
        "latency_ms": latency,
        "proxy": {"server": f"{name}.example.com", "port": 443},
    }


class GlobalpingCnTests(unittest.TestCase):
    def test_intersection_and_categories(self):
        entries = [cn_entry("a"), cn_entry("b"), cn_entry("c", protocol="hysteria2")]

        def tester(host, port):
            ok = host.startswith("a.")
            return {"ok": ok, "avg_ms": 50 if ok else None, "loss": 0,
                    "probe": {"city": "成都", "network": "电信", "asn": 4134},
                    "error": "" if ok else "unreachable"}

        stats = speedtest.run_globalping_cn(entries, tester=tester)
        self.assertEqual(stats["cn_passed"], 1)
        self.assertEqual(stats["cn_unreachable"], 1)
        self.assertEqual(stats["udp_unverified"], 1)
        self.assertEqual(stats["intersection"], 1)
        self.assertEqual(entries[0]["category"], "kept")
        self.assertEqual(entries[1]["category"], "cn_unreachable")
        self.assertEqual(entries[2]["category"], "udp_unverified")

    def test_rate_limited_stops_stage(self):
        entries = [cn_entry(f"n{i}", latency=i) for i in range(10)]

        def tester(host, port):
            raise speedtest.RateLimitedError("429")

        stats = speedtest.run_globalping_cn(entries, tester=tester, concurrency=2)
        self.assertTrue(stats["rate_limited"])
        self.assertEqual(stats["cn_tested"], 0)
        self.assertTrue(all(e["category"] == "cn_not_tested" for e in entries))

    def test_stage_deadline_cuts_slow_tester(self):
        import time as _time

        entries = [cn_entry(f"s{i}", latency=i) for i in range(6)]

        def tester(host, port):
            _time.sleep(0.6)
            return {"ok": True, "avg_ms": 10, "loss": 0, "probe": {}, "error": ""}

        started = _time.monotonic()
        stats = speedtest.run_globalping_cn(
            entries, tester=tester, concurrency=2, stage_deadline_s=0.25
        )
        self.assertLess(_time.monotonic() - started, 0.55)
        self.assertTrue(stats["stage_timed_out"])
        self.assertGreater(stats["cn_not_tested"], 0)

    def test_max_tests_cap_and_progress(self):
        entries = [cn_entry(f"m{i}", latency=i) for i in range(30)]
        seen = []

        def tester(host, port):
            return {"ok": True, "avg_ms": 10, "loss": 0, "probe": {}, "error": ""}

        stats = speedtest.run_globalping_cn(
            entries, max_tests=20, tester=tester,
            progress=lambda done, total: seen.append((done, total)),
        )
        self.assertEqual(stats["cn_tested"], 20)
        self.assertEqual(stats["cn_not_tested"], 10)
        self.assertEqual(seen[-1], (20, 20))

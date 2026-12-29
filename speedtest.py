"""真代理端到端测速筛选（仅副本使用，不属于原版 vpn-radar）。

方法：把订阅里的每个节点按其协议完整载入 mihomo 内核，通过内核的
/proxies/{name}/delay 接口，让每个节点真正转发一次 HTTPS 请求
（默认 https://www.gstatic.com/generate_204），只有真正转发成功且
端到端延迟不超过阈值的节点才保留，并按延迟从快到慢排序。

这不是端口连通测试：端口通但转发失败的节点会被剔除。
但测试机器（本机或 GitHub Actions 境外运行器）能转发成功，
不保证成都本地、Shadowrocket 里也能连通；最终以真机实测为准。

筛选只影响本模块生成的订阅文件里的节点，绝不删除任何来源条目。
测不出任何可用节点时不发布空订阅：保留上次成功结果并明确报错。
报告（JSON/HTML）只含节点名称、协议与延迟，不含节点 URI/服务器/密码。
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import html
import json
import os
import re
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# 固定内核版本（官方 MetaCubeX/mihomo release，下载后必须校验 SHA-256）。
MIHOMO_VERSION = "v1.19.36"
MIHOMO_ASSET = "mihomo-linux-amd64-v1.19.36.gz"
MIHOMO_URL = (
    "https://github.com/MetaCubeX/mihomo/releases/download/"
    f"{MIHOMO_VERSION}/{MIHOMO_ASSET}"
)
MIHOMO_SHA256 = "05b3d60ccfd828ce62f5b70e1e24f15b8e4cda312e4795d82775ed3ce0c0ffcf"

DEFAULT_SETTINGS = {
    "enabled": True,
    # 阈值沿用 2026-12-24 真代理实测的 3000ms：超过就明显卡顿。
    "max_latency_ms": 3000,
    # 并发 32：525 个节点、失败重试一次、单次超时 5s 时，
    # 最坏约 525*2*5/32 ≈ 164 秒；再高容易把测试机器带宽/连接数打满，
    # 反而误杀好节点。
    "concurrency": 32,
    # 单次超时 5s > 阈值 3s：这样能区分“太慢”和“完全不通”。
    "timeout_ms": 5000,
    # 失败（或超阈值）重试一次，取最好成绩，避免偶发抖动误杀。
    "retries": 1,
    "test_url": "https://www.gstatic.com/generate_204",
}
RANGES = {
    "max_latency_ms": (100, 30000),
    "concurrency": (1, 128),
    "timeout_ms": (500, 30000),
    "retries": (0, 3),
}

CATEGORY_LABELS = {
    "kept": "保留（转发成功且不超阈值）",
    "too_slow": "太慢（转发成功但超过阈值）",
    "timeout": "超时（重试后仍无响应）",
    "connect_failed": "连接失败（连不上节点服务器）",
    "dns_failed": "域名解析失败",
    "tls_failed": "TLS/证书失败",
    "forwarding_failed": "转发失败（连上但请求没成功）",
    "unsupported_protocol": "协议/传输内核不支持（未测，不等于不能用）",
    "kernel_rejected": "内核拒绝该节点配置（未测，不等于不能用）",
    "parse_failed": "节点解析失败",
    "cn_unreachable": "境外转发通过，但国内探针连不上入口",
    "cn_not_tested": "境外转发通过，国内探针未测（额度/上限）",
    "udp_unverified": "境外转发通过，UDP 节点国内探针无法验证",
    "over_keep_limit": "双测通过，超出保留上限",
}

UDP_PROTOCOLS = ("hysteria2", "tuic", "hysteria")


class UnsupportedNode(ValueError):
    """协议或传输方式 mihomo 不支持：未测，不能冒充“不能用”。"""


def validate_settings(raw):
    settings = dict(DEFAULT_SETTINGS)
    if isinstance(raw, dict):
        for key in DEFAULT_SETTINGS:
            if key in raw:
                settings[key] = raw[key]
    if not isinstance(settings["enabled"], bool):
        raise ValueError("speedtest.enabled 须为 true/false")
    for key, (low, high) in RANGES.items():
        value = settings[key]
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise ValueError(f"speedtest.{key} 须为 {low}–{high} 的整数")
    url = settings["test_url"]
    parts = urllib.parse.urlsplit(str(url))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("speedtest.test_url 须为 http(s) 地址")
    return settings


def load_settings(config_path):
    try:
        config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        config = {}
    return validate_settings(config.get("speedtest") if isinstance(config, dict) else None)


def _unb64(text):
    text = text.strip()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("utf-8")


def _truthy(value):
    return str(value).strip().lower() in ("1", "true", "yes")


def _split_alpn(value):
    if not value:
        return None
    items = [item.strip() for item in str(value).split(",") if item.strip()]
    return items or None


def uri_to_proxy(raw):
    """把一条节点 URI 转成 mihomo proxies 配置；不支持时抛 UnsupportedNode。"""
    # 个别来源把 & 写成 &amp;，按作者原意还原后再解析。
    uri = raw.replace("&amp;", "&")
    scheme = uri.split("://", 1)[0].lower()
    if scheme == "vmess":
        try:
            data = json.loads(_unb64(uri.split("://", 1)[1].split("#", 1)[0]))
        except Exception as error:
            raise ValueError(f"VMess 内容无法解析：{error}") from error
        proxy = {
            "type": "vmess",
            "server": data["add"],
            "port": int(data["port"]),
            "uuid": data["id"],
            "alterId": int(data.get("aid") or 0),
            "cipher": data.get("scy") or "auto",
            "udp": True,
        }
        if data.get("tls") in ("tls", "1", True):
            proxy["tls"] = True
            proxy["servername"] = data.get("sni") or data.get("host") or data["add"]
        if _truthy(data.get("skip-cert-verify")) or _truthy(data.get("allowInsecure")):
            proxy["skip-cert-verify"] = True
        if data.get("fp"):
            proxy["client-fingerprint"] = data["fp"]
        alpn = _split_alpn(data.get("alpn"))
        if alpn:
            proxy["alpn"] = alpn
        network = (data.get("net") or "tcp").lower()
        host = data.get("host") or data["add"]
        path = data.get("path") or "/"
        if network == "ws":
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": path, "headers": {"Host": host}}
        elif network == "grpc":
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": path.lstrip("/")}
        elif network in ("h2", "http"):
            proxy["network"] = network
            proxy[f"{network}-opts"] = {"path": [path], "host": [host]}
        elif network not in ("tcp", ""):
            raise UnsupportedNode(f"VMess 传输 {network} 内核不支持")
        return proxy

    parts = urllib.parse.urlsplit(uri)
    query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    val = lambda key, default="": query.get(key, default)

    if scheme == "ss":
        authority = uri[5:].split("#", 1)[0].split("?", 1)[0]
        if "@" not in authority:
            authority = _unb64(authority)
        user, host = authority.rsplit("@", 1)
        if ":" not in user:
            user = _unb64(user)
        method, password = urllib.parse.unquote(user).split(":", 1)
        host_parts = urllib.parse.urlsplit("ss://" + host)
        if val("plugin"):
            raise UnsupportedNode("Shadowsocks 插件节点内核不支持")
        return {
            "type": "ss",
            "server": host_parts.hostname,
            "port": host_parts.port,
            "cipher": method,
            "password": password,
            "udp": True,
        }

    kinds = {
        "vless": "vless",
        "trojan": "trojan",
        "hysteria2": "hysteria2",
        "hy2": "hysteria2",
        "tuic": "tuic",
    }
    if scheme not in kinds:
        raise UnsupportedNode(f"协议 {scheme} 内核不支持")
    kind = kinds[scheme]
    proxy = {
        "type": kind,
        "server": parts.hostname,
        "port": parts.port or 443,
        "udp": True,
    }
    if kind in ("vless", "tuic"):
        proxy["uuid"] = urllib.parse.unquote(parts.username or "")
    if kind in ("trojan", "hysteria2"):
        proxy["password"] = urllib.parse.unquote(parts.username or "")
    if kind == "tuic":
        proxy["password"] = urllib.parse.unquote(parts.password or "")
        if val("congestion-controller"):
            proxy["congestion-controller"] = val("congestion-controller")
        if val("udp-relay-mode"):
            proxy["udp-relay-mode"] = val("udp-relay-mode")
        if _truthy(val("disable-sni")):
            proxy["disable-sni"] = True
        if _truthy(val("reduce-rtt")):
            proxy["reduce-rtt"] = True
    if kind == "hysteria2":
        if val("obfs"):
            proxy["obfs"] = val("obfs")
            proxy["obfs-password"] = val("obfs-password")
        if val("mport") or val("ports"):
            proxy["ports"] = val("mport") or val("ports")
        for key in ("up", "down"):
            if val(key):
                proxy[key] = val(key)

    security = val("security", "tls" if kind != "vless" else "none").lower()
    sni = val("sni") or val("peer") or parts.hostname
    if kind in ("trojan", "hysteria2", "tuic"):
        proxy["sni"] = sni
    elif security in ("tls", "reality"):
        proxy["tls"] = True
        proxy["servername"] = sni
    if security == "reality":
        proxy["reality-opts"] = {
            "public-key": val("pbk"),
            "short-id": val("sid"),
        }
    if val("flow"):
        proxy["flow"] = val("flow")
    if val("fp"):
        proxy["client-fingerprint"] = val("fp")
    if kind == "vless" and val("encryption") and val("encryption") != "none":
        proxy["encryption"] = val("encryption")
    alpn = _split_alpn(val("alpn"))
    if alpn:
        proxy["alpn"] = alpn
    # 节点 URI 里明确写了跳过证书校验时按原样测（与客户端导入一致）；
    # 没写的绝不擅自跳过。
    if _truthy(val("allowInsecure")) or _truthy(val("insecure")) or _truthy(val("skip-cert-verify")):
        proxy["skip-cert-verify"] = True

    transport = (val("type") or "tcp").lower()
    host = val("host") or parts.hostname
    path = val("path") or "/"
    if transport == "ws":
        proxy["network"] = "ws"
        proxy["ws-opts"] = {"path": path, "headers": {"Host": host}}
    elif transport == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": val("serviceName") or val("serviseName")}
    elif transport == "xhttp":
        proxy["network"] = "xhttp"
        opts = {"path": path, "host": host}
        if val("mode"):
            opts["mode"] = val("mode")
        proxy["xhttp-opts"] = opts
    elif transport in ("h2", "http"):
        proxy["network"] = transport
        proxy[f"{transport}-opts"] = {"path": [path], "host": [host]}
    elif transport not in ("tcp", "raw", ""):
        raise UnsupportedNode(f"传输 {transport} 内核不支持")
    return proxy


def node_name(raw):
    uri = raw.replace("&amp;", "&")
    if uri.lower().startswith("vmess://"):
        try:
            data = json.loads(_unb64(uri.split("://", 1)[1].split("#", 1)[0]))
            return str(data.get("ps") or "未命名节点")
        except Exception:
            return "未命名节点"
    fragment = urllib.parse.urlsplit(uri).fragment
    return urllib.parse.unquote(fragment) if fragment else "未命名节点"


def fingerprint(proxy):
    stable = {k: v for k, v in proxy.items() if k not in ("name", "udp")}
    return hashlib.sha256(
        json.dumps(stable, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


def parse_subscription_text(text):
    """解析订阅文本（Base64 或明文 URI 列表）。返回 (entries, duplicates)。"""
    text = text.strip()
    if "://" not in text:
        try:
            text = _unb64(text)
        except Exception:
            pass
    entries = []
    seen = set()
    duplicates = 0
    for line in text.splitlines():
        raw = line.strip()
        if "://" not in raw:
            continue
        scheme = raw.split("://", 1)[0].lower()
        entry = {
            "uri": raw,
            "name": node_name(raw),
            "protocol": {"hy2": "hysteria2"}.get(scheme, scheme),
            "proxy": None,
            "category": None,
            "detail": "",
        }
        try:
            proxy = uri_to_proxy(raw)
            if not proxy.get("server") or not proxy.get("port"):
                raise ValueError("缺少服务器或端口")
            entry["proxy"] = proxy
            key = fingerprint(proxy)
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
        except UnsupportedNode as error:
            entry["category"] = "unsupported_protocol"
            entry["detail"] = str(error)
        except Exception as error:  # 解析失败单独计数，不冒充不能用
            entry["category"] = "parse_failed"
            entry["detail"] = str(error)[:200]
        entries.append(entry)
    return entries, duplicates


def classify_error(message):
    text = str(message or "").lower()
    if any(word in text for word in ("timeout", "timed out", "deadline")):
        return "timeout"
    if any(word in text for word in ("no such host", "dns", "name resolution", "server misbehaving")):
        return "dns_failed"
    if any(word in text for word in ("certificate", "tls", "handshake", "x509")):
        return "tls_failed"
    if any(
        word in text
        for word in (
            "connection refused",
            "connection reset",
            "connect: ",
            "dial ",
            "network is unreachable",
            "no route to host",
            "eof",
            "broken pipe",
            "i/o timeout",
        )
    ):
        return "connect_failed"
    return "forwarding_failed"


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class MihomoRunner:
    """单个 mihomo 实例载入全部节点，用 delay 接口逐节点真转发测试。"""

    def __init__(self, binary, settings, dialer_proxy=None):
        self.binary = str(binary)
        self.settings = settings
        # 本地 VM 直连被透明代理拦截时，经出口 HTTP 代理 CONNECT 链式连接
        # 节点（凭证只写进临时目录的内核配置，绝不落盘到副本/报告）。
        # GitHub Actions 等可直连环境不需要这个。
        self.dialer_proxy = dialer_proxy
        self.port = _free_port()
        self.mixed_port = _free_port()
        self.secret = secrets.token_hex(16)
        self.process = None
        self.workdir = None

    def _config_text(self, proxies):
        import yaml  # PyYAML 已在 requirements.txt 中

        if self.dialer_proxy:
            proxies = [dict(proxy, **{"dialer-proxy": "__egress"}) for proxy in proxies]
            proxies = proxies + [dict(self.dialer_proxy, name="__egress")]
        config = {
            "mixed-port": self.mixed_port,
            "allow-lan": False,
            "mode": "global",
            "log-level": "warning",
            "external-controller": f"127.0.0.1:{self.port}",
            "secret": self.secret,
            "proxies": proxies,
            "proxy-groups": [
                {"name": "GLOBAL", "type": "select", "proxies": [p["name"] for p in proxies if p["name"] != "__egress"]}
            ],
            "rules": ["MATCH,GLOBAL"],
        }
        return yaml.safe_dump(config, allow_unicode=True, sort_keys=False)

    def _validate(self, proxies):
        """mihomo -t 校验；整份配置被拒时二分隔离出被拒的节点。"""
        if not proxies:
            return [], []
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            path.write_text(self._config_text(proxies), encoding="utf-8")
            result = subprocess.run(
                [self.binary, "-t", "-d", tmp, "-f", str(path)],
                capture_output=True,
                text=True,
                timeout=60,
            )
        if result.returncode == 0:
            return proxies, []
        if len(proxies) == 1:
            return [], proxies
        mid = len(proxies) // 2
        ok_left, bad_left = self._validate(proxies[:mid])
        ok_right, bad_right = self._validate(proxies[mid:])
        return ok_left + ok_right, bad_left + bad_right

    def start(self, proxies):
        """返回 (可测 proxies, 被内核拒绝的内部名集合)。"""
        ok, bad = self._validate(proxies)
        if not ok:
            return ok, {p["name"] for p in bad}
        self.workdir = tempfile.TemporaryDirectory()
        path = Path(self.workdir.name) / "config.yaml"
        path.write_text(self._config_text(ok), encoding="utf-8")
        self.process = subprocess.Popen(
            [self.binary, "-d", self.workdir.name, "-f", str(path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 30
        wanted = {proxy["name"] for proxy in ok if proxy["name"] != "__egress"}
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("mihomo 内核启动后立即退出")
            try:
                self._api("/version", timeout=2)
                # 等全部节点注册进内核再测，否则会把“还没加载完”
                # 误报成节点失败（Resource not found）。
                registered = set(self._api("/proxies", timeout=2).get("proxies", {}))
                if wanted <= registered:
                    return ok, {p["name"] for p in bad}
            except Exception:
                pass
            time.sleep(0.2)
        raise RuntimeError("mihomo 内核 30 秒内未就绪")

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
            self.process = None
        if self.workdir is not None:
            self.workdir.cleanup()
            self.workdir = None

    def _api(self, path, timeout, method="GET", payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self.secret}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            return json.loads(body) if body.strip() else {}

    def download_speed_mbps(self, internal_name, bytes_to_fetch=1_000_000, timeout=20):
        """经指定节点小流量下载测速（境外运行器口径），返回 Mbps 或 None。"""
        try:
            self._api("/proxies/GLOBAL", timeout=5, method="PUT", payload={"name": internal_name})
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler(
                    {"http": f"http://127.0.0.1:{self.mixed_port}",
                     "https": f"http://127.0.0.1:{self.mixed_port}"}
                )
            )
            url = f"https://speed.cloudflare.com/__down?bytes={bytes_to_fetch}"
            request = urllib.request.Request(url, headers={"User-Agent": "vpn-radar-speed-copy"})
            started = time.monotonic()
            total = 0
            with opener.open(request, timeout=timeout) as response:
                while True:
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if time.monotonic() - started > timeout:
                        break
            elapsed = time.monotonic() - started
            if total < 100_000 or elapsed <= 0:
                return None
            return round(total * 8 / elapsed / 1_000_000, 2)
        except Exception:
            return None

    def delay_once(self, internal_name):
        query = urllib.parse.urlencode(
            {"url": self.settings["test_url"], "timeout": self.settings["timeout_ms"]}
        )
        path = f"/proxies/{urllib.parse.quote(internal_name, safe='')}/delay?{query}"
        try:
            value = self._api(path, timeout=self.settings["timeout_ms"] / 1000 + 10)
            delay = value.get("delay")
            if isinstance(delay, (int, float)) and delay > 0:
                return {"ok": True, "latency_ms": int(delay), "error": ""}
            return {"ok": False, "latency_ms": None, "error": str(value.get("message") or value)}
        except urllib.error.HTTPError as error:
            try:
                message = json.loads(error.read().decode("utf-8")).get("message", "")
            except Exception:
                message = f"HTTP {error.code}"
            return {"ok": False, "latency_ms": None, "error": str(message)}
        except Exception as error:
            return {"ok": False, "latency_ms": None, "error": str(error)}

    def test_one(self, internal_name):
        """失败或超阈值时重试，取最好成绩。"""
        attempts = []
        best = None
        for _ in range(self.settings["retries"] + 1):
            result = self.delay_once(internal_name)
            attempts.append(result)
            if result["ok"] and (best is None or result["latency_ms"] < best):
                best = result["latency_ms"]
            if best is not None and best <= self.settings["max_latency_ms"]:
                break
        return {"latency_ms": best, "attempts": attempts}


def run_speedtest(entries, settings, binary, progress=None, dialer_proxy=None):
    """对 entries 真测速，原地写入 category/latency_ms/attempts。"""
    testable = [e for e in entries if e["proxy"] is not None]
    if dialer_proxy:
        # HTTP CONNECT 只能承载 TCP；UDP 协议（hysteria2/tuic）本机测不了，
        # 单独标注未测，不冒充不能用（部署到可直连环境后可测）。
        still = []
        for entry in testable:
            if entry["protocol"] in ("hysteria2", "tuic"):
                entry["category"] = "unsupported_protocol"
                entry["detail"] = "本机出口只能 TCP 转发，UDP 协议本轮未测"
            else:
                still.append(entry)
        testable = still
    proxies = []
    for index, entry in enumerate(testable):
        entry["internal_name"] = f"st-{index:04d}"
        proxy = dict(entry["proxy"])
        proxy["name"] = entry["internal_name"]
        proxies.append(proxy)
    if not proxies:
        return
    runner = MihomoRunner(binary, settings, dialer_proxy=dialer_proxy)
    try:
        ok, rejected = runner.start(proxies)
        ok_names = {p["name"] for p in ok}
        todo = []
        for entry in testable:
            if entry["internal_name"] in rejected or entry["internal_name"] not in ok_names:
                entry["category"] = "kernel_rejected"
                entry["detail"] = "mihomo 拒绝载入该节点配置，未进行转发测试"
            else:
                todo.append(entry)
        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=settings["concurrency"]) as pool:
            futures = {pool.submit(runner.test_one, e["internal_name"]): e for e in todo}
            for future in concurrent.futures.as_completed(futures):
                entry = futures[future]
                result = future.result()
                entry["latency_ms"] = result["latency_ms"]
                entry["attempts"] = len(result["attempts"])
                if result["latency_ms"] is not None:
                    entry["category"] = (
                        "kept"
                        if result["latency_ms"] <= settings["max_latency_ms"]
                        else "too_slow"
                    )
                else:
                    errors = [a["error"] for a in result["attempts"] if a["error"]]
                    entry["category"] = classify_failure(entry, errors[-1] if errors else "", dialer_proxy)
                    entry["detail"] = (errors[-1] if errors else "")[:200]
                done += 1
                if progress and (done % 50 == 0 or done == len(todo)):
                    progress(done, len(todo))
    finally:
        runner.stop()


def classify_failure(entry, message, dialer_proxy=None):
    """真转发已失败后，用 DNS/TCP 辅助区分失败原因（不代替真转发判定）。

    mihomo delay 接口只回笼统的 "An error occurred in the delay test"，
    所以：域名解析不了 -> dns_failed；TCP 连不上服务器 -> connect_failed；
    TCP 能连但转发失败 -> forwarding_failed（协议/认证/TLS 等问题）。
    UDP 类协议（hysteria2/tuic）不做 TCP 辅助判断。
    """
    category = classify_error(message)
    if category != "forwarding_failed":
        return category
    proxy = entry.get("proxy") or {}
    server, port = proxy.get("server"), proxy.get("port")
    if not server or not port or entry.get("protocol") in ("hysteria2", "tuic"):
        return category
    if dialer_proxy:
        # 经出口代理 CONNECT 到节点服务器，区分连不上与转发失败。
        import base64 as _b64

        target = f"{server}:{port}"
        try:
            with socket.create_connection(
                (dialer_proxy["server"], dialer_proxy["port"]), timeout=5
            ) as sock:
                sock.settimeout(5)
                auth = ""
                if dialer_proxy.get("username"):
                    token = _b64.b64encode(
                        f"{dialer_proxy['username']}:{dialer_proxy.get('password', '')}".encode()
                    ).decode()
                    auth = f"Proxy-Authorization: Basic {token}\r\n"
                sock.sendall(
                    f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n".encode()
                )
                response = sock.recv(1024).decode(errors="replace")
            return "forwarding_failed" if " 200 " in response.splitlines()[0] else "connect_failed"
        except (socket.timeout, TimeoutError):
            return "timeout"
        except OSError:
            return "connect_failed"
    try:
        addresses = socket.getaddrinfo(server, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return "dns_failed"
    for family, socktype, proto, _, sockaddr in addresses[:3]:
        try:
            with socket.socket(family, socktype, proto) as sock:
                sock.settimeout(3)
                sock.connect(sockaddr)
            return "forwarding_failed"
        except (socket.timeout, TimeoutError):
            return "timeout"
        except OSError:
            continue
    return "connect_failed"


def kept_entries(entries):
    kept = [e for e in entries if e.get("category") == "kept"]
    # 混合模式下优先按国内探针延迟排序，其次境外转发延迟。
    return sorted(
        kept,
        key=lambda e: (
            e.get("cn_latency_ms") is None,
            e.get("cn_latency_ms") or 0,
            e.get("latency_ms") or 0,
        ),
    )


# --- Globalping 国内探针（混合云测速第二阶段，仅副本） ---
# 只把节点 host:port 发给 Globalping API，绝不发送凭据/UUID/密码/订阅链接。
GLOBALPING_API = "https://api.globalping.io/v1"


def _globalping_request(method, path, payload=None, timeout=30):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        GLOBALPING_API + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "User-Agent": "vpn-radar-speed-copy"},
    )
    token = os.environ.get("GLOBALPING_TOKEN", "").strip()
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def globalping_cn_tcp_once(host, port, packets=3, deadline_s=45):
    """从中国境内探针对 host:port 做一次 TCP ping，返回结果 dict。

    返回 {ok, avg_ms, loss, probe:{city,network,asn,country}}；
    额度耗尽抛 RateLimitedError（HTTP 429），调用方据此停止后续测试。
    """
    payload = {
        "type": "ping",
        "target": host,
        "locations": [{"country": "CN"}],
        "limit": 1,
        "measurementOptions": {"protocol": "TCP", "port": int(port), "packets": packets},
    }
    started = time.monotonic()
    try:
        created = _globalping_request("POST", "/measurements", payload, timeout=15)
    except urllib.error.HTTPError as error:
        if error.code == 429:
            raise RateLimitedError("Globalping 额度耗尽（HTTP 429）") from error
        raise
    measurement_id = created.get("id")
    if not measurement_id:
        return {"ok": False, "avg_ms": None, "loss": None, "probe": {}, "error": "no measurement id"}
    deadline = started + deadline_s
    while time.monotonic() < deadline:
        time.sleep(min(2, max(0.1, deadline - time.monotonic())))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        data = _globalping_request(
            "GET", f"/measurements/{measurement_id}", timeout=max(1, min(15, remaining))
        )
        if data.get("status") == "finished":
            results = data.get("results") or []
            if not results:
                return {"ok": False, "avg_ms": None, "loss": None, "probe": {}, "error": "no probe result"}
            first = results[0]
            probe = first.get("probe") or {}
            result = first.get("result") or {}
            stats = result.get("stats") or {}
            avg = stats.get("avg")
            loss = stats.get("loss")
            ok = (
                result.get("status") == "finished"
                and isinstance(avg, (int, float))
                and (loss is None or loss < 100)
            )
            return {
                "ok": bool(ok),
                "avg_ms": int(round(avg)) if isinstance(avg, (int, float)) else None,
                "loss": loss,
                "probe": {
                    "city": probe.get("city"),
                    "state": probe.get("state"),
                    "country": probe.get("country"),
                    "network": probe.get("network"),
                    "asn": probe.get("asn"),
                },
                "error": "" if ok else str(result.get("status") or "unreachable"),
            }
    return {"ok": False, "avg_ms": None, "loss": None, "probe": {}, "error": "measurement timeout"}


class RateLimitedError(RuntimeError):
    pass


def run_globalping_cn(
    entries,
    max_tests=200,
    keep_max=100,
    progress=None,
    tester=None,
    stage_deadline_s=480,
    concurrency=10,
):
    """对境外已通过（category=kept）的节点做国内探针入口测试，取交集。

    原地更新 category：双测通过仍为 kept；国内连不上 cn_unreachable；
    UDP 节点 udp_unverified；超额度/上限/阶段超时 cn_not_tested；超保留
    上限 over_keep_limit。返回统计 dict。tester 可注入以便离线测试。

    并发测（默认 10 路），整阶段有总时限（默认 8 分钟）：到时停止
    发起新测试，未完成的记 cn_not_tested，用已完成结果出交集，
    绝不无限等。429 立即停国内阶段。只发 host:port，上限 max_tests。
    """
    import threading

    tester = tester or globalping_cn_tcp_once
    overseas_kept = [e for e in entries if e.get("category") == "kept"]
    stats = {
        "overseas_kept": len(overseas_kept),
        "cn_tested": 0,
        "cn_passed": 0,
        "cn_unreachable": 0,
        "cn_not_tested": 0,
        "udp_unverified": 0,
        "rate_limited": False,
        "stage_timed_out": False,
        "probes": [],
    }
    # 按境外延迟优先测国内，额度有限时先测最有希望的。
    candidates = sorted(overseas_kept, key=lambda e: e.get("latency_ms") or 0)
    queue = []
    for entry in candidates:
        if entry.get("protocol") in UDP_PROTOCOLS:
            entry["category"] = "udp_unverified"
            stats["udp_unverified"] += 1
            continue
        proxy = entry.get("proxy") or {}
        host, port = proxy.get("server"), proxy.get("port")
        if not host or not port or len(queue) >= max_tests:
            entry["category"] = "cn_not_tested"
            stats["cn_not_tested"] += 1
            continue
        queue.append((entry, host, port))

    stop = threading.Event()
    deadline = time.monotonic() + stage_deadline_s

    def work(item):
        entry, host, port = item
        if stop.is_set() or time.monotonic() >= deadline:
            return entry, "skipped", None
        try:
            return entry, "result", tester(host, port)
        except RateLimitedError:
            stop.set()
            return entry, "rate_limited", None
        except Exception as error:  # API 异常不冒充节点不能用
            return entry, "error", error

    total = len(queue)
    done = 0
    probe_seen = set()
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, concurrency))
    try:
        futures = {executor.submit(work, item): item[0] for item in queue}
        finished, unfinished = concurrent.futures.wait(
            futures, timeout=max(0, deadline - time.monotonic())
        )
        if unfinished:
            stats["stage_timed_out"] = True
            stop.set()
            for future in unfinished:
                future.cancel()
                entry = futures[future]
                entry["category"] = "cn_not_tested"
                entry["detail"] = "国内探针阶段超时，未测完"
                stats["cn_not_tested"] += 1
        for future in finished:
            entry, kind, payload = future.result()
            done += 1
            if kind == "skipped":
                entry["category"] = "cn_not_tested"
                stats["cn_not_tested"] += 1
                if time.monotonic() >= deadline:
                    stats["stage_timed_out"] = True
            elif kind == "rate_limited":
                stats["rate_limited"] = True
                entry["category"] = "cn_not_tested"
                stats["cn_not_tested"] += 1
            elif kind == "error":
                entry["category"] = "cn_not_tested"
                entry["detail"] = f"Globalping API 异常：{payload}"[:200]
                stats["cn_not_tested"] += 1
            else:
                result = payload
                stats["cn_tested"] += 1
                probe = result.get("probe") or {}
                entry["cn_probe"] = probe
                key = (probe.get("city"), probe.get("network"), probe.get("asn"))
                if any(key) and key not in probe_seen:
                    probe_seen.add(key)
                    stats["probes"].append(probe)
                if result.get("ok"):
                    entry["cn_latency_ms"] = result.get("avg_ms")
                    entry["cn_loss"] = result.get("loss")
                    stats["cn_passed"] += 1
                else:
                    entry["category"] = "cn_unreachable"
                    entry["detail"] = f"国内探针入口不通：{result.get('error', '')}"[:200]
                    stats["cn_unreachable"] += 1
            if progress and (done % 10 == 0 or done == total):
                progress(done, total)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    # 交集排序后截断保留上限。
    intersection = kept_entries(entries)
    for entry in intersection[keep_max:]:
        entry["category"] = "over_keep_limit"
    stats["intersection"] = min(len(intersection), keep_max)
    stats["intersection_total"] = len(intersection)
    return stats


def run_download_speed(entries, settings, binary, top=30):
    """对交集前 top 个节点做小流量下载测速（境外口径，仅记录不剔除）。"""
    finalists = kept_entries(entries)[:top]
    proxies = []
    for index, entry in enumerate(finalists):
        entry["internal_name"] = f"dl-{index:04d}"
        proxy = dict(entry["proxy"])
        proxy["name"] = entry["internal_name"]
        proxies.append(proxy)
    if not proxies:
        return 0
    runner = MihomoRunner(binary, settings)
    measured = 0
    try:
        ok, _bad = runner.start(proxies)
        ok_names = {p["name"] for p in ok}
        for entry in finalists:
            if entry["internal_name"] not in ok_names:
                continue
            mbps = runner.download_speed_mbps(entry["internal_name"])
            if mbps is not None:
                entry["download_mbps"] = mbps
                measured += 1
    except Exception:
        return measured
    finally:
        runner.stop()
    return measured


_LATENCY_TAG = re.compile(r"^(⚡\d+ms|🇨🇳\d+ms/⚡\d+ms)\s*·\s*")


def tagged_uri(entry):
    """节点名加延迟标记，保留可识别的原名；重复测速不会叠加标记。"""
    if entry.get("cn_latency_ms") is not None:
        tag = f"🇨🇳{entry['cn_latency_ms']}ms/⚡{entry['latency_ms']}ms · "
    else:
        tag = f"⚡{entry['latency_ms']}ms · "
    raw = entry["uri"]
    if raw.lower().startswith("vmess://"):
        data = json.loads(_unb64(raw.split("://", 1)[1].split("#", 1)[0]))
        name = _LATENCY_TAG.sub("", str(data.get("ps") or "未命名节点"))
        data["ps"] = tag + name
        return "vmess://" + base64.b64encode(
            json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
        ).decode()
    parts = urllib.parse.urlsplit(raw)
    name = _LATENCY_TAG.sub("", urllib.parse.unquote(parts.fragment) or "未命名节点")
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, parts.query, urllib.parse.quote(tag + name, safe=""))
    )


def build_subscription(entries):
    lines = [tagged_uri(entry) for entry in kept_entries(entries)]
    if not lines:
        return None
    return base64.b64encode(("\n".join(lines) + "\n").encode()).decode() + "\n"


def latency_stats(values):
    if not values:
        return {"min": None, "median": None, "p90": None, "max": None, "buckets": {}}
    ordered = sorted(values)

    def percentile(p):
        index = min(len(ordered) - 1, int(round(p * (len(ordered) - 1))))
        return ordered[index]

    buckets = Counter()
    for value in ordered:
        if value <= 200:
            buckets["≤200ms"] += 1
        elif value <= 500:
            buckets["201–500ms"] += 1
        elif value <= 1000:
            buckets["501–1000ms"] += 1
        elif value <= 2000:
            buckets["1001–2000ms"] += 1
        elif value <= 3000:
            buckets["2001–3000ms"] += 1
        else:
            buckets[">3000ms"] += 1
    return {
        "min": ordered[0],
        "median": int(statistics.median(ordered)),
        "p90": percentile(0.9),
        "max": ordered[-1],
        "buckets": dict(buckets),
    }


def build_report(entries, duplicates, settings, meta):
    categories = Counter(e.get("category") or "parse_failed" for e in entries)
    kept = kept_entries(entries)
    by_protocol = {}
    for entry in entries:
        bucket = by_protocol.setdefault(entry["protocol"], {"total": 0, "kept": 0})
        bucket["total"] += 1
        if entry.get("category") == "kept":
            bucket["kept"] += 1
    tested = sum(
        count
        for category, count in categories.items()
        if category not in ("unsupported_protocol", "kernel_rejected", "parse_failed")
    )
    return {
        "schema_version": 1,
        "kind": "speedtest",
        "status": "ok" if kept else "empty",
        "generated_at": meta["generated_at"],
        "fetched_at": meta["fetched_at"],
        "source": meta["source"],
        "via_dialer_proxy": meta.get("via_dialer_proxy", False),
        "method": (
            "mihomo 内核逐节点按协议真正转发 HTTPS 请求（generate_204），"
            "不是端口连通测试；失败或超阈值重试一次取最好成绩。"
            + (
                "混合模式：境外通过者再经 Globalping 中国境内探针做 TCP 入口"
                "连通/延迟测试，取交集；国内探针只测入口，测不了完整握手与 UDP。"
                if meta.get("hybrid")
                else ""
            )
        ),
        "hybrid": meta.get("hybrid"),
        "limitation": (
            ("本轮经本机出口代理链式连接节点，延迟包含出口代理一跳，"
             "比直连测得的数值偏高；" if meta.get("via_dialer_proxy") else "")
            + "测试在运行本程序的机器上完成（本地或境外运行器），转发成功不保证"
            "成都本地、Shadowrocket 里也能连通；最终以真机实测为准。"
            "内核不支持/拒绝的节点未测，不等于不能用，本轮未放入筛选订阅。"
        ),
        "kernel": {
            "name": "mihomo",
            "version": MIHOMO_VERSION,
            "asset": MIHOMO_ASSET,
            "sha256": MIHOMO_SHA256,
        },
        "settings": settings,
        "totals": {
            "input": len(entries) + duplicates,
            "duplicates_removed": duplicates,
            "unique": len(entries),
            "tested": tested,
            "kept": len(kept),
            "removed": len(entries) - len(kept),
        },
        "categories": {key: categories.get(key, 0) for key in CATEGORY_LABELS},
        "category_labels": CATEGORY_LABELS,
        "by_protocol": by_protocol,
        "latency_ms": latency_stats([e["latency_ms"] for e in kept]),
        "fastest": [
            {
                "name": e["name"],
                "protocol": e["protocol"],
                "latency_ms": e["latency_ms"],
                "cn_latency_ms": e.get("cn_latency_ms"),
                "download_mbps": e.get("download_mbps"),
            }
            for e in kept[:20]
        ],
        "nodes": [
            {
                "name": e["name"],
                "protocol": e["protocol"],
                "category": e.get("category"),
                "latency_ms": e.get("latency_ms"),
                "cn_latency_ms": e.get("cn_latency_ms"),
                "cn_loss": e.get("cn_loss"),
                "cn_probe": e.get("cn_probe"),
                "download_mbps": e.get("download_mbps"),
                "attempts": e.get("attempts", 0),
            }
            for e in sorted(entries, key=lambda x: (x.get("latency_ms") is None, x.get("latency_ms") or 0))
        ],
    }


def render_html(report):
    esc = lambda value: html.escape(str(value if value is not None else "—"))
    totals = report["totals"]
    latency = report["latency_ms"]
    category_rows = "".join(
        f"<tr><td>{esc(report['category_labels'][key])}</td><td>{count}</td></tr>"
        for key, count in report["categories"].items()
        if count
    )
    protocol_rows = "".join(
        f"<tr><td>{esc(name)}</td><td>{v['total']}</td><td>{v['kept']}</td></tr>"
        for name, v in sorted(report["by_protocol"].items())
    )
    bucket_rows = "".join(
        f"<tr><td>{esc(name)}</td><td>{count}</td></tr>"
        for name, count in latency["buckets"].items()
    )
    fastest_rows = "".join(
        f"<tr><td>{esc(item['name'])}</td><td>{esc(item['protocol'])}</td>"
        f"<td>{item['latency_ms']}ms</td></tr>"
        for item in report["fastest"]
    )
    settings = report["settings"]
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>测速筛选报告</title>
<style>
body{{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#f6f8fb;color:#1c2733;margin:0;padding:16px}}
main{{max-width:720px;margin:0 auto}}h1{{font-size:20px}}h2{{font-size:16px;margin:20px 0 8px}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:14px;margin:12px 0}}
.stats{{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}}
.stats div{{background:#f0f6ff;border-radius:10px;padding:10px}}
.stats span{{display:block;color:#5b6b7c;font-size:12px}}
.stats strong{{font-size:20px}}
table{{width:100%;border-collapse:collapse;font-size:14px}}
td,th{{padding:6px 4px;border-bottom:1px solid #edf1f5;text-align:left;word-break:break-all}}
td:last-child,th:last-child{{text-align:right;white-space:nowrap}}
.muted{{color:#5b6b7c;font-size:13px;line-height:1.6}}
</style></head><body><main>
<h1>测速筛选报告（副本）</h1>
<p class="muted">测速时间：{esc(report['generated_at'])}（北京时间）<br>
节点抓取：{esc(report['fetched_at'])} · 来源：{esc(report['source'])}<br>
阈值 {settings['max_latency_ms']}ms · 并发 {settings['concurrency']} ·
单次超时 {settings['timeout_ms']}ms · 失败重试 {settings['retries']} 次 ·
内核 mihomo {esc(report['kernel']['version'])}</p>
<div class="card"><div class="stats">
<div><span>测了多少（去重后）</span><strong>{totals['unique']}</strong></div>
<div><span>真正转发测试</span><strong>{totals['tested']}</strong></div>
<div><span>保留</span><strong>{totals['kept']}</strong></div>
<div><span>剔除</span><strong>{totals['removed']}</strong></div>
<div><span>保留节点延迟中位数</span><strong>{esc(latency['median'])}ms</strong></div>
<div><span>最快 / p90</span><strong>{esc(latency['min'])} / {esc(latency['p90'])}ms</strong></div>
</div></div>
<div class="card"><h2>结果分类</h2><table>{category_rows}</table></div>
<div class="card"><h2>按协议</h2><table><tr><th>协议</th><th>总数</th><th>保留</th></tr>{protocol_rows}</table></div>
<div class="card"><h2>保留节点延迟分布</h2><table>{bucket_rows}</table></div>
<div class="card"><h2>最快的 {len(report['fastest'])} 个节点</h2>
<table><tr><th>名称</th><th>协议</th><th>延迟</th></tr>{fastest_rows}</table></div>
<div class="card"><h2>方法与局限</h2>
<p class="muted">{esc(report['method'])}</p>
<p class="muted">{esc(report['limitation'])}</p>
<p class="muted">筛选只影响副本生成的订阅里的节点，不删除任何来源条目；
原版订阅台、固定订阅和自添来源均未改动。</p></div>
</main></body></html>
"""


def write_outputs(entries, duplicates, settings, meta, out_dir):
    """写报告与筛选订阅。空结果时保留上次成功订阅并返回 status=empty。"""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = build_report(entries, duplicates, settings, meta)
    (out_dir / "speedtest-report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "speedtest-report.html").write_text(render_html(report), encoding="utf-8")
    udp_entries = [e for e in entries if e.get("category") == "udp_unverified"]
    if udp_entries:
        lines = [tagged_uri(e) for e in sorted(udp_entries, key=lambda x: x.get("latency_ms") or 0)]
        (out_dir / "sub-udp-unverified.txt").write_text(
            base64.b64encode(("\n".join(lines) + "\n").encode()).decode() + "\n",
            encoding="ascii",
        )
    content = build_subscription(entries)
    target = out_dir / "sub-speedtest.txt"
    if content is None:
        report["error"] = "本轮测不出任何可用节点，未发布空订阅，保留上次成功结果。"
        (out_dir / "speedtest-report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        return report
    temp = target.with_suffix(".tmp")
    temp.write_text(content, encoding="ascii")
    temp.replace(target)
    return report


def ensure_mihomo(binary):
    binary = Path(binary)
    if binary.exists() and os.access(binary, os.X_OK):
        return binary
    binary.parent.mkdir(parents=True, exist_ok=True)
    archive = binary.with_suffix(".gz")
    print(f"下载 mihomo {MIHOMO_VERSION}（官方 release）…", flush=True)
    request = urllib.request.Request(MIHOMO_URL, headers={"User-Agent": "vpn-radar-speedtest"})
    with urllib.request.urlopen(request, timeout=180) as response:
        archive.write_bytes(response.read())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != MIHOMO_SHA256:
        raise RuntimeError(f"mihomo SHA-256 校验失败：{digest} != {MIHOMO_SHA256}")
    import gzip

    binary.write_bytes(gzip.decompress(archive.read_bytes()))
    binary.chmod(0o755)
    return binary


def fetch_input(source):
    if re.match(r"^https?://", source):
        request = urllib.request.Request(
            source, headers={"User-Agent": "vpn-radar-speedtest-copy"}
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read().decode("utf-8-sig")
    return Path(source).read_text(encoding="utf-8-sig")


def beijing_now():
    from datetime import timedelta

    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")


def main(argv=None):
    parser = argparse.ArgumentParser(description="真代理测速筛选（副本专用）")
    parser.add_argument(
        "--input",
        default="https://beimux.github.io/vpn-radar/sub.txt",
        help="订阅地址或本地文件（默认只读抓取原版固定订阅）",
    )
    parser.add_argument("--config", default=str(ROOT / "config.json"))
    parser.add_argument("--out-dir", default=str(ROOT / "output"))
    parser.add_argument("--mihomo", default=str(ROOT / ".tools" / "mihomo"))
    parser.add_argument("--max-latency-ms", type=int)
    parser.add_argument("--concurrency", type=int)
    parser.add_argument("--timeout-ms", type=int)
    parser.add_argument("--retries", type=int)
    parser.add_argument(
        "--dialer-proxy-from-env",
        action="store_true",
        help="经环境变量 https_proxy 的出口代理链式连接节点（本地 VM 直连被拦截时用）",
    )
    parser.add_argument(
        "--globalping-cn",
        action="store_true",
        help="混合模式：境外通过者再经 Globalping 国内探针测入口，取交集",
    )
    parser.add_argument("--cn-max-tests", type=int, default=200)
    parser.add_argument("--keep-max", type=int, default=100)
    parser.add_argument(
        "--also-site-data",
        action="store_true",
        help="同时把报告 JSON 写到 site/data/speedtest.json、订阅写到 site/sub-speedtest.txt（副本部署用）",
    )
    args = parser.parse_args(argv)

    settings = load_settings(args.config)
    for key in ("max_latency_ms", "concurrency", "timeout_ms", "retries"):
        value = getattr(args, key)
        if value is not None:
            settings[key] = value
    settings = validate_settings(settings)
    if not settings["enabled"]:
        print("测速筛选已在配置中关闭（speedtest.enabled=false），本轮跳过。")
        return 0

    fetched_at = beijing_now()
    text = fetch_input(args.input)
    entries, duplicates = parse_subscription_text(text)
    print(
        f"抓取 {fetched_at}（北京时间）：{len(entries) + duplicates} 个节点，"
        f"去重后 {len(entries)} 个，开始真转发测速…",
        flush=True,
    )
    binary = ensure_mihomo(args.mihomo)
    dialer_proxy = None
    if args.dialer_proxy_from_env:
        env_proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or ""
        parts = urllib.parse.urlsplit(env_proxy)
        if not parts.hostname:
            print("环境变量 https_proxy 未设置，无法链式连接", file=sys.stderr)
            return 2
        # 内核自带 DNS 解析不了本机出口代理的主机名，先解析成 IP 再交给它。
        try:
            server_ip = socket.getaddrinfo(parts.hostname, parts.port or 3128, socket.AF_INET)[0][4][0]
        except socket.gaierror:
            server_ip = parts.hostname
        dialer_proxy = {
            "type": "http",
            "server": server_ip,
            "port": parts.port or 3128,
            "username": urllib.parse.unquote(parts.username or ""),
            "password": urllib.parse.unquote(parts.password or ""),
        }
        print("经本机出口代理链式连接节点测速（延迟含出口代理一跳）。", flush=True)
    started = time.monotonic()
    run_speedtest(
        entries,
        settings,
        binary,
        progress=lambda done, total: print(f"  已测 {done}/{total}", flush=True),
        dialer_proxy=dialer_proxy,
    )
    hybrid = None
    if args.globalping_cn:
        print("混合模式第二阶段：Globalping 国内探针入口测试…", flush=True)
        hybrid = run_globalping_cn(
            entries,
            max_tests=args.cn_max_tests,
            keep_max=args.keep_max,
            progress=lambda done, total: print(f"  国内探针已测 {done}/{total}", flush=True),
        )
        print(f"国内探针统计：{hybrid}", flush=True)
        measured = run_download_speed(entries, settings, binary, top=30)
        hybrid["download_measured"] = measured
        print(f"下载测速完成 {measured} 个（境外口径）。", flush=True)
    meta = {"generated_at": beijing_now(), "fetched_at": fetched_at, "source": args.input, "via_dialer_proxy": bool(dialer_proxy), "hybrid": hybrid}
    report = write_outputs(entries, duplicates, settings, meta, args.out_dir)
    if args.also_site_data:
        site_data = ROOT / "site" / "data"
        site_data.mkdir(parents=True, exist_ok=True)
        (site_data / "speedtest.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        filtered = Path(args.out_dir) / "sub-speedtest.txt"
        if report["status"] == "ok" and filtered.exists():
            (ROOT / "site" / "sub-speedtest.txt").write_text(
                filtered.read_text(encoding="ascii"), encoding="ascii"
            )
    totals = report["totals"]
    print(
        f"完成（{time.monotonic() - started:.0f} 秒）：测 {totals['tested']}，"
        f"保留 {totals['kept']}，剔除 {totals['removed']}，"
        f"中位数 {report['latency_ms']['median']}ms。分类：{report['categories']}"
    )
    if report["status"] != "ok":
        print(report.get("error", "测速无可用节点"), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

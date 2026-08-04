"""http_probe.py - 第二层：HTTP 探活层（需求 4.2）

基于 aiohttp 的异步批量探测，采集：
  status / title / content_length / 技术栈 / Server / CDN-WAF / 响应时间 /
  跳转链 / 证书 SAN / robots.txt / favicon mmh3 / body simhash 与样本

跨平台说明：仅依赖 aiohttp（纯 pip 安装，Win/Linux 均有预编译轮子）。
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import ssl
import time
from typing import Dict, List, Optional, Sequence, Tuple

import aiohttp

from .config import CDN_SIGNATURES, RuleConfig, TECH_SIGNATURES
from .dedup import simhash64, strip_html
from .models import DnsResult, ProbeResult

try:  # favicon mmh3（Shodan 风格），缺失时优雅降级
    import mmh3
except ImportError:  # pragma: no cover
    mmh3 = None

try:  # 证书 SAN 解析（可选依赖）
    from cryptography import x509
except ImportError:  # pragma: no cover
    x509 = None

_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_BODY_CAP = 2 * 1024 * 1024        # 响应体最多读取 2MB
_SAMPLE_CAP = 12 * 1024            # body_sample 截断 12KB


class HttpProber:
    def __init__(
        self,
        concurrency: int = 100,
        timeout: float = 8.0,
        proxy: Optional[str] = None,
        cfg: Optional[RuleConfig] = None,
        fetch_robots: bool = True,
        fetch_favicon: bool = True,
    ) -> None:
        self.cfg = cfg or RuleConfig()
        self.timeout = aiohttp.ClientTimeout(total=timeout, connect=max(3.0, timeout * 0.6))
        self.concurrency = concurrency
        self.proxy = proxy
        self.fetch_robots = fetch_robots
        self.fetch_favicon = fetch_favicon
        # 不校验证书：老旧资产常见自签/过期证书，探活必须容错
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE

    # ------------------------------------------------------------------ #
    async def probe_all(
        self,
        dns_map: Dict[str, DnsResult],
        progress_cb=None,
    ) -> List[ProbeResult]:
        """对 DNS 存活域名批量探活（https 优先，失败回落 http）。"""
        connector = aiohttp.TCPConnector(
            limit=self.concurrency, ttl_dns_cache=600, enable_cleanup_closed=True
        )
        results: List[ProbeResult] = []
        sem = asyncio.Semaphore(self.concurrency)
        done = 0

        async with aiohttp.ClientSession(
            connector=connector,
            timeout=self.timeout,
            # 仅声明 gzip/deflate：aiohttp 可自动解压；
            # 避免服务端返回 br/zstd 压缩导致正文无法解析标题与指纹
            headers={
                "User-Agent": _UA,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Encoding": "gzip, deflate",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            },
        ) as session:

            async def _work(name: str, dnsres: DnsResult) -> None:
                nonlocal done
                async with sem:
                    r = await self.probe_host(session, name)
                    r.host = name
                    # DNS 层信息回填
                    results.append(r)
                    done += 1
                    if progress_cb and done % 50 == 0:
                        progress_cb(done)

            await asyncio.gather(*[_work(n, d) for n, d in dns_map.items()])
        return results

    # ------------------------------------------------------------------ #
    async def probe_host(self, session: aiohttp.ClientSession, host: str) -> ProbeResult:
        last_err = ""
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            try:
                return await self.probe_one(session, url)
            except (aiohttp.ClientError, asyncio.TimeoutError, ssl.SSLError) as e:
                last_err = f"{type(e).__name__}: {e}"
                continue
        return ProbeResult(url=f"https://{host}", host=host, error=last_err or "unreachable")

    # ------------------------------------------------------------------ #
    async def probe_one(self, session: aiohttp.ClientSession, url: str) -> ProbeResult:
        t0 = time.monotonic()
        async with session.get(
            url,
            allow_redirects=True,
            max_redirects=6,
            ssl=self.ssl_ctx if url.startswith("https") else None,
            proxy=self.proxy,
        ) as resp:
            raw = await resp.content.read(_BODY_CAP)
            elapsed = (time.monotonic() - t0) * 1000.0

            r = ProbeResult(url=url)
            r.status_code = resp.status
            r.final_url = str(resp.url)
            r.response_time_ms = round(elapsed, 1)
            r.webserver = resp.headers.get("Server", "")
            if resp.history:
                r.location = str(resp.history[0].headers.get("Location", ""))

            enc = resp.charset or "utf-8"
            text = raw.decode(enc, "replace")
            r.content_length = len(raw)
            r.title = self._extract_title(text)
            r.body_sha256 = hashlib.sha256(raw).hexdigest()
            r.body_sample = strip_html(text)[:_SAMPLE_CAP]
            r.body_simhash = simhash64(r.body_sample)
            r.technologies = self._detect_tech(resp, text)
            r.cdn, r.cdn_name = self._detect_cdn(resp)
            r.header_hints = [k for k in resp.headers if "honeypot" in k.lower()]
            r.cert_sans = self._extract_sans(resp)

            base = f"{resp.url.scheme}://{resp.url.host}"
            if resp.url.port and resp.url.port not in (80, 443):
                base += f":{resp.url.port}"
            if self.fetch_robots:
                r.robots_paths = await self._fetch_robots(session, base)
            if self.fetch_favicon and mmh3 is not None and resp.status == 200:
                r.favicon_hash = await self._fetch_favicon(session, base)
            return r

    # ------------------------------------------------------------------ #
    async def _fetch_robots(self, session, base: str) -> List[str]:
        try:
            async with session.get(
                f"{base}/robots.txt", ssl=self.ssl_ctx if base.startswith("https") else None,
                proxy=self.proxy, allow_redirects=True,
            ) as resp:
                if resp.status != 200:
                    return []
                raw = await resp.content.read(256 * 1024)
                text = raw.decode(resp.charset or "utf-8", "replace")
                paths = []
                for line in text.splitlines():
                    line = line.strip()
                    if line.lower().startswith(("disallow:", "allow:")):
                        p = line.split(":", 1)[1].strip()
                        if p and p != "/":
                            paths.append(p.lower())
                return paths[:200]
        except (aiohttp.ClientError, asyncio.TimeoutError, ssl.SSLError):
            return []

    async def _fetch_favicon(self, session, base: str) -> Optional[int]:
        try:
            async with session.get(
                f"{base}/favicon.ico", ssl=self.ssl_ctx if base.startswith("https") else None,
                proxy=self.proxy, allow_redirects=True,
            ) as resp:
                if resp.status != 200:
                    return None
                raw = await resp.content.read(1024 * 1024)
                if not raw:
                    return None
                # Shodan 风格：对 base64(内容) 计算 mmh3
                return mmh3.hash(base64.encodebytes(raw))
        except (aiohttp.ClientError, asyncio.TimeoutError, ssl.SSLError):
            return None

    # ------------------------------------------------------------------ #
    @staticmethod
    def _extract_title(text: str) -> str:
        m = _TITLE_RE.search(text[:200_000])
        if not m:
            return ""
        return re.sub(r"\s+", " ", m.group(1)).strip()[:200]

    @staticmethod
    def _detect_tech(resp: aiohttp.ClientResponse, text: str) -> List[str]:
        found: List[str] = []
        server = resp.headers.get("Server", "")
        powered = resp.headers.get("X-Powered-By", "")
        cookies = " ".join(resp.cookies.keys()) + " " + " ".join(
            f"{k}={v.value}" for k, v in resp.cookies.items()
        )
        body = text[:300_000]
        for name, where, pattern, _is_re in TECH_SIGNATURES:
            target = ""
            if where == "server":
                target = server
            elif where == "powered":
                target = powered
            elif where == "cookie":
                target = cookies
            elif where.startswith("header:"):
                target = resp.headers.get(where.split(":", 1)[1], "")
            elif where == "body":
                target = body
            elif where == "title":
                m = _TITLE_RE.search(text[:200_000])
                target = m.group(1) if m else ""
            if target and re.search(pattern, target, re.I):
                if name not in found:
                    found.append(name)
        # IIS 版本归一化：microsoft-iis/8.5 -> IIS 8.0 风格
        m = re.search(r"microsoft-iis/(\d+)", server, re.I)
        if m and "IIS" not in " ".join(found):
            found.append(f"IIS {m.group(1)}.0")
        return found

    @staticmethod
    def _detect_cdn(resp: aiohttp.ClientResponse) -> Tuple[bool, str]:
        hay_parts = [
            resp.headers.get("Server", ""),
            resp.headers.get("Via", ""),
            resp.headers.get("X-Cache", ""),
            resp.headers.get("X-CDN", ""),
            resp.headers.get("X-Served-By", ""),
            resp.headers.get("CF-RAY", ""),
            resp.headers.get("X-Amz-Cf-Id", ""),
            resp.headers.get("Akamai-Origin-Hop", ""),
            resp.headers.get("X-AliCDN", ""),
        ]
        if resp.headers.get("CF-RAY"):
            return True, "Cloudflare"
        if resp.headers.get("X-Amz-Cf-Id"):
            return True, "AWS CloudFront"
        hay = " ".join(hay_parts).lower()
        for key, vendor in CDN_SIGNATURES:
            if key in hay:
                return True, vendor
        return False, ""

    @staticmethod
    def _extract_sans(resp: aiohttp.ClientResponse) -> List[str]:
        if x509 is None:
            return []
        try:
            conn = resp.connection
            if conn is None or conn.transport is None:
                return []
            sslobj = conn.transport.get_extra_info("ssl_object")
            if sslobj is None:
                return []
            der = sslobj.getpeercert(binary_form=True)
            if not der:
                return []
            cert = x509.load_der_x509_certificate(der)
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            return ext.value.get_values_for_type(x509.DNSName)
        except Exception:  # 证书异常不影响探活主流程
            return []


def cdn_from_cname(cnames: Sequence[str]) -> str:
    """用 DNS CNAME 链辅助判断 CDN 归属（HTTP-002 IP/ASN 维度的轻量替代）。"""
    hay = " ".join(cnames).lower()
    for key, vendor in CDN_SIGNATURES:
        if key in hay:
            return vendor
    return ""

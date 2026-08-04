"""dns_filter.py - 第一层：DNS 过滤层（需求 4.1）

功能：
  1. 批量 A/AAAA 解析，剔除 NXDOMAIN / SERVFAIL / 超时（DNS-001）
  2. 剔除解析到 127.0.0.1 / 0.0.0.0 / ::1 的黑洞记录
  3. RFC1918 内网资产单独标记输出
  4. 泛解析检测（DNS-002）：随机子域名采样 + 多层级探测 + 随机延迟
"""
from __future__ import annotations

import asyncio
import ipaddress
import random
import string
from collections import Counter
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

import dns.asyncresolver
import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver

from .config import DISCARD_IPS, INTERNAL_CIDRS, RuleConfig
from .models import DnsResult

_INTERNAL_NETS = [ipaddress.ip_network(c) for c in INTERNAL_CIDRS]


def is_internal_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS)


def parent_domain(name: str) -> str:
    """去掉首段标签，得到上级域。www.a.example.com -> a.example.com"""
    parts = name.rstrip(".").split(".")
    return ".".join(parts[1:]) if len(parts) > 2 else ""


def _rand_label(length: int = 16) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=length))


class DnsFilter:
    """异步 DNS 过滤器。"""

    def __init__(
        self,
        concurrency: int = 200,
        timeout: float = 4.0,
        nameservers: Optional[Sequence[str]] = None,
        cfg: Optional[RuleConfig] = None,
    ) -> None:
        self.cfg = cfg or RuleConfig()
        self.resolver = dns.asyncresolver.Resolver(configure=nameservers is None)
        if nameservers:
            self.resolver.nameservers = list(nameservers)
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout * 2.5
        self.sem = asyncio.Semaphore(concurrency)

    # ------------------------------------------------------------------ #
    async def resolve_one(self, name: str) -> DnsResult:
        """解析单个域名（A + AAAA + CNAME 链）。"""
        result = DnsResult(name=name)
        async with self.sem:
            # CNAME 链
            try:
                ans = await self.resolver.resolve(name, "CNAME", raise_on_no_answer=False)
                for r in ans:
                    if r.rdtype == dns.rdatatype.CNAME:
                        result.cnames.append(str(r.target).rstrip("."))
            except dns.exception.DNSException:
                pass

            for rdtype in ("A", "AAAA"):
                try:
                    ans = await self.resolver.resolve(name, rdtype)
                    for r in ans:
                        if r.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                            result.ips.append(str(r))
                except dns.resolver.NXDOMAIN:
                    result.status = "nxdomain"
                    return result
                except dns.resolver.NoAnswer:
                    pass
                except dns.resolver.NoNameservers:
                    result.status = "servfail"
                except dns.exception.Timeout:
                    result.status = "timeout"
                except dns.exception.DNSException:
                    result.status = "error"

        if result.ips and result.status != "servfail":
            result.status = "ok"
        elif result.status == "ok":
            result.status = "no_answer"

        # 过滤黑洞 IP
        result.ips = [ip for ip in result.ips if ip not in DISCARD_IPS]
        if result.status == "ok" and not result.ips:
            result.status = "blackholed"
        result.is_internal = bool(result.ips) and all(is_internal_ip(i) for i in result.ips)
        return result

    async def resolve_all(self, names: Iterable[str]) -> List[DnsResult]:
        tasks = [self.resolve_one(n) for n in names]
        return await asyncio.gather(*tasks)

    # ------------------------------------------------------------------ #
    async def detect_wildcard_base(self, base: str) -> Tuple[str, Set[str]]:
        """对单个父域做泛解析采样，返回 (base, 泛解析IP集合)。"""
        samples = max(3, self.cfg.wildcard_samples)
        jitter_lo, jitter_hi = self.cfg.wildcard_jitter
        ipset_counter: Counter[frozenset] = Counter()
        resolved = 0
        for _ in range(samples):
            probe = f"{_rand_label()}.{base}"
            r = await self.resolve_one(probe)
            if r.ips:
                resolved += 1
                ipset_counter[frozenset(r.ips)] += 1
            await asyncio.sleep(random.uniform(jitter_lo, jitter_hi))

        if not ipset_counter:
            return base, set()
        top_set, top_count = ipset_counter.most_common(1)[0]
        # >=80% 的随机子域名解析到同一 IP 集合 -> 泛解析（DNS-002 判定规则）
        if top_count / samples >= self.cfg.wildcard_ratio:
            return base, set(top_set)
        return base, set()

    async def detect_wildcards(
        self, names: Iterable[str], base_concurrency: int = 8
    ) -> Dict[str, Set[str]]:
        """多层级泛解析探测：对每个出现的父域各采样一次。

        返回 {父域: 泛解析IP集合}。父域集合由输入派生（www.api.x.com -> api.x.com），
        自动覆盖 *.x.com / *.api.x.com 等多层级场景（DNS-002 增强检测）。
        """
        bases: Set[str] = set()
        for n in names:
            p = parent_domain(n)
            if p:
                bases.add(p)
        sem = asyncio.Semaphore(base_concurrency)

        async def _one(b: str) -> Tuple[str, Set[str]]:
            async with sem:
                return await self.detect_wildcard_base(b)

        pairs = await asyncio.gather(*[_one(b) for b in sorted(bases)])
        return {b: ips for b, ips in pairs if ips}

    # ------------------------------------------------------------------ #
    @staticmethod
    def mark_wildcard(results: List[DnsResult], wildcard_ips: Set[str]) -> int:
        """按泛解析 IP 黑名单标记命中域名，返回标记数。"""
        marked = 0
        for r in results:
            if r.alive and not r.is_internal and wildcard_ips:
                if set(r.ips) & wildcard_ips:
                    r.is_wildcard = True
                    marked += 1
        return marked


def dedupe_names(lines: Iterable[str]) -> List[str]:
    """清洗输入：去空白/去重/去 scheme、路径、端口、通配符前缀。"""
    seen: Set[str] = set()
    out: List[str] = []
    for raw in lines:
        s = raw.strip().lower()
        if not s or s.startswith("#"):
            continue
        s = s.replace("https://", "").replace("http://", "")
        s = s.split("/")[0].split(":")[0].lstrip("*.").rstrip(".")
        if s and "." in s and s not in seen:
            seen.add(s)
            out.append(s)
    return out

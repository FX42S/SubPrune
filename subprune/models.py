"""models.py - 贯穿五层流水线的数据结构定义"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import List, Optional


@dataclass
class DnsResult:
    """第一层 DNS 过滤产物"""
    name: str                          # 原始子域名
    ips: List[str] = field(default_factory=list)
    cnames: List[str] = field(default_factory=list)
    status: str = "ok"                 # ok / nxdomain / no_answer / timeout / error
    is_internal: bool = False          # 解析到内网段
    is_wildcard: bool = False          # 命中泛解析 IP 黑名单

    @property
    def alive(self) -> bool:
        return self.status == "ok" and bool(self.ips)


@dataclass
class ProbeResult:
    """第二层 HTTP 探活产物（单个存活 URL）"""
    url: str                           # 实际请求的 URL（含 scheme）
    host: str = ""
    final_url: str = ""                # 跟随跳转后的最终 URL
    status_code: int = 0
    title: str = ""
    content_length: int = 0            # 实际响应体字节数
    webserver: str = ""
    technologies: List[str] = field(default_factory=list)
    location: str = ""                 # 原始 Location 头
    response_time_ms: float = 0.0
    cdn: bool = False
    cdn_name: str = ""
    cert_sans: List[str] = field(default_factory=list)   # HTTPS 证书 SAN
    body_sha256: str = ""
    body_simhash: int = 0              # 64-bit simhash
    body_sample: str = ""              # 截断的正文文本样本（去标签，<=12KB）
    favicon_hash: Optional[int] = None
    robots_paths: List[str] = field(default_factory=list)  # robots.txt Disallow
    header_hints: List[str] = field(default_factory=list)  # 命中的可疑响应头
    error: str = ""                    # 连接失败原因

    @property
    def alive(self) -> bool:
        return self.status_code > 0 and not self.error


@dataclass
class Asset:
    """第三~五层合并后的资产记录，对应 ranked.csv 的一行"""
    url: str
    host: str
    final_url: str = ""
    status_code: int = 0
    title: str = ""
    technologies: str = ""             # 逗号拼接
    content_length: int = 0
    ip: str = ""                       # 分号拼接多 IP
    cdn: str = ""                      # CDN 厂商名或空
    webserver: str = ""
    response_time_ms: float = 0.0
    quick_hash: str = ""
    favicon_hash: str = ""
    score: float = 0.0
    priority: str = "low"              # discard / low / medium / high
    reasons: List[str] = field(default_factory=list)
    is_mirror: bool = False            # 镜像站（非簇代表）
    mirror_rep: str = ""               # 所属簇的代表 URL
    is_wildcard: bool = False
    is_honeypot: bool = False
    is_countermeasure: bool = False
    is_internal: bool = False
    cert_sans: str = ""

    def to_csv_row(self) -> dict:
        d = asdict(self)
        d["reasons"] = ",".join(self.reasons)
        return d


CSV_FIELDS = [
    "url", "status_code", "title", "technologies", "content_length",
    "ip", "cdn", "webserver", "response_time_ms", "final_url",
    "quick_hash", "favicon_hash", "score", "priority", "reasons",
    "is_mirror", "mirror_rep", "is_wildcard", "is_honeypot",
    "is_countermeasure", "is_internal", "cert_sans",
]

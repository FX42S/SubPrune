"""scoring.py - 第四层：资产评分层（需求 4.4）

评分模型说明（与需求文档 4.4.1 的对应关系）：
  文档给出"维度权重"与"加分规则"，但 4.4.2 的分级阈值（-2 / 2 / 5）
  只有在"各维度得分直接求和"时才成立（若严格乘权重，理论最高分
  ~2.3 分永远无法达到 high>5 的门槛）。因此实现采用：
      final_score = Σ 各维度得分 + 基础分(2)
  权重表用于解释各维度相对重要性（Title/技术栈 ±3 分 >> 状态码 ±2 分），
  与文档示例输出（score=8 -> high）完全一致。
"""
from __future__ import annotations

from typing import List, Tuple
from urllib.parse import urlsplit

from .config import RuleConfig
from .models import ProbeResult


def _match_any(text: str, keywords: List[str]) -> bool:
    text = text.lower()
    return any(k.lower() in text for k in keywords)


def score_asset(probe: ProbeResult, cfg: RuleConfig) -> Tuple[float, List[str]]:
    """计算单个资产的综合得分，返回 (final_score, reasons)。"""
    reasons: List[str] = []
    score = 0.0

    title = (probe.title or "").strip()
    title_l = title.lower()
    host = probe.host or urlsplit(probe.final_url or probe.url).hostname or ""
    first_label = host.split(".")[0].lower()
    path = urlsplit(probe.final_url or probe.url).path or "/"
    port = urlsplit(probe.final_url or probe.url).port

    # ---- 维度 1：Title 关键词（权重 25%，+3 / -2）
    if not title:
        score -= 2
        reasons.append("empty_title")
    elif _match_any(title_l, cfg.high_value_title):
        score += 3
        reasons.append("high_value_title")
    elif _match_any(title_l, cfg.low_value_title):
        score -= 2
        reasons.append("low_value_title")

    # ---- 维度 2：子域名/路径特征（权重 15%，+2 / -1）
    if first_label in {k.lower() for k in cfg.high_value_subdomain}:
        score += 2
        reasons.append("high_value_subdomain")
    elif _match_any(path, cfg.high_value_path):
        score += 2
        reasons.append("high_value_path")
    elif path in ("/", ""):
        score -= 1
        reasons.append("root_only")

    # ---- 维度 3：技术栈（权重 20%，+3 / -2）
    techs = probe.technologies or []
    if any(_match_any(t, cfg.high_value_tech) for t in techs):
        score += 3
        reasons.append("high_value_tech")
    elif any(_match_any(t, cfg.static_tech) for t in techs):
        score -= 2
        reasons.append("static_site")

    # ---- 维度 4：状态码（权重 10%，401 +2 / 403 +1 / 默认页 -1）
    if probe.status_code == 401:
        score += 2
        reasons.append("auth_required")
    elif probe.status_code == 403:
        # CDN/WAF 拦截页不加分
        if _match_any(title_l, cfg.cdn_block_title):
            score -= 1
            reasons.append("cdn_block_page")
        else:
            score += 1
            reasons.append("forbidden_interesting")
    elif probe.status_code == 407:
        score += 1
        reasons.append("proxy_auth")
    if probe.status_code == 200 and _match_any(title_l, cfg.low_value_title):
        score -= 1
        reasons.append("default_page")

    # ---- 维度 5：端口（权重 10%，非标准端口 +2 / 仅 CDN 转发 -1）
    if port and port in set(cfg.non_standard_ports):
        score += 2
        reasons.append("non_standard_port")
    elif probe.cdn:
        score -= 1
        reasons.append("cdn_node")

    # ---- 维度 6：证书 SAN（权重 10%，明确 SAN +2 / 泛证书 -1）
    sans = probe.cert_sans or []
    if sans:
        if host.lower() in {s.lower() for s in sans}:
            score += 2
            reasons.append("cert_san_match")
        else:
            wildcard_only = all(s.startswith("*.") for s in sans)
            if wildcard_only:
                score -= 1
                reasons.append("wildcard_cert")

    # ---- 维度 7：响应异常（权重 10%，蜜罐特征 -2）
    if probe.response_time_ms and probe.response_time_ms < cfg.honeypot_fast_ms \
            and probe.content_length > cfg.honeypot_rich_bytes:
        score -= 2
        reasons.append("fast_response_rich_content")

    final = score + cfg.score_base
    return round(final, 2), reasons


def priority_of(score: float, cfg: RuleConfig) -> str:
    """SCORE-002 四级划分。"""
    if score <= cfg.th_discard:
        return "discard"
    if score <= cfg.th_low:
        return "low"
    if score <= cfg.th_medium:
        return "medium"
    return "high"

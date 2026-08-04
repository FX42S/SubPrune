"""noise.py - 第五层：高级去噪层（需求 4.5）

  HONEYPOT-001  蜜罐被动特征检测（不做主动登录试探，见需求 8.2）
  COUNTER-001   蓝队反制页面识别（扫描器名 / 蜜罐字符串 / 模板复用）
"""
from __future__ import annotations

from typing import List, Tuple

from .config import RuleConfig
from .models import ProbeResult


def detect_noise(probe: ProbeResult, cfg: RuleConfig) -> Tuple[bool, bool, List[str]]:
    """返回 (is_honeypot, is_countermeasure, reasons)。"""
    reasons: List[str] = []
    body = (probe.body_sample or "").lower()
    is_honeypot = False
    is_counter = False

    # ---------------- 反制页面（COUNTER-001，直接丢弃） ----------------
    if any(name in body for name in cfg.scanner_names):
        is_counter = True
        reasons.append("scanner_name_in_body")
    if any(s in body for s in cfg.counter_strings):
        is_counter = True
        reasons.append("counter_string")
    if probe.header_hints:
        is_counter = True
        reasons.append("honeypot_header")

    # ---------------- 蜜罐被动特征（HONEYPOT-001） ----------------
    hits = 0
    # 1) 响应极快且内容丰富：正常业务有 DB 延迟，蜜罐常内存直出
    if probe.response_time_ms and probe.response_time_ms < cfg.honeypot_fast_ms \
            and probe.content_length > cfg.honeypot_rich_bytes:
        hits += 1
        reasons.append("fast_rich_response")

    # 2) 诱人路径密度：robots.txt 或页面中同时出现多个敏感路径
    hay = body + " " + " ".join(probe.robots_paths)
    path_hits = sum(1 for p in cfg.enticing_paths if p in hay)
    if path_hits >= cfg.honeypot_path_hits:
        hits += 1
        reasons.append(f"enticing_paths:{path_hits}")

    # 3) JS 埋点
    if any(hint in body for hint in cfg.tracking_js_hints):
        hits += 1
        reasons.append("tracking_js")

    if hits >= 2:
        is_honeypot = True

    return is_honeypot, is_counter, reasons


def apply_cluster_countermeasure(
    clusters: List[List[int]],
    items: List[ProbeResult],
    cfg: RuleConfig,
) -> List[int]:
    """模板复用反制识别：>=N 个域名返回完全相同的复杂 HTML。

    返回应标记为 countermeasure 的 items 索引列表。
    """
    flagged: List[int] = []
    for cl in clusters:
        if len(cl) < cfg.counter_cluster_min:
            continue
        avg_len = sum(items[i].content_length for i in cl) / len(cl)
        if avg_len >= cfg.honeypot_rich_bytes:
            flagged.extend(cl)
    return flagged

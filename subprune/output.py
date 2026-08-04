"""output.py - 输出层：ranked.csv / targets.txt / mirrors.json / wildcard_ips.txt 等

CSV 使用 utf-8-sig 编码，保证 Windows 下 Excel 直接打开不乱码。
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, Iterable, List

from .models import CSV_FIELDS, Asset


def write_ranked_csv(assets: List[Asset], path: Path) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for a in assets:
            row = a.to_csv_row()
            row["reasons"] = ",".join(a.reasons)
            writer.writerow(row)


def write_ranked_jsonl(assets: List[Asset], path: Path) -> None:
    with path.open("w", encoding="utf-8") as f:
        for a in assets:
            f.write(json.dumps(a.to_csv_row(), ensure_ascii=False) + "\n")


def write_targets(assets: List[Asset], path: Path) -> int:
    """high + medium、且非镜像成员/蜜罐/反制/泛解析的资产进入扫描清单。"""
    lines = [
        a.url for a in assets
        if a.priority in ("high", "medium")
        and not a.is_mirror and not a.is_honeypot
        and not a.is_countermeasure and not a.is_wildcard
    ]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return len(lines)


def write_mirrors(assets: List[Asset], path: Path) -> int:
    clusters: Dict[str, List[Asset]] = {}
    for a in assets:
        if a.mirror_rep:
            clusters.setdefault(a.mirror_rep, []).append(a)
    out = {"clusters": []}
    for rep_url, members in clusters.items():
        rep = next((m for m in members if m.url == rep_url), members[0])
        out["clusters"].append({
            "representative": rep_url,
            "members": sorted(m.url for m in members),
            "quick_hash": rep.quick_hash,
            "favicon_hash": rep.favicon_hash,
        })
    path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    return len(out["clusters"])


def write_lines(lines: Iterable[str], path: Path) -> int:
    data = sorted(set(lines))
    path.write_text("\n".join(data) + ("\n" if data else ""), encoding="utf-8")
    return len(data)


def write_summary(stats: Dict, path: Path) -> None:
    path.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")

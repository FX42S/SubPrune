"""cli.py - 主流程编排：五层流水线 + 命令行入口

跨平台处理：
  - Windows 下强制 SelectorEventLoop（Proactor 不支持 UDP，dnspython 需要）
  - 全部文件读写显式 utf-8；CSV 用 utf-8-sig 兼容 Excel
  - 控制台输出使用 ASCII 标记，避免老旧 Windows 终端编码问题
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import sys
import time
from pathlib import Path
from typing import Dict, List

from . import __version__
from .config import RuleConfig
from .dedup import cluster_mirrors, quick_hash
from .dns_filter import DnsFilter, dedupe_names
from .http_probe import HttpProber, cdn_from_cname
from .models import Asset, DnsResult, ProbeResult
from .noise import apply_cluster_countermeasure, detect_noise
from .output import (
    write_lines, write_mirrors, write_ranked_csv, write_ranked_jsonl,
    write_summary, write_targets,
)
from .scoring import priority_of, score_asset


def _log(msg: str) -> None:
    print(msg, flush=True)


# ---------------------------------------------------------------------------
# 主流水线
# ---------------------------------------------------------------------------
async def run_pipeline(args, cfg: RuleConfig) -> Dict:
    t_start = time.monotonic()
    outdir: Path = args.output_dir
    outdir.mkdir(parents=True, exist_ok=True)
    stats: Dict = {"version": __version__,
                   "params": {k: str(v) for k, v in vars(args).items()}}

    # ---------- 输入 ----------
    names = dedupe_names(Path(args.input).read_text(encoding="utf-8").splitlines())
    stats["input_total"] = len(names)
    _log(f"[*] 输入子域名（去重后）: {len(names)}")

    # ---------- 第一层：DNS 过滤 ----------
    t0 = time.monotonic()
    dns_filter = DnsFilter(
        concurrency=args.dns_concurrency,
        timeout=args.dns_timeout,
        nameservers=args.nameservers.split(",") if args.nameservers else None,
        cfg=cfg,
    )
    dns_results: List[DnsResult] = []
    batch = 5000
    for i in range(0, len(names), batch):
        dns_results.extend(await dns_filter.resolve_all(names[i:i + batch]))
        _log(f"[*] DNS 解析进度: {min(i + batch, len(names))}/{len(names)}")

    alive = [r for r in dns_results if r.alive and not r.is_internal]
    internal = [r for r in dns_results if r.is_internal]
    _log(f"[+] DNS 存活: {len(alive)}  内网资产: {len(internal)}  "
         f"({time.monotonic() - t0:.1f}s)")
    stats["dns_alive"] = len(alive)
    stats["dns_internal"] = len(internal)

    # ---------- 泛解析检测（DNS-002） ----------
    wildcard_ips: set = set()
    if not args.skip_wildcard and alive:
        t0 = time.monotonic()
        cfg.wildcard_samples = args.wildcard_samples
        wc_map = await dns_filter.detect_wildcards([r.name for r in alive])
        for ips in wc_map.values():
            wildcard_ips |= ips
        marked = DnsFilter.mark_wildcard(alive, wildcard_ips)
        _log(f"[+] 泛解析检测: {len(wc_map)} 个泛解析父域, "
             f"{len(wildcard_ips)} 个黑名单 IP, 命中 {marked} 个域名 "
             f"({time.monotonic() - t0:.1f}s)")
        stats["wildcard_bases"] = len(wc_map)
        stats["wildcard_marked"] = marked
    write_lines(wildcard_ips, outdir / "wildcard_ips.txt")
    write_lines((r.name for r in internal), outdir / "internal.txt")

    if args.dns_only:
        write_lines((r.name for r in alive), outdir / "subs_resolved.txt")
        stats["duration_sec"] = round(time.monotonic() - t_start, 1)
        write_summary(stats, outdir / "summary.json")
        return stats

    # ---------- 第二层：HTTP 探活 ----------
    t0 = time.monotonic()
    prober = HttpProber(
        concurrency=args.http_concurrency, timeout=args.timeout,
        proxy=args.proxy, cfg=cfg,
        fetch_robots=not args.no_robots, fetch_favicon=not args.no_favicon,
    )
    dns_map = {r.name: r for r in alive}
    probes = await prober.probe_all(
        dns_map, progress_cb=lambda d: _log(f"[*] HTTP 探活进度: {d}/{len(dns_map)}")
    )

    dns_by_name = {r.name: r for r in alive}
    for p in probes:
        d = dns_by_name.get(p.host)
        if d and not p.cdn:
            vendor = cdn_from_cname(d.cnames)
            if vendor:
                p.cdn, p.cdn_name = True, vendor

    keep = set(cfg.keep_status_codes)
    probes = [p for p in probes if p.status_code in keep]
    _log(f"[+] HTTP 存活（状态码过滤后）: {len(probes)}  ({time.monotonic() - t0:.1f}s)")
    stats["http_alive"] = len(probes)

    # ---------- 第三层：内容去重 ----------
    items = [{
        "host": p.host, "title": p.title,
        "content_length": p.content_length,
        "quick_hash": quick_hash(p.title, p.content_length),
        "simhash": p.body_simhash, "favicon_hash": p.favicon_hash,
    } for p in probes]
    clusters, rep_of = cluster_mirrors(items, cfg)
    n_mirror_members = sum(1 for i in rep_of if rep_of[i] != i)
    _log(f"[+] 镜像聚类: {len(clusters)} 个簇, {n_mirror_members} 个镜像成员")
    stats["mirror_clusters"] = len(clusters)
    stats["mirror_members"] = n_mirror_members

    # ---------- 第五层：高级去噪（先于评分，标记会参与评分覆盖） ----------
    noise_flags: List[Dict] = []
    for p in probes:
        hp, cm, rs = detect_noise(p, cfg)
        noise_flags.append({"honeypot": hp, "counter": cm, "reasons": rs})
    for idx in apply_cluster_countermeasure(clusters, probes, cfg):
        noise_flags[idx]["counter"] = True
        if "template_reuse" not in noise_flags[idx]["reasons"]:
            noise_flags[idx]["reasons"].append("template_reuse")
    stats["honeypots"] = sum(1 for f in noise_flags if f["honeypot"])
    stats["countermeasures"] = sum(1 for f in noise_flags if f["counter"])
    _log(f"[+] 疑似蜜罐: {stats['honeypots']}  反制页面: {stats['countermeasures']}")

    # ---------- 第四层：评分 ----------
    assets: List[Asset] = []
    for i, p in enumerate(probes):
        d = dns_by_name.get(p.host, DnsResult(name=p.host))
        score, reasons = score_asset(p, cfg)
        a = Asset(
            url=p.final_url or p.url, host=p.host,
            final_url=p.final_url, status_code=p.status_code, title=p.title,
            technologies=", ".join(p.technologies),
            content_length=p.content_length,
            ip=";".join(d.ips), cdn=p.cdn_name if p.cdn else "",
            webserver=p.webserver, response_time_ms=p.response_time_ms,
            quick_hash=items[i]["quick_hash"],
            favicon_hash=str(p.favicon_hash) if p.favicon_hash is not None else "",
            reasons=reasons, is_wildcard=d.is_wildcard,
            cert_sans=";".join(p.cert_sans),
        )
        # 去噪标记
        nf = noise_flags[i]
        a.is_honeypot = nf["honeypot"]
        a.is_countermeasure = nf["counter"]
        a.reasons.extend(nf["reasons"])
        # 镜像标记
        if i in rep_of and rep_of[i] != i:
            a.is_mirror = True
            a.mirror_rep = probes[rep_of[i]].final_url or probes[rep_of[i]].url
            a.reasons.append("mirror_member")
        elif i in rep_of:
            a.mirror_rep = a.url
            a.reasons.append("mirror_representative")
        # 泛解析惩罚（DNS-002 HTTP 二次确认：扣分而非直接丢弃）
        if a.is_wildcard:
            score -= 3
            a.reasons.append("wildcard_resolved")

        # ---- 优先级覆盖逻辑 ----
        a.score = score
        a.priority = priority_of(score, cfg)
        if a.is_countermeasure:
            a.priority = "discard"
        elif a.is_honeypot and cfg.drop_honeypot:
            a.priority = "discard"
        elif a.is_mirror and a.priority in ("high", "medium"):
            a.priority = "low"  # 镜像成员降级，簇代表保留原评级
        assets.append(a)

    # ---------- 输出 ----------
    assets.sort(key=lambda a: a.score, reverse=True)
    write_ranked_csv(assets, outdir / "ranked.csv")
    write_ranked_jsonl(assets, outdir / "ranked.jsonl")
    n_targets = write_targets(assets, outdir / "targets.txt")
    write_mirrors(assets, outdir / "mirrors.json")

    dist = {}
    for a in assets:
        dist[a.priority] = dist.get(a.priority, 0) + 1
    stats["priority_distribution"] = dist
    stats["targets"] = n_targets
    stats["duration_sec"] = round(time.monotonic() - t_start, 1)
    write_summary(stats, outdir / "summary.json")

    _log("=" * 56)
    _log(f"[+] 完成，耗时 {stats['duration_sec']}s  优先级分布: {dist}")
    _log(f"[+] 高价值目标清单: {outdir / 'targets.txt'} ({n_targets} 条)")
    _log(f"[+] 全量结果: {outdir / 'ranked.csv'}")
    return stats


# ---------------------------------------------------------------------------
# --from-probe：基于既有 ranked.csv 重新评分（调权重不用重新探活）
# ---------------------------------------------------------------------------
def rescore_from_csv(args, cfg: RuleConfig) -> None:
    outdir: Path = args.output_dir
    outdir.mkdir(parents=True, exist_ok=True)
    with Path(args.input).open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    assets: List[Asset] = []
    for row in rows:
        probe = ProbeResult(
            url=row.get("url", ""), host=row.get("url", "").split("/")[2].split(":")[0],
            final_url=row.get("final_url", "") or row.get("url", ""),
            status_code=int(row.get("status_code") or 0),
            title=row.get("title", ""),
            content_length=int(row.get("content_length") or 0),
            webserver=row.get("webserver", ""),
            technologies=[t for t in (row.get("technologies") or "").split(",") if t.strip()],
            response_time_ms=float(row.get("response_time_ms") or 0),
            cdn=bool(row.get("cdn")), cdn_name=row.get("cdn", ""),
            cert_sans=[s for s in (row.get("cert_sans") or "").split(";") if s],
        )
        score, reasons = score_asset(probe, cfg)
        a = Asset(
            url=row.get("url", ""), host=probe.host,
            final_url=probe.final_url, status_code=probe.status_code,
            title=probe.title, technologies=row.get("technologies", ""),
            content_length=probe.content_length, ip=row.get("ip", ""),
            cdn=row.get("cdn", ""), webserver=probe.webserver,
            response_time_ms=probe.response_time_ms,
            quick_hash=row.get("quick_hash", ""),
            favicon_hash=row.get("favicon_hash", ""),
            reasons=reasons,
            is_mirror=row.get("is_mirror") == "True",
            mirror_rep=row.get("mirror_rep", ""),
            is_wildcard=row.get("is_wildcard") == "True",
            is_honeypot=row.get("is_honeypot") == "True",
            is_countermeasure=row.get("is_countermeasure") == "True",
            is_internal=row.get("is_internal") == "True",
            cert_sans=row.get("cert_sans", ""),
        )
        if a.is_wildcard:
            score -= 3
            reasons.append("wildcard_resolved")
        a.score = score
        a.priority = priority_of(score, cfg)
        if a.is_countermeasure or (a.is_honeypot and cfg.drop_honeypot):
            a.priority = "discard"
        elif a.is_mirror and a.priority in ("high", "medium"):
            a.priority = "low"
        assets.append(a)

    assets.sort(key=lambda a: a.score, reverse=True)
    write_ranked_csv(assets, outdir / "ranked.csv")
    write_ranked_jsonl(assets, outdir / "ranked.jsonl")
    n_targets = write_targets(assets, outdir / "targets.txt")
    write_mirrors(assets, outdir / "mirrors.json")
    dist = {}
    for a in assets:
        dist[a.priority] = dist.get(a.priority, 0) + 1
    _log(f"[+] 重评分完成: {dist}  targets: {n_targets}")


# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="subprune",
        description="SubPrune - 子域名资产过滤与分级系统（红队信息收集去噪）作者: FX42S · 仅限授权测试使用",
    )
    p.add_argument("-i", "--input", help="子域名列表文件（每行一个），或 ranked.csv（配合 --from-probe）")
    p.add_argument("-o", "--output-dir", type=Path, default=Path("subprune_output"),
                   help="输出目录（默认 ./subprune_output）")
    p.add_argument("--dns-concurrency", type=int, default=200, help="DNS 并发（默认 200）")
    p.add_argument("--http-concurrency", type=int, default=100, help="HTTP 并发（默认 100）")
    p.add_argument("--dns-timeout", type=float, default=4.0, help="DNS 超时秒（默认 4）")
    p.add_argument("--timeout", type=float, default=8.0, help="HTTP 超时秒（默认 8）")
    p.add_argument("--nameservers", help="自定义 DNS 服务器，逗号分隔，如 223.5.5.5,8.8.8.8")
    p.add_argument("--proxy", help="HTTP 代理，如 http://127.0.0.1:8080")
    p.add_argument("--rules", help="自定义规则 JSON（覆盖默认评分/关键词库）")
    p.add_argument("--export-rules", metavar="PATH", help="导出默认规则 JSON 后退出")
    p.add_argument("--wildcard-samples", type=int, default=8, help="泛解析采样数 5~10（默认 8）")
    p.add_argument("--skip-wildcard", action="store_true", help="跳过泛解析检测")
    p.add_argument("--dns-only", action="store_true", help="只做 DNS 过滤层")
    p.add_argument("--no-robots", action="store_true", help="不抓取 robots.txt")
    p.add_argument("--no-favicon", action="store_true", help="不抓取 favicon")
    p.add_argument("--keep-honeypot", action="store_true", help="蜜罐仅标记不丢弃")
    p.add_argument("--from-probe", action="store_true",
                   help="输入为 ranked.csv：跳过硬探活，按当前规则重新评分")
    return p


def main(argv=None) -> int:
    # Windows: ProactorEventLoop 不支持 UDP，dnspython 需要 Selector 循环
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    args = build_parser().parse_args(argv)

    if args.export_rules:
        RuleConfig().dump(args.export_rules)
        _log(f"[+] 默认规则已导出: {args.export_rules}")
        return 0
    if not args.input:
        _log("[!] 缺少 -i/--input 参数，--help 查看用法")
        return 2

    cfg = RuleConfig.load(args.rules)
    if args.keep_honeypot:
        cfg.drop_honeypot = False

    if args.from_probe:
        rescore_from_csv(args, cfg)
        return 0
    asyncio.run(run_pipeline(args, cfg))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

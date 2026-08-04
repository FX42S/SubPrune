"""dedup.py - 第三层：内容去重层（需求 4.3）

三級去重：
  DEDUP-001  quick_hash = MD5(title + "_" + content_length)  -> 明显镜像
  DEDUP-002  simhash（纯 Python 实现，替代 ssdeep）+ 汉明距离 -> 近重复页面
  DEDUP-003  favicon mmh3 哈希 + 相似 title -> 同套系统部署

ssdeep 在 Windows 上安装困难，改用 64-bit simhash（5-gram shingle 特征，
汉明距离 <=5 约等于相似度 >=92%，满足 >=90% 的阈值要求），纯 Python 实现。
"""
from __future__ import annotations

import hashlib
import html as _html
import re
from difflib import SequenceMatcher
from typing import Dict, List, Optional, Tuple

_TAG_RE = re.compile(r"<[^>]+>")
_SCRIPT_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>", re.I | re.S)
_TOKEN_RE = re.compile(r"[0-9a-zA-Z一-鿿]+")
_WS_RE = re.compile(r"\s+")


def strip_html(text: str) -> str:
    """去 script/style/标签/实体，压平空白，得到正文文本。"""
    text = _SCRIPT_RE.sub(" ", text)
    text = _TAG_RE.sub(" ", text)
    text = _html.unescape(text)
    return _WS_RE.sub(" ", text).strip()


def tokenize(text: str) -> List[str]:
    return _TOKEN_RE.findall(text.lower())


def shingles(text: str, k: int = 5) -> List[str]:
    """k-gram 字符滑窗。相比整词分词，对镜像站常见的局部小改动
    （版权年份、域名占位符、随机 token）更鲁棒。"""
    t = "".join(text.lower().split())
    if not t:
        return []
    if len(t) <= k:
        return [t]
    return [t[i:i + k] for i in range(len(t) - k + 1)]


def simhash64(text: str) -> int:
    """64-bit simhash（shingle 特征）。空文本返回 0（不参与聚类判定）。"""
    tokens = shingles(text)
    if not tokens:
        return 0
    v = [0] * 64
    for tok in tokens:
        h = int.from_bytes(hashlib.md5(tok.encode("utf-8")).digest()[:8], "big")
        for i in range(64):
            v[i] += 1 if (h >> i) & 1 else -1
    out = 0
    for i in range(64):
        if v[i] > 0:
            out |= 1 << i
    return out


def hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


def quick_hash(title: str, content_length: int) -> str:
    """DEDUP-001 快速哈希。"""
    raw = f"{title.strip().lower()}_{content_length}"
    return hashlib.md5(raw.encode("utf-8")).hexdigest()[:12]


def title_similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()


# ---------------------------------------------------------------------------
class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def pick_representative(members: List[dict]) -> int:
    """簇代表选择：优先 www 前缀，其次最短域名，再次字典序。"""
    def key(idx: int):
        host = members[idx]["host"]
        return (0 if host.startswith("www.") else 1, len(host), host)

    return min(range(len(members)), key=key)


def cluster_mirrors(items: List[dict], cfg) -> Tuple[List[List[int]], Dict[int, int]]:
    """镜像聚类。

    items: [{"host","title","content_length","quick_hash","simhash","favicon_hash"}...]
    返回 (clusters: List[List[int]] 全局索引簇, rep_of: {全局索引: 簇代表全局索引})
    """
    n = len(items)
    uf = _UnionFind(n)

    # ---- 1. quick_hash 精确聚类（DEDUP-001）
    by_qh: Dict[str, List[int]] = {}
    for i, it in enumerate(items):
        if it.get("quick_hash"):
            by_qh.setdefault(it["quick_hash"], []).append(i)
    for group in by_qh.values():
        for j in group[1:]:
            uf.union(group[0], j)

    # ---- 2. simhash 近重复（DEDUP-002）：长度排序滑窗，O(n·w)
    order = sorted(
        (i for i in range(n) if items[i].get("simhash")),
        key=lambda i: items[i]["content_length"],
    )
    for pos, i in enumerate(order):
        li = items[i]["content_length"]
        for j in order[pos + 1:]:
            lj = items[j]["content_length"]
            if li and (lj - li) / max(li, 1) > cfg.len_similar_ratio:
                break  # 排序后长度差超限即可剪枝
            if uf.find(i) == uf.find(j):
                continue
            if title_similarity(items[i]["title"], items[j]["title"]) < cfg.title_similar_ratio:
                continue
            if hamming(items[i]["simhash"], items[j]["simhash"]) <= cfg.simhash_hamming_max:
                uf.union(i, j)

    # ---- 3. favicon 哈希关联（DEDUP-003）：相同 favicon + 相似 title
    by_fav: Dict[int, List[int]] = {}
    for i, it in enumerate(items):
        fh = it.get("favicon_hash")
        if fh is not None:
            by_fav.setdefault(fh, []).append(i)
    for group in by_fav.values():
        for j in group[1:]:
            if title_similarity(items[group[0]]["title"], items[j]["title"]) >= cfg.title_similar_ratio:
                uf.union(group[0], j)

    # ---- 汇总
    groups: Dict[int, List[int]] = {}
    for i in range(n):
        groups.setdefault(uf.find(i), []).append(i)
    clusters = [sorted(g) for g in groups.values() if len(g) >= 2]

    rep_of: Dict[int, int] = {}
    for cl in clusters:
        members = [items[i] for i in cl]
        rep_local = pick_representative(members)
        rep_global = cl[rep_local]
        for i in cl:
            rep_of[i] = rep_global
    return clusters, rep_of

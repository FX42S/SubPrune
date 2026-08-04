# SubPrune

> 子域名资产过滤与分级系统 —— 让海量子域名变成可直接扫描的高价值目标清单。

<img width="1271" height="1242" alt="Logo" src="https://github.com/user-attachments/assets/3de927d1-3a2f-4883-97a2-79c78d01ba4d" />


## 简介

SubPrune 是红队/渗透测试信息收集阶段的下游过滤层。它接收 `amass`、`subfinder`、`chaos` 等工具产出的大规模子域名列表，通过 **DNS 存活检测 → HTTP 探活 → 内容去重 → 资产评分 → 高级去噪** 的五层流水线，自动剔除噪声、识别镜像站、标记蜜罐与反制页面，最终输出按价值分级的目标清单。

**核心目标**：把 10 万条子域名变成 500 条 `targets.txt`，直接喂给 `nuclei` / `xray`。

## 核心特性

| 能力 | 说明 |
|---|---|
| **DNS 层** | 异步存活检测、泛解析采样识别、内网/黑洞 IP 过滤 |
| **HTTP 层** | 异步探活、技术栈指纹（~50 条规则）、CDN/WAF 三通道识别、证书 SAN / robots.txt / favicon 顺带采集 |
| **去重层** | 快速哈希 + 64-bit simhash（替代 ssdeep）+ favicon mmh3 三级去重，并查集聚类镜像站 |
| **评分层** | 七维度评分模型（Title / 子域 / 技术栈 / 状态码 / 端口 / 证书 / 响应异常），四级分级：`discard / low / medium / high` |
| **去噪层** | 蜜罐被动特征检测（响应速度+诱人路径密度+JS 埋点）、反制页面与模板复用识别 |
| **跨平台** | 纯 Python 实现，零外部二进制依赖，`pip install` 即装即用 |

## 快速开始

```bash
# 安装
git clone https://github.com/FX42S/SubPrune.git
cd SubPrune
pip install -r requirements.txt

# 准备子域名列表
cat subs.txt
# admin.target.com
# api.target.com
# www.target.com

# 一键跑全链路
python -m subprune -i subs.txt -o result

# 接入扫描器
nuclei -l result/targets.txt
```

## 输出产物

```
result/
├── ranked.csv          # 全量分级结果（按得分降序，Excel 直开）
├── targets.txt         # high + medium 目标清单，直接喂 nuclei/xray
├── ranked.jsonl        # 程序友好格式
├── mirrors.json        # 镜像站聚类
├── wildcard_ips.txt    # 泛解析 IP 黑名单
├── internal.txt        # 内网资产
└── summary.json        # 漏斗统计 + 耗时
```

## 自定义评分规则

```bash
# 导出默认规则
python -m subprune --export-rules my_rules.json

# 编辑后重评分（无需重新探活）
python -m subprune -i result/ranked.csv -o result_v2 --from-probe --rules my_rules.json
```

## 技术栈

- **Python 3.9+** / `asyncio`
- **DNS**: `dnspython`（纯 Python，异步解析）
- **HTTP**: `aiohttp`（全平台官方轮子）
- **哈希**: 自研 64-bit simhash（5-gram shingle，汉明距离 ≤5 ≈ 相似度 ≥92%）
- **可选**: `mmh3`（favicon 哈希）、`cryptography`（证书 SAN 解析）

## 性能参考

| 规模 | 估算耗时 | 内存 |
|---|---|---|
| 10,000 域名 | ~3–4 分钟 | ~400 MB |
| 100,000 域名 | ~20–30 分钟 | ~1–2 GB |

> 支持 `--dns-concurrency` / `--http-concurrency` 弹性调节，Linux 下建议 `ulimit -n 65535`。





使用文档
https://github.com/FX42S/SubPrune/blob/master/%E4%BD%BF%E7%94%A8%E6%96%87%E6%A1%A3.md

说明文档
https://github.com/FX42S/SubPrune/blob/master/%E6%8A%80%E6%9C%AF%E6%96%87%E6%A1%A3.md


## 免责声明

**本工具仅用于获得书面授权的渗透测试目标。** 禁止对非授权资产使用。使用者须自行承担因违规使用产生的全部法律责任。

---

> 作者：FX42S · 版本：v1.0.0

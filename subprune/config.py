"""config.py - 评分规则、关键词库、阈值等全部可调参数

所有规则集中在 RuleConfig 中，可通过 --rules 传入自定义 JSON 覆盖任意字段，
实现需求文档 2.3 节"支持自定义评分规则、插件化指纹库"的可扩展性要求。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import List, Tuple


# ---------------------------------------------------------------------------
# 关键词库（默认值，附录 9.1 ~ 9.4 的落地）
# ---------------------------------------------------------------------------

HIGH_VALUE_TITLE = [
    "admin", "login", "api", "vpn", "mail", "oa", "manage", "console",
    "dashboard", "sso", "cas", "saml", "idp", "portal", "workspace",
    "jenkins", "gitlab", "nexus", "harbor", "rancher", "kibana", "grafana",
    "prometheus", "elasticsearch", "swagger", "api-docs", "graphql",
    "websocket", "phpmyadmin", "webmail", "zabbix", "ansible", "堡垒机",
    "管理", "后台", "登录", "运维",
]

LOW_VALUE_TITLE = [
    "welcome to nginx", "404 not found", "iis", "bad gateway",
    "service unavailable", "forbidden", "access denied",
    "index of /", "directory listing", "default web site",
    "apache2 ubuntu default", "test page", "502 bad gateway",
    "nginx welcome", "welcome to centos", "welcome to tengine",
]

# 高价值子域名首段（url 维度）
HIGH_VALUE_SUBDOMAIN = [
    "admin", "api", "vpn", "mail", "oa", "manage", "console", "dashboard",
    "sso", "cas", "idp", "portal", "jenkins", "gitlab", "git", "nexus",
    "harbor", "rancher", "kibana", "grafana", "prometheus", "es",
    "elasticsearch", "swagger", "graphql", "ws", "websocket", "dev",
    "test", "staging", "beta", "uat", "pre", "backup", "bak", "old",
    "db", "redis", "mysql", "jira", "wiki", "confluence", "ldap",
    "zabbix", "cicd", "ci", "cd", "docker", "k8s", "registry",
]

# 高价值路径片段
HIGH_VALUE_PATH = [
    "/api/", "/admin", "/login", "/manage", "/ws/", "/graphql",
    "/swagger", "/v1/", "/v2/", "/actuator", "/console", "/.git",
    "/druid", "/env", "/metrics",
]

# 高价值技术栈（命中 +3）
HIGH_VALUE_TECH = [
    "spring", "django", "thinkphp", "weblogic", "shiro", "fastjson",
    "struts", "joomla", "drupal", "wordpress", "laravel", "ruby on rails",
    "express", "flask", "asp.net", "iis 6.0", "iis 7.0", "iis 8.0",
    "jenkins", "gitlab", "harbor", "nexus", "grafana", "kibana",
    "swagger", "dubbo", "tomcat", "websphere", "jboss", "resin",
    "php", "vue", "react",  # 现代框架说明是动态业务，轻微加分逻辑见 scoring
]

# 纯静态/低价值技术栈（命中 -2）
STATIC_TECH = ["jekyll", "hexo", "gatsby", "hugo", "github pages", "staticfile"]

# CDN / WAF 服务商标识（响应头 / Server / CNAME 匹配）
CDN_SIGNATURES = [
    ("cloudflare", "Cloudflare"),
    ("aliyun", "AliyunCDN"),
    ("alicdn", "AliyunCDN"),
    ("tencent", "Tencent Cloud CDN"),
    ("qcloud", "Tencent Cloud CDN"),
    ("wangsu", "Wangsu"),
    ("chinanetcenter", "ChinaNetCenter"),
    ("fastly", "Fastly"),
    ("akamai", "Akamai"),
    ("cloudfront", "AWS CloudFront"),
    ("awselb", "AWS ELB"),
    ("azure", "Azure CDN"),
    ("keycdn", "KeyCDN"),
    ("stackpath", "StackPath"),
    ("sucuri", "Sucuri"),
    ("imperva", "Imperva"),
    ("incapsula", "Imperva"),
    ("baiduyun", "Baidu Yun"),
    ("cdn", "GenericCDN"),
]

# 明显是 CDN/WAF 拦截页/默认页的 title
CDN_BLOCK_TITLE = [
    "attention required! | cloudflare", "access denied", "403 forbidden",
    "request blocked", "web application firewall", "not acceptable",
    "the requested url was rejected", "blocked by", "ray id",
]

# 蜜罐诱人路径（HONEYPOT-001）
ENTICING_PATHS = [
    "/admin", "/phpmyadmin", "/.git", "/config", "/.env", "/.svn",
    "/backup", "/db", "/database", "/shell", "/webshell", "/upload",
    "/wp-admin", "/manager/html", "/actuator/env", "/druid/index.html",
]

# 页面中疑似蜜罐埋点脚本
TRACKING_JS_HINTS = ["honey.js", "track.js", "honeypot", "beacon.js", "collect.gif"]

# 反制页面特征：出现扫描器名称（COUNTER-001）
SCANNER_NAMES = [
    "nuclei", "sqlmap", "acunetix", "awvs", "nikto", "nessus",
    "openvas", "masscan", "zgrab", "appscan", "burp suite", "xray",
]

# 反制/蜜罐明确字符串
COUNTER_STRINGS = [
    "<!-- honeypot triggered -->", "x-honeypot", "honeypot-trigger",
    "you have been logged", "attacker detected", "此页面为蜜罐",
    "deception", "threat captured",
]

# 保留的状态码（HTTP-001）
KEEP_STATUS_CODES = {200, 201, 301, 302, 307, 308, 401, 403, 407, 500, 502}

# 非标准高价值端口
NON_STANDARD_PORTS = {8080, 8443, 9000, 3000, 8000, 7001, 9090, 8888, 5601, 10000}

# 特殊丢弃 IP
DISCARD_IPS = {"127.0.0.1", "0.0.0.0", "::1"}

# 内网网段（RFC1918 + 链路本地 + CGNAT 等）
INTERNAL_CIDRS = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8",
    "::1/128", "fc00::/7", "fe80::/10",
]


# ---------------------------------------------------------------------------
# 技术栈指纹库（轻量自研，替代 wappalyzer 的常用子集）
# 规则格式: (技术名, 匹配位置, 正则/子串, 是否正则)
#   位置: server / powered / cookie / header:<name> / body / title
# ---------------------------------------------------------------------------
TechSig = Tuple[str, str, str, bool]

TECH_SIGNATURES: List[TechSig] = [
    ("Tomcat", "server", r"apache-coyote|tomcat", True),
    ("nginx", "server", r"nginx|tengine|openresty", True),
    ("Apache", "server", r"apache", True),
    ("IIS", "server", r"microsoft-iis/(\d+)", True),
    ("Cloudflare", "server", r"cloudflare", True),
    ("OpenResty", "server", r"openresty", True),
    ("ASP.NET", "powered", r"asp\.net", True),
    ("PHP", "powered", r"php/?\d*", True),
    ("Express", "powered", r"express", True),
    ("ASP.NET", "header:x-aspnet-version", r".+", True),
    ("Spring Boot", "body", r"whitelabel error page|spring boot", True),
    ("Spring", "cookie", r"jsessionid", True),
    ("Shiro", "cookie", r"rememberme=deleteme", True),
    ("Django", "cookie", r"csrftoken|django_language", True),
    ("Flask", "cookie", r"^session=", True),
    ("Laravel", "cookie", r"laravel_session|xsrf-token", True),
    ("ThinkPHP", "body", r"thinkphp|topthink", True),
    ("Fastjson", "body", r"fastjson", True),
    ("Struts", "body", r"struts2?|org\.apache\.struts", True),
    ("WordPress", "body", r"wp-content|wp-includes|wordpress", True),
    ("Joomla", "body", r"joomla!|/media/jui/|content=\"joomla", True),
    ("Drupal", "body", r"drupal\.settings|/sites/default/files|content=\"drupal", True),
    ("Jenkins", "body", r"jenkins|hudson", True),
    ("Jenkins", "header:x-jenkins", r".+", True),
    ("GitLab", "body", r"gitlab", True),
    ("Grafana", "body", r"grafana", True),
    ("Kibana", "body", r"kibana|kbn-", True),
    ("Prometheus", "body", r"prometheus", True),
    ("Harbor", "body", r"harbor", True),
    ("Nexus", "body", r"nexus (repository|sonatype)|sonatype work", True),
    ("Swagger", "body", r"swagger-ui|swagger ui", True),
    ("Weblogic", "body", r"weblogic", True),
    ("Weblogic", "header:weblogic", r".+", True),
    ("Elasticsearch", "body", r"\"cluster_name\".*\"tagline\"", True),
    ("GraphQL", "body", r"graphql|__schema", True),
    ("Vue", "body", r"vue\.js|vue\.min\.js|__vue__|data-v-", True),
    ("React", "body", r"react\.js|react-dom|data-reactroot", True),
    ("jQuery", "body", r"jquery[-.]?\d*\.?min\.js", True),
    ("Bootstrap", "body", r"bootstrap(\.min)?\.(css|js)", True),
    ("Jekyll", "body", r"jekyll", True),
    ("Hexo", "body", r"hexo", True),
    ("Gatsby", "body", r"gatsby", True),
    ("Zabbix", "body", r"zabbix", True),
    ("RabbitMQ", "body", r"rabbitmq", True),
]


@dataclass
class RuleConfig:
    """全部可调规则的集合，可通过 JSON 文件整体覆盖。"""

    high_value_title: List[str] = field(default_factory=lambda: list(HIGH_VALUE_TITLE))
    low_value_title: List[str] = field(default_factory=lambda: list(LOW_VALUE_TITLE))
    high_value_subdomain: List[str] = field(default_factory=lambda: list(HIGH_VALUE_SUBDOMAIN))
    high_value_path: List[str] = field(default_factory=lambda: list(HIGH_VALUE_PATH))
    high_value_tech: List[str] = field(default_factory=lambda: list(HIGH_VALUE_TECH))
    static_tech: List[str] = field(default_factory=lambda: list(STATIC_TECH))
    cdn_block_title: List[str] = field(default_factory=lambda: list(CDN_BLOCK_TITLE))
    enticing_paths: List[str] = field(default_factory=lambda: list(ENTICING_PATHS))
    tracking_js_hints: List[str] = field(default_factory=lambda: list(TRACKING_JS_HINTS))
    scanner_names: List[str] = field(default_factory=lambda: list(SCANNER_NAMES))
    counter_strings: List[str] = field(default_factory=lambda: list(COUNTER_STRINGS))
    keep_status_codes: List[int] = field(default_factory=lambda: sorted(KEEP_STATUS_CODES))
    non_standard_ports: List[int] = field(default_factory=lambda: sorted(NON_STANDARD_PORTS))

    # 泛解析检测参数（DNS-002）
    wildcard_samples: int = 8              # 每个父域随机子域名采样数（5~10）
    wildcard_ratio: float = 0.8            # 同 IP 占比判定阈值
    wildcard_jitter: Tuple[float, float] = (0.2, 0.8)  # 采样间隔随机延迟（秒）

    # 去重参数（DEDUP-002/003）
    simhash_hamming_max: int = 5           # 64-bit simhash 汉明距离阈值（<=5 视为同稿）
    len_similar_ratio: float = 0.10        # content_length 差异 <10% 才做模糊比对
    title_similar_ratio: float = 0.80      # title 相似度 >80% 才做模糊比对

    # 蜜罐检测参数（HONEYPOT-001）
    honeypot_fast_ms: int = 50             # 响应 <50ms 且内容丰富 -> 可疑
    honeypot_rich_bytes: int = 3000        # "内容丰富" 的字节阈值
    honeypot_path_hits: int = 3            # 诱人路径命中数阈值
    counter_cluster_min: int = 5           # 同一复杂模板复用 >=N 个域名 -> 反制嫌疑

    # 评分基础分
    score_base: float = 2.0

    # 分级阈值（SCORE-002）
    th_discard: float = -2.0
    th_low: float = 2.0
    th_medium: float = 5.0

    # 是否丢弃可疑蜜罐（False 则仅标记不丢弃，供人工复核）
    drop_honeypot: bool = True

    @classmethod
    def load(cls, path: str | Path | None) -> "RuleConfig":
        cfg = cls()
        if not path:
            return cfg
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for k, v in data.items():
            if not hasattr(cfg, k):
                raise ValueError(f"未知规则字段: {k}")
            setattr(cfg, k, v)
        return cfg

    def dump(self, path: str | Path) -> None:
        Path(path).write_text(
            json.dumps(asdict(self), ensure_ascii=False, indent=2), encoding="utf-8"
        )

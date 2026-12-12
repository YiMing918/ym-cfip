#!/usr/bin/env python3
"""YM 优选 IP 站 · 数据聚合脚本

定时（GitHub Actions 每 2 小时）抓取公开优选源，去重、统一为
「IP:端口#地区 [类型]」格式，生成 data/*.txt + data/meta.json，
另给非 CF 段 IP 生成 data/geo.json（注册地补标，见文末 GEO 段）。
只做聚合与格式整理：IP 条目只做格式/合法段校验 + 去重，不做连通
探测、不测速、不测活；域名池另做 DNS 解析筛选（能解析才留）。
延迟/速度口径见各源标注，是否可用以访客本地检测为准。
"""
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeoutError
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
DATA.mkdir(exist_ok=True)
CST = timezone(timedelta(hours=8))
UA = {"User-Agent": "Mozilla/5.0 (ym-cfip aggregator)"}

IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
NATIVE_RE = re.compile(rf"^({IPV4}):(\d+)#([A-Z]{{2}})\s*(?:\[(.*)\])?\s*$")
LOOSE_RE = re.compile(rf"^({IPV4}):(\d+)")
COLO_RE = re.compile(r"\b([A-Z]{3})\b")
CARRIER_RE = re.compile(r"(移动|电信|联通|广电)")

COLO2CC = {
    "HKG": "HK", "NRT": "JP", "HND": "JP", "KIX": "JP", "ICN": "KR",
    "TPE": "TW", "SIN": "SG", "KUL": "MY", "BKK": "TH", "HAN": "VN",
    "SGN": "VN", "CGK": "ID", "MNL": "PH", "BOM": "IN", "DEL": "IN",
    "LAX": "US", "SJC": "US", "SFO": "US", "SEA": "US", "ORD": "US",
    "DFW": "US", "DAL": "US", "IAD": "US", "EWR": "US", "JFK": "US",
    "MIA": "US", "ATL": "US", "DEN": "US", "PHX": "US", "PDX": "US",
    "SLC": "US", "LAS": "US", "LHR": "GB", "FRA": "DE", "CDG": "FR",
    "AMS": "NL", "SYD": "AU", "MEL": "AU", "GRU": "BR", "YYZ": "CA",
    "YVR": "CA",
}

SOURCES_NATIVE = [
    {
        "key": "best", "name": "实测源 · 高速优选",
        "urls": ["https://ips.gaoji.uk/best_ips.txt",
                 "https://raw.githubusercontent.com/svip-s/cloudflare_ip/refs/heads/main/best_ips.txt"],
        "note": "svip-s/cloudflare_ip，单地区运营商网络实测，源站整点更新",
    },
    {
        "key": "full", "name": "实测源 · 全部可用",
        "urls": ["https://ips.gaoji.uk/full_ips.txt",
                 "https://raw.githubusercontent.com/svip-s/cloudflare_ip/refs/heads/main/full_ips.txt"],
        "note": "同上，全量可用池",
    },
]
SOURCES_LOOSE = [
    {"name": "微测优选", "tag": "微测优选", "api": "wetest",
     "url": "https://bestcf.tools12345.com/wetest/ipv4.txt",
     "urls": ["https://bestcf.tools12345.com/wetest/ipv4.txt",
              "https://bestcf.pages.dev/wetest/ipv4.txt",
              "https://raw.githubusercontent.com/gshtwy/CF-DNS-Clone/refs/heads/main/wetest-cloudflare-v4.txt"]},
    {"name": "CFYes 优选", "tag": "CFYes", "api": "hostmonit",
     "url": "https://bestcf.tools12345.com/cfyes/ipv4.txt"},
    {"name": "麒麟优选", "tag": "麒麟优选",
     "url": "https://bestcf.tools12345.com/uouin/all.txt"},
    {"name": "CM 优选", "tag": "CM优选",
     "url": "https://bestcf.tools12345.com/cmliu/all.txt"},
    {"name": "CM 优选 2", "tag": "CM优选",
     "url": "https://bestcf.tools12345.com/cmliu2/all.txt"},
    {"name": "辣椒优选", "tag": "辣椒优选",
     "url": "https://bestcf.tools12345.com/lajiao/all.txt"},
    {"name": "洛璃优选", "tag": "洛璃优选",
     "url": "https://bestcf.tools12345.com/luoli/all.txt"},
    {"name": "Mia 优选", "tag": "Mia优选",
     "url": "https://bestcf.tools12345.com/xinyitang3/ipv4.txt"},
    {"name": "天诚优选", "tag": "天诚优选",
     "url": "https://bestcf.tools12345.com/tiancheng/all.txt"},
    {"name": "天诚优选 2", "tag": "天诚优选",
     "url": "https://bestcf.tools12345.com/tiancheng2/all.txt"},
    {"name": "vvHan 优选", "tag": "vvHan", "api": "vvhan",
     "url": "https://bestcf.tools12345.com/vvhan/ipv4.txt"},
    {"name": "NiREvil 优选", "tag": "NiREvil",
     "url": "https://bestcf.tools12345.com/nirevil/ipv4.txt"},
    {"name": "S5 公益", "tag": "S5公益",
     "url": "https://bestcf.pages.dev/s5gy/all.txt"},
    {"name": "Joname 优选", "tag": "Joname",
     "url": "https://raw.githubusercontent.com/joname1/BestCFip/refs/heads/main/ipv4.txt"},
    {"name": "辣子鸡优选", "tag": "辣子鸡",
     "url": "https://bestcf.pages.dev/lzj/all.txt"},
    {"name": "Kristi 优选", "tag": "Kristi",
     "url": "https://bestcf.pages.dev/kristi/all.txt"},
    {"name": "MJZ 优选", "tag": "MJZ",
     "url": "https://cf.junzhen.qzz.io/best_ips.txt"},
    {"name": "love-ztm 优选", "tag": "love-ztm",
     "url": "https://raw.githubusercontent.com/love-ztm/cfip/refs/heads/main/best_ips.txt"},
    {"name": "yuanxiawan 优选", "tag": "yuanxiawan",
     "url": "https://raw.githubusercontent.com/yuanxiawan/cfipv4db/refs/heads/main/cfip.txt"},
    {"name": "ahang39 优选", "tag": "ahang39",
     "url": "https://raw.githubusercontent.com/ahang39/router/refs/heads/main/all.txt"},
    {"name": "Lancelot 扫描", "tag": "Lancelot",
     "url": "https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top100.txt"},
    {"name": "luckyops 测速", "tag": "luckyops",
     "url": "https://raw.githubusercontent.com/luckyops/cf-pool/main/add.txt"},
]

CC_WHITELIST = set("""CN HK TW JP KR SG US GB DE FR NL CA AU IN ID TH VN PH MY AE AR OM KW QA SA EG ZA NG KE BR MX CL PE CO NZ CH SE NO DK FI PL ES IT PT IE BE AT CZ GR TR IL RU UA KZ UZ TM KH LA MM BD PK LK NP PA CR DO GT HN SV NI PR GU VI AS MP UM AL AD AG AO AI AQ AT AW AX AZ BA BB BF BG BH BI BJ BL BM BN BO BQ BS BT BV BW BY BZ CC CD CG CI CK CM CV CW CX CY DJ DM DZ EC EE ER ET FJ FK FM FO GA GD GE GF GH GI GL GM GN GP GQ GS GT GW GY HM HR HT HU IM IO IQ IS JE JM JO KG KI KM KN KP KY LB LC LI LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MN MO MQ MR MT MU MV MW MZ NA NC NE NF NU PF PG PM PN PS PW PY RE RO RS RW SB SC SD SH SI SJ SK SL SM SN SO SR SS ST SX SY SZ TC TD TF TG TJ TK TL TO TT TZ UG UY VC VG VU WF WS YE YT ZM ZW""".split())
# CF 在源文本里是 Cloudflare 的缩写（如 CFnat），不是中非共和国，必须排除
CC_WHITELIST.add("AM")  # 亚美尼亚：CB/CM 源有真实条目，此前被白名单误丢
CC_WHITELIST.discard("CF")

# 中文国名 → 地区代码（源只写国名、不写代码时的兜底识别）
CN_NAME2CC = {"日本": "JP", "美国": "US", "新加坡": "SG", "香港": "HK", "台湾": "TW",
              "韩国": "KR", "英国": "GB", "德国": "DE", "法国": "FR", "加拿大": "CA",
              "澳大利亚": "AU", "荷兰": "NL", "印度": "IN", "越南": "VN", "泰国": "TH",
              "马来西亚": "MY", "菲律宾": "PH", "印度尼西亚": "ID", "印尼": "ID",
              "俄罗斯": "RU", "巴西": "BR", "土耳其": "TR", "土库曼斯坦": "TM",
              "哈萨克斯坦": "KZ", "乌克兰": "UA", "西班牙": "ES", "意大利": "IT",
              "瑞士": "CH", "瑞典": "SE", "挪威": "NO", "波兰": "PL", "中国": "CN"}
ZW_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
PRIVATE_RE = re.compile(r"^(127\.|0\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")

def valid_ipv4(ip):
    parts = ip.split(".")
    if not (len(parts) == 4 and all(
            p.isascii() and p.isdigit() and len(p) <= 3 and 0 <= int(p) <= 255
            for p in parts)):
        return False
    # 只收全球单播：原先的 PRIVATE_RE 只覆盖环回/内网几段，链路本地
    # 169.254/10、运营商级 NAT 100.64/10、组播 224/4、保留 240/4、
    # 基准测试 198.18/15 与文档示例段 192.0.2/24 等特殊段都会漏网，
    # 与「非法段一律拦截」的口径不符，现用 ipaddress 统一判定
    # （is_global 在 3.12 里对组播仍返回 True，故再单独排除组播）。
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


def valid_port(port):
    return (port.isascii() and port.isdigit() and len(port) <= 5
            and 0 < int(port) <= 65535)


def _v6_ok(ip):
    """IPv6 地址校验：合法且为全球单播（排环回/链路本地/私有/保留段）。"""
    import ipaddress
    try:
        addr = ipaddress.IPv6Address(ip)
        # 与 valid_ipv4 同口径：is_global 在 Python ≤3.12 对组播段 ff00::/8
        # 仍返回 True，必须单独排除，否则组播地址会混进 IPv6 池
        return addr.is_global and not addr.is_multicast
    except Exception:  # noqa: BLE001
        return False


# 抓取上限（C-18）：旧版 resp.read() 无大小上限、单步 timeout 只管「多久
# 没动静」——超大响应能把内存/带宽吃满，慢速滴水（一直有数据、永不读完）
# 能把一轮聚合拖死。现流式分块读：累计超 MAX_FETCH_BYTES 放弃该源、
# 每源总时长（一个源的全部备用地址合计）超 FETCH_DEADLINE_SEC 放弃，
# 都走原有的「该源失败 → 下一备用地址 / 上轮兜底」路径，函数签名不变。
MAX_FETCH_BYTES = 16 * 1024 * 1024
FETCH_DEADLINE_SEC = 60


class _FetchTooBig(Exception):
    pass


class _FetchTooSlow(Exception):
    pass


def _read_limited(resp, deadline):
    """分块读响应体：超大小上限或超总截止时间即抛错放弃（滴水也算总时长）。

    必须用 read1（至多一次底层接收就返回）：普通 read(n) 会在内部一直
    等到攒满 n 字节或读完为止，滴水源每隔一会儿来一字节就能把一次
    read 拖到天荒地老，总截止时间根本没机会检查。
    """
    read_chunk = getattr(resp, "read1", None) or resp.read
    chunks, total = [], 0
    while True:
        if time.monotonic() > deadline:
            raise _FetchTooSlow("total time budget exceeded")
        chunk = read_chunk(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_FETCH_BYTES:
            raise _FetchTooBig(f"body exceeds {MAX_FETCH_BYTES} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _mask_url(url):
    """日志打码：URL 里的 key/api_key/token 参数值一律抹掉再打印。

    微测原头 API 的 key 走 ?key=… 查询串（见 api_wetest），fetch_json
    失败时旧版直接 print 完整 url，key 就这么进了 Actions 日志。
    key 本身已改走环境变量（见下方原头 API 通道一节），这里继续堵日志泄露。
    """
    return re.sub(r"([?&](?:key|api_key|token)=)[^&#]+", r"\1***",
                  str(url), flags=re.I)


def fetch(urls):
    if isinstance(urls, str):
        urls = [urls]
    deadline = time.monotonic() + FETCH_DEADLINE_SEC
    for url in urls:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            print(f"[warn] fetch skipped {_mask_url(url)}: source time budget exhausted", file=sys.stderr)
            break
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=min(25, remaining)) as resp:
                return _read_limited(resp, deadline).decode("utf-8", "replace"), url
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] fetch failed {_mask_url(url)}: {exc}", file=sys.stderr)
    return None, urls[0]


def with_twin(url):
    """BestCF 镜像双主机互为备用：主地址挂了自动换备用域名拉同一份文件。"""
    urls = [url]
    if "bestcf.tools12345.com" in url:
        urls.append(url.replace("bestcf.tools12345.com", "bestcf.pages.dev"))
    return urls


# ---------- 原头 API 通道（2026-11-08 深挖定位） ----------
# 微测 / vvHan / CFYes(HostMonit) 三家已用源的上游原站接口：数据与转载同源，
# 只作转载通道失效时的互备（解析口径单独适配），不另立源名、不重复计数。
# 微测与 HostMonit 两家的 key 改从环境变量读（2026-11-19）：微测读 WEICE_KEY、
# HostMonit 读 HOSTMONIT_KEY，由 update.yml 从仓库 Secrets 注入。没配或为空
# 时对应原头通道直接跳过（各打一条不带 key 的日志），转载 txt 通道与上轮
# 兜底照常走，整轮聚合不受影响。key 不再写进代码——这两个值本是站方公开
# 分发的免费码，改走环境变量是防以后换成自有 key 时顺手把明文带出去。
WETEST_API_KEY = os.environ.get("WEICE_KEY", "").strip()
HOSTMONIT_KEY = os.environ.get("HOSTMONIT_KEY", "").strip()
CARRIER_BY_LINE = {"CM": "移动", "CU": "联通", "CT": "电信",
                   "CMCC": "移动", "CUCC": "联通", "CTCC": "电信"}


def fetch_json(url, payload=None):
    try:
        headers = dict(UA)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, headers=headers, data=data)
        deadline = time.monotonic() + FETCH_DEADLINE_SEC
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(_read_limited(resp, deadline).decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] api failed {_mask_url(url)}: {exc}", file=sys.stderr)
    return None


def _sw_entry(ip, tag, carrier, ms=None):
    lab = f"{tag}·{carrier}"
    if isinstance(ms, (int, float)) and ms:
        lab += f" {ms}ms"
    return f"{ip}:443#SW [{lab}]"


def api_vvhan(tag):
    """vvHan 原头（作者主站 api.4ce.cn）：只有运营商、无地区，全进三网专区。"""
    obj = fetch_json("https://api.4ce.cn/api/bestCFIP")
    items = ((obj or {}).get("data") or {}).get("items") if obj else None
    if not items:
        return None
    sw = []
    for it in items:
        if not isinstance(it, dict):
            continue
        line = str(it.get("line", "")).upper()
        if line in ("ALL", "IPV6"):
            continue
        carrier = CARRIER_BY_LINE.get(line)
        ip = str(it.get("ip", ""))
        if carrier and valid_ipv4(ip) and not PRIVATE_RE.match(ip):
            sw.append(_sw_entry(ip, tag, carrier, it.get("latency")))
    return ([], sw, len(items)) if sw else None


def api_hostmonit(tag):
    """CFYes 原头 HostMonit：key 从环境变量 HOSTMONIT_KEY 读，没配就跳过本通道。"""
    if not HOSTMONIT_KEY:
        print("[info] hostmonit api skipped: HOSTMONIT_KEY not set",
              file=sys.stderr)
        return None
    obj = fetch_json("https://api.hostmonit.com/get_optimization_ip",
                     {"key": HOSTMONIT_KEY})
    info = (obj or {}).get("info") if obj else None
    if not info:
        return None
    sw = []
    for it in info:
        if not isinstance(it, dict):
            continue
        carrier = CARRIER_BY_LINE.get(str(it.get("line", "")).upper())
        ip = str(it.get("ip", ""))
        if carrier and valid_ipv4(ip) and not PRIVATE_RE.match(ip):
            sw.append(_sw_entry(ip, tag, carrier, it.get("latency")))
    return ([], sw, len(info)) if sw else None


def api_wetest(tag):
    """微测官方 API：带机房码（可还原地区）+ 运营商，无端口按其官方口径补 443。

    key 从环境变量 WEICE_KEY 读，没配就跳过本通道（回落 txt 通道/上轮兜底）。
    """
    if not WETEST_API_KEY:
        print("[info] wetest api skipped: WEICE_KEY not set", file=sys.stderr)
        return None
    obj = fetch_json("https://www.wetest.vip/api/cf2dns/get_cloudflare_ip"
                     f"?key={WETEST_API_KEY}&type=v4")
    info = (obj or {}).get("info") if obj and obj.get("status") else None
    if not info:
        return None
    out, sw, n = [], [], 0
    for arr in info.values():
        for it in arr or []:
            if not isinstance(it, dict):
                continue
            ip = str(it.get("ip", ""))
            if not valid_ipv4(ip) or PRIVATE_RE.match(ip):
                continue
            n += 1
            # line_name 是上游自由文本：剥掉一切能破坏条目格式的字符再用，
            # 防止注入换行/方括号伪造条目（其余 API 的运营商走白名单，此处补齐）
            carrier = re.sub(r"[\[\]#\s]", "", str(it.get("line_name") or ""))[:12]
            if not carrier:
                carrier = CARRIER_BY_LINE.get(str(it.get("line", "")).upper(), "")
            cc = COLO2CC.get(str(it.get("colo", "")).upper())
            if cc:
                lab = tag + (f"·{carrier}" if carrier else "")
                out.append(f"{ip}:443#{cc} [{lab}]")
            elif carrier:
                sw.append(_sw_entry(ip, tag, carrier, it.get("rtt_avg")))
    return (out, sw, n) if (out or sw) else None


def api_vvhan_v6(tag):
    import ipaddress
    obj = fetch_json("https://api.4ce.cn/api/bestCFIP")
    items = ((obj or {}).get("data") or {}).get("items") if obj else None
    if not items:
        return None
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        if str(it.get("line", "")).upper() != "IPV6":
            continue
        ip = str(it.get("ip", "")).lower()
        if not _v6_ok(ip):
            continue
        out.append(f"[{ip}]:443 [{tag}]")
    return (out, len(items)) if out else None


def api_wetest_v6(tag):
    import ipaddress
    if not WETEST_API_KEY:
        print("[info] wetest6 api skipped: WEICE_KEY not set", file=sys.stderr)
        return None
    obj = fetch_json("https://www.wetest.vip/api/cf2dns/get_cloudflare_ip"
                     f"?key={WETEST_API_KEY}&type=v6")
    info = (obj or {}).get("info") if obj and obj.get("status") else None
    if not info:
        return None
    out, n = [], 0
    for arr in info.values():
        for it in arr or []:
            if not isinstance(it, dict):
                continue
            ip = str(it.get("ip", "")).lower()
            if not _v6_ok(ip):
                continue
            n += 1
            out.append(f"[{ip}]:443 [{tag}]")
    return (out, n) if out else None


API_HANDLERS = {"vvhan": api_vvhan, "hostmonit": api_hostmonit, "wetest": api_wetest}
API_V6_HANDLERS = {"vvhan6": api_vvhan_v6, "wetest6": api_wetest_v6}
API_DISPLAY_URL = {
    "vvhan": "https://api.4ce.cn/api/bestCFIP",
    "hostmonit": "https://api.hostmonit.com/get_optimization_ip",
    "wetest": "https://www.wetest.vip/api/cf2dns/get_cloudflare_ip?type=v4",
    "vvhan6": "https://api.4ce.cn/api/bestCFIP",
    "wetest6": "https://www.wetest.vip/page/cloudflare/address_v6.html",
}


# 标签清洗（C-43）：与 save.js 的 LABEL_RE 同口径——标签里不许有 < > [ ]
# 与控制字符、限长 60。聚合产物最终会被页面拼进 HTML、也会被 /save 按
# LABEL_RE 复验，源站标签不清洗等于把任意文本带进本站口径。
_LABEL_BAD_RE = re.compile(r"[<>\[\]\x00-\x1f\x7f]")


def clean_label(label):
    return _LABEL_BAD_RE.sub("", str(label or "")).strip()[:60]


def parse_native(text):
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        m = NATIVE_RE.match(line)
        if m and valid_ipv4(m.group(1)) and valid_port(m.group(2)) and not PRIVATE_RE.match(m.group(1)):
            label = m.group(4)
            if label is None:
                out.append(line)
                continue
            cleaned = clean_label(label)
            if cleaned == label:
                out.append(line)
            elif cleaned:
                out.append(f"{m.group(1)}:{m.group(2)}#{m.group(3)} [{cleaned}]")
            else:
                out.append(f"{m.group(1)}:{m.group(2)}#{m.group(3)}")
    return out


def extract_cc(tail, tag=""):
    """从源行的尾巴里按段找地区：国名旁的 CC > 3 字母机房码 > 独立 CC 词。"""
    for seg in tail.split("|"):
        seg = seg.strip()
        if not seg:
            continue
        # 辣子鸡源的节点代号 LA 指洛杉矶（Los Angeles），不是老挝：
        # 该源用城市代号命名节点（LA / SJC 等），其 LA 条目实为美国节点
        if tag and "辣子鸡" in tag and re.search(r"(?<![A-Z])LA(?![A-Z])", seg):
            return "US"
        # 运营商代号（移动CM / 电信CT / 联通CU）不是地区码：CM 在白名单里
        # 是喀麦隆，先把「运营商汉字 + 代号」里的代号摘掉，避免误判地区
        seg = re.sub(r"(移动|联通|电信|广电)\s*(CMCC|CUCC|CTCC|CM|CU|CT)\b",
                     r"\1", seg)
        for name, code in sorted(CN_NAME2CC.items(), key=lambda kv: -len(kv[0])):
            if name in seg:
                # 「中国移动/中国电信/中国联通」是运营商线路标注、不是地区：
                # 这类段的地区应由同段的机房码 / CC 决定，不能见「中国」就判 CN
                if name == "中国" and re.search(
                        r"中国\s*(移动|电信|联通|广电)", seg):
                    continue
                return code
        m = re.search(r"[一-鿿]\s*([A-Z]{2})\b", seg)
        if m and m.group(1) in CC_WHITELIST:
            return m.group(1)
        for colo in COLO_RE.findall(seg):
            if colo in COLO2CC:
                return COLO2CC[colo]
        for tok in re.findall(r"\b([A-Z]{2})\b", seg):
            if tok in CC_WHITELIST:
                return tok
    return None


def parse_loose(text, tag):
    # skipped 拆两类计数：bad = 非法/内网/端口坏的行，noreg = 合法但无地区
    # 标注的行——混在一起报表分不清是源质量差还是标注口径问题
    out, sw, skipped_bad, skipped_noreg = [], [], 0, 0
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        m = LOOSE_RE.match(line)
        if not m:
            continue
        ip, port = m.group(1), m.group(2)
        if PRIVATE_RE.match(ip) or not valid_ipv4(ip) or not valid_port(port):
            skipped_bad += 1
            continue
        tail = line[m.end():]
        cc = extract_cc(tail, tag)
        carrier = CARRIER_RE.search(tail)
        # 源行自带的延迟 / 速度标注：地区分支与三网分支同等保留（此前地区
        # 分支丢弃，导致全国补充池条目永远没有 ms，延迟阈值筛选对它们失效）
        ms = re.search(r"([\d.]+)\s*ms", tail, re.I)
        mb = re.search(r"([\d.]+)\s*(?:mb/s|Mbps)", tail, re.I)
        met = (f" {ms.group(1)}ms" if ms else "") + \
              (f" {mb.group(1)}Mbps" if mb else "")
        if not cc:
            # 破例：无地区、但带运营商实测的条目收进「三网专区」（代号 SW）
            if carrier:
                label = tag + f"·{carrier.group(1)}" + met
                sw.append(f"{ip}:{port}#SW [{label}]")
            else:
                skipped_noreg += 1
            continue
        label = tag + (f"·{carrier.group(1)}" if carrier else "") + met
        out.append(f"{ip}:{port}#{cc} [{label}]")
    return out, sw, skipped_bad, skipped_noreg


def _classify(ip, port, ctx, tag, out, sw):
    """按上下文（地区码 / 运营商）把一条 IP:端口 放进地区池或三网专区。
    测速数字只取本行内的，避免多记录挤页时串到下一条。"""
    cc = extract_cc(ctx, tag)
    carrier = CARRIER_RE.search(ctx)
    first_line = ctx.split("\n", 1)[0]
    ms = re.search(r"([\d.]+)\s*ms", first_line, re.I)
    mb = re.search(r"([\d.]+)\s*(?:mb/s|Mbps)", first_line, re.I)
    met = (f" {ms.group(1)}ms" if ms else "") + (f" {mb.group(1)}Mbps" if mb else "")
    if cc:
        label = tag + (f"·{carrier.group(1)}" if carrier else "") + met
        out.append(f"{ip}:{port}#{cc} [{label}]")
    elif carrier:
        sw.append(f"{ip}:{port}#SW [{tag}·{carrier.group(1)}{met}]")


IPPORT_SCAN_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})")
BAREIP_SCAN_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})(?![:.\d])")
PORT_LABEL_RE = re.compile(r"(?:port|端口)[\"']?\s*[:=]\s*(\d{2,5})", re.I)


def parse_salvage(text, tag):
    """兼容扫描：源站改了版式（CSV / JSON / 表格 / 其他文本布局）时的兜底解析。
    先扫 IP:端口 一体写法；再扫裸 IP（端口从 port 字段 / 紧随数字推断，
    都没有则默认 443）。标注上下文一律取「该 IP 之后 200 字符」——
    记录字段通常写在 IP 后面，向后取窗可避免多记录挤一行时串到上一条。"""
    out, sw, seen = [], [], set()
    flat = text.replace("\r\n", "\n")
    starts, pos = [], 0
    for ln in flat.split("\n"):
        starts.append(pos)
        pos += len(ln) + 1
    lines = flat.split("\n")
    # 全部记录起点（任一 IP 出现处）先索引：标注窗在下一条记录开始前截断，
    # 否则 200 字符窗会跨行吃到下一条记录的地区/运营商，把地区串给上一条
    import bisect as _bisect
    all_starts = sorted(
        starts[i] + m.start()
        for i, ln in enumerate(lines)
        for rx in (IPPORT_SCAN_RE, BAREIP_SCAN_RE)
        for m in rx.finditer(ln))

    def _win(p):
        end = p + 200
        j = _bisect.bisect_right(all_starts, p)
        if j < len(all_starts):
            end = min(end, all_starts[j])
        return flat[p:end]

    for i, ln in enumerate(lines):
        base = starts[i]
        for m in IPPORT_SCAN_RE.finditer(ln):
            ip, port = m.group(1), int(m.group(2))
            if PRIVATE_RE.match(ip) or not valid_ipv4(ip) or not (0 < port <= 65535):
                continue
            if (ip, port) in seen:
                continue
            seen.add((ip, port))
            _classify(ip, port, _win(base + m.start()), tag, out, sw)
        for m in BAREIP_SCAN_RE.finditer(ln):
            ip = m.group(1)
            if PRIVATE_RE.match(ip) or not valid_ipv4(ip):
                continue
            after = _win(base + m.start())
            pm = PORT_LABEL_RE.search(after)
            if pm:
                port = int(pm.group(1))
            else:
                # 裸 IP 后第一个数字未必是端口：紧跟 ms/Mbps 的是延迟/速度，
                # 跳过这类数字继续找，都没有才默认 443
                port = 443
                rest = ln[m.end():]
                for nm in re.finditer(r"[,\s](\d{2,5})(?=[,\s]|$)", rest):
                    tail = rest[nm.end():nm.end() + 8].lstrip().lower()
                    if tail.startswith(("ms", "mbps", "mb/s")):
                        continue
                    port = int(nm.group(1))
                    break
            if not (0 < port <= 65535) or (ip, port) in seen:
                continue
            seen.add((ip, port))
            _classify(ip, port, after, tag, out, sw)
    return out, sw


def parse_uri_list(text, tag):
    """分享链接格式（vmess / vless / trojan）兜底：取 host:port 与备注解析。"""
    import base64 as _b64
    import json as _json
    out, sw = [], []
    for raw in text.splitlines():
        line = raw.strip()
        host = port = remark = None
        try:
            if line.startswith("vmess://"):
                obj = _json.loads(_b64.b64decode(line[8:] + "==").decode("utf-8", "replace"))
                host, port, remark = obj.get("add"), obj.get("port"), obj.get("ps", "")
            elif line.startswith(("vless://", "trojan://")):
                rest = line.split("://", 1)[1]
                remark = rest.rsplit("#", 1)[1] if "#" in rest else ""
                hp = rest.split("@", 1)[-1].split("?")[0].split("#")[0]
                host, _, port = hp.rpartition(":")
        except Exception:  # noqa: BLE001
            continue
        if host and port and re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", str(host)):
            try:
                port_i = int(str(port))
            except (TypeError, ValueError):
                continue
            if PRIVATE_RE.match(str(host)) or not valid_ipv4(str(host)) or not (0 < port_i <= 65535):
                continue
            _classify(str(host), port_i, str(remark), tag, out, sw)
    return out, sw


def parse_loose_any(text, tag):
    """格式自适应：标准 → Base64 解码 → 分享链接 → 兼容扫描，首个有产出的胜出。
    返回 (地区条目, 专区条目, 跳过数, 适配方式)。源站改格式时自动跟上，备注里标明。"""
    import base64 as _b64
    # skipped 以 (非法行, 无地区行) 元组透传，报表分别计数
    lines, sw, bad, noreg = parse_loose(text, tag)
    if lines or sw:
        return lines, sw, (bad, noreg), "标准"
    compact = re.sub(r"\s+", "", text)
    if len(compact) > 40 and re.fullmatch(r"[A-Za-z0-9+/=]+", compact):
        try:
            decoded = _b64.b64decode(compact + "==", validate=False).decode("utf-8", "replace")
            lines, sw, bad, noreg = parse_loose(decoded, tag)
            if not lines and not sw:
                lines, sw = parse_uri_list(decoded, tag)
            if lines or sw:
                return lines, sw, (bad, noreg), "Base64 解码"
        except Exception:  # noqa: BLE001
            pass
    lines, sw = parse_uri_list(text, tag)
    if lines or sw:
        return lines, sw, (0, 0), "分享链接解析"
    lines, sw = parse_salvage(text, tag)
    if lines or sw:
        return lines, sw, (0, 0), "兼容扫描"
    return [], [], (bad, noreg), "标准"


def number_lines(lines):
    """导出编号：在 #地区 后、方括号前加同地区序号（#JP1、#JP2…）；无地区标注的统一 #IPv6 编号。"""
    cnt, out = {}, []
    for ln in lines:
        m = re.match(r"^(\S+?)#([A-Z]{2})\s*(\[.*)?$", ln)
        if m:
            cc = m.group(2)
            cnt[cc] = cnt.get(cc, 0) + 1
            ln = f"{m.group(1)}#{cc}{cnt[cc]}" + (f" {m.group(3)}" if m.group(3) else "")
        else:
            m6 = re.match(r"^(\S+?)\s*(\[.*)?$", ln)
            if m6:
                cnt["IPv6"] = cnt.get("IPv6", 0) + 1
                ln = f"{m6.group(1)}#IPv6{cnt['IPv6']}" + (f" {m6.group(2)}" if m6.group(2) else "")
        out.append(ln)
    return out


V6KEY_RE = re.compile(r"^(\[[0-9a-fA-F:]+\]:\d+)")


def dedupe(lines):
    seen, out = set(), []
    for line in lines:
        m = LOOSE_RE.match(line)
        if m:
            key = m.group(0)
        else:
            # IPv6 条目是 [地址]:端口 形式，LOOSE_RE 只认 IPv4——此前 v6 行
            # 整行作键，同一地址换个标签就算新条目（实测 108 条仅 88 个地址）
            m6 = V6KEY_RE.match(line)
            key = m6.group(1) if m6 else line
        if key not in seen:
            seen.add(key)
            out.append(line)
    return out

# ---------- 抗故障：上轮基线兜底 + 总池跌幅保护 ----------
# 聚合开始前先把仓库现有产物（上一轮已发布数据）读作基线：某源本轮抓取
# 失败/为空时用基线里该源的条目兜底，避免单源故障把整段数据冲掉。
# 归属口径：原生源（best/full）整文件即该源产物；松散源 / IPv6 源按条目
# 方括号内的来源标签归属（extra/sw/all6）；域名源按标签末尾的短名归属。
# 注意：同标签多源（如 CM优选 / 天诚优选 各有两路上游）共用一份基线，
# 只有一路失败时会把同标签条目一并恢复，去重后不产生重复条目；
# 若某源条目与更靠前的源完全重叠，其标签在已发布文件里无迹可循，
# 该源无基线可兜（跌幅保护仍会兜住总量）。

def _strip_number(line):
    """去掉已发布文件里的导出编号，还原为聚合内部的未编号条目。"""
    line = re.sub(r"#IPv6\d+(?=\s|$)", "", line)
    return re.sub(r"#([A-Z]{2})\d+(?=\s|$)", r"#\1", line)


def _read_pub_lines(name):
    fp = DATA / name
    if not fp.exists():
        return []
    try:
        return [ln.strip() for ln in
                fp.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except Exception:  # noqa: BLE001 — 基线读失败不得拖垮聚合
        return []


def _tag_of(line):
    """取条目末尾方括号标注的首段作为来源标签。"""
    m = re.search(r"\[([^\[\]]*)\]\s*$", line)
    if not m:
        return ""
    return re.split(r"[·\s]", m.group(1).strip())[0]


def load_baseline():
    """读取上一轮已发布产物作为兜底基线；首次运行（无产物）时全为空。"""
    base = {"best": [], "full": [], "extra_by_tag": {}, "sw_by_tag": {},
            "v6_by_tag": {}, "domains_by_short": {}, "relay_by_tag": {},
            "warp": [],
            "prev_total": 0, "prev_v6": 0, "prev_domains": 0,
            "prev_relay": 0}
    for key in ("best", "full"):
        base[key] = [_strip_number(ln) for ln in _read_pub_lines(f"{key}.txt")]
    for fname, slot in (("extra.txt", "extra_by_tag"), ("sw.txt", "sw_by_tag")):
        for ln in _read_pub_lines(fname):
            base[slot].setdefault(_tag_of(ln), []).append(_strip_number(ln))
    all6_lines = _read_pub_lines("all6.txt")
    for ln in all6_lines:
        base["v6_by_tag"].setdefault(_tag_of(ln), []).append(_strip_number(ln))
    dom_lines = _read_pub_lines("domains.txt")
    for ln in dom_lines:
        dom, _, lab = ln.partition("#")
        short = lab.rsplit("·", 1)[-1].strip() if "·" in lab else ""
        base["domains_by_short"].setdefault(short, []).append(
            (dom.strip(), lab.strip()))
    # 中转池按标签归属（与 extra/sw 同口径）；WARP 池行不编号、整文件沿用
    relay_lines = _read_pub_lines("relay.txt")
    for ln in relay_lines:
        base["relay_by_tag"].setdefault(_tag_of(ln), []).append(
            _strip_number(ln))
    base["warp"] = [_strip_number(ln) for ln in _read_pub_lines("warp.txt")]
    prev_meta = None
    meta_file = DATA / "meta.json"
    if meta_file.exists():
        try:
            prev_meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            prev_meta = None

    def _prev(field, fallback):
        v = prev_meta.get(field) if isinstance(prev_meta, dict) else None
        return v if isinstance(v, int) and v > 0 else fallback

    base["prev_total"] = _prev("total", len(_read_pub_lines("all.txt")))
    base["prev_v6"] = _prev("v6_total", len(all6_lines))
    base["prev_domains"] = _prev("domains_total", len(dom_lines))
    base["prev_relay"] = _prev("relay_total", len(relay_lines))
    # 跨轮状态（总池保护连续触发计数 + 各源连续兜底计数）：meta.json 在
    # 保护冻结轮不会重写，状态必须单独落盘，否则冻结轮读到的永远是旧计数
    state = {"guard_streak": 0, "fb": {}}
    try:
        raw = json.loads((DATA / "agg_state.json").read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            if isinstance(raw.get("guard_streak"), int):
                state["guard_streak"] = raw["guard_streak"]
            if isinstance(raw.get("fb"), dict):
                state["fb"] = {str(k): int(v) for k, v in raw["fb"].items()
                                if isinstance(v, int) and v > 0}
    except Exception:  # noqa: BLE001 — 状态读失败按零计数继续，不拖垮聚合
        pass
    base["state"] = state
    return base


# 单源连续用上轮数据兜底的上限（轮）：2 小时一轮，6 轮 ≈ 半天——超过说明
# 上游已长期死亡，继续沿用只会把陈旧数据当新鲜数据发出去
FALLBACK_MAX = 6


def _save_agg_state(guard_streak, fb_map):
    try:
        (DATA / "agg_state.json").write_text(json.dumps(
            {"guard_streak": int(guard_streak or 0),
             "fb": {k: int(v) for k, v in (fb_map or {}).items() if v}},
            ensure_ascii=False), encoding="utf-8")
    except Exception:  # noqa: BLE001 — 状态写失败不拖垮聚合（下轮按旧状态继续）
        pass


def _loose_fallback(base, tag):
    lines = list(base["extra_by_tag"].get(tag, []))
    sw = list(base["sw_by_tag"].get(tag, []))
    return (lines, sw) if (lines or sw) else None


POOL_FLOOR = 5  # 总池绝对地板：本轮总数低于此数永不发布（见 main 守卫）


def _pool_drops(base, total, v6_total, domains_total, relay_total=0):
    """返回跌幅超 20% 的池子 [(名称, 上轮, 本轮)]；上轮为 0 时不判定。"""
    drops = []
    for name, prev, new in (("总池", base["prev_total"], total),
                            ("IPv6 池", base["prev_v6"], v6_total),
                            ("域名池", base["prev_domains"], domains_total),
                            ("中转池", base.get("prev_relay", 0), relay_total)):
        if prev > 0 and new < prev * 0.8:
            drops.append((name, prev, new))
    return drops


def alert_pool_drop(drops):
    """总池保护告警：GitHub 注解 + Step Summary + stderr，不让工作流失败。"""
    detail = "；".join(
        f"{name} {prev} → {new}（跌幅 {(1 - new / prev) * 100:.1f}%）"
        for name, prev, new in drops)
    print(f"::warning::聚合总池保护触发：{detail}，已保留上轮产物、本轮不覆盖发布")
    print(f"[warn] pool drop guard: {detail}", file=sys.stderr)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            with open(summary, "a", encoding="utf-8") as fh:
                fh.write("## ⚠️ 聚合总池保护触发\n\n"
                         f"{detail}。跌幅超过 20%，已保留上一轮产物、"
                         "本轮不覆盖发布；请排查上游源站。\n")
        except Exception:  # noqa: BLE001 — 摘要写失败不影响主流程
            pass


V6_SOURCES = [
    {"name": "CFYes IPv6", "tag": "CFYes",
     "url": "https://bestcf.tools12345.com/cfyes/ipv6.txt"},
    {"name": "vvHan IPv6", "tag": "vvHan", "api": "vvhan6",
     "url": "https://bestcf.tools12345.com/vvhan/ipv6.txt"},
    {"name": "微测 IPv6", "tag": "微测", "api": "wetest6", "api_only": True,
     "url": "https://www.wetest.vip/page/cloudflare/address_v6.html"},
    {"name": "NiREvil IPv6", "tag": "NiREvil",
     "url": "https://bestcf.tools12345.com/nirevil/ipv6.txt"},
    {"name": "Joname IPv6", "tag": "Joname",
     "url": "https://raw.githubusercontent.com/joname1/BestCFip/refs/heads/main/ipv6.txt"},
    {"name": "MingYu IPv6", "tag": "MingYu",
     "url": "https://raw.githubusercontent.com/ymyuuu/IPDB/refs/heads/main/BestCF/bestcfv6.txt"},
]
V6_RE = re.compile(r"\[([0-9a-fA-F:]+)\]:(\d+)")
DOMAIN_SOURCES = [
    {"name": "优选域名（svip-s）", "short": "svip-s", "fmt": "hash",
     "url": "https://raw.githubusercontent.com/svip-s/cloudflare_ip/refs/heads/main/domain.txt"},
    {"name": "优选域名（BestCF 全量）", "short": "BestCF", "fmt": "bestcf",
     "url": "https://bestcf.tools12345.com/domain/all.txt"},
    {"name": "优选域名（BestCF 亚洲）", "short": "BestCF亚洲", "fmt": "bestcf",
     "url": "https://bestcf.tools12345.com/domain/Domain-Asia.txt"},
    {"name": "优选域名（cf-nodes）", "short": "cf-nodes", "fmt": "hash",
     "url": "https://raw.githubusercontent.com/wukan1986/cf-nodes/main/best_domains.txt"},
    {"name": "优选域名（cmliu 官方）", "short": "cmliu", "fmt": "bare",
     "default_label": "CF 官方域名",
     "url": "https://raw.githubusercontent.com/cmliu/CF-Pages-BestCF/main/cf_domains.txt"},
    {"name": "优选域名（BestCF 高访问量）", "short": "BestCF高访问量", "fmt": "bare",
     "default_label": "高访问量域名",
     "url": "https://bestcf.tools12345.com/domain/Domain-TOP.txt"},
    {"name": "优选域名（甬哥）", "short": "甬哥", "fmt": "bestcf",
     "url": "https://bestcf.pages.dev/domain/ygkkk/all.txt"},
    {"name": "优选域名（秋名山）", "short": "秋名山", "fmt": "bestcf",
     "url": "https://bestcf.pages.dev/domain/qms/all.txt"},
    {"name": "优选域名（Senflare）", "short": "Senflare域名", "fmt": "bestcf",
     "url": "https://bestcf.pages.dev/domain/senflare/all.txt"},
    {"name": "优选域名（IRCF）", "short": "IRCF域名", "fmt": "bestcf",
     "url": "https://bestcf.pages.dev/domain/ircf/all.txt"},
]
# 各源站自身的更新节奏（页面「数据来源」与 README 展示，本站抓取节奏另见工作流）
CADENCE = {
    "实测源 · 高速优选": "整点更新", "实测源 · 全部可用": "整点更新",
    "美日精选（静态整理）": "静态整理 · 不更新",
    "微测优选": "半小时更新", "CFYes 优选": "半小时更新", "麒麟优选": "约 10 分钟",
    "CM 优选": "半小时更新", "CM 优选 2": "半小时更新", "辣椒优选": "半小时更新",
    "洛璃优选": "半小时更新", "Mia 优选": "半小时更新", "天诚优选": "一天三次",
    "天诚优选 2": "一天三次", "vvHan 优选": "半小时更新", "NiREvil 优选": "每日更新",
    "CFYes IPv6": "半小时更新", "vvHan IPv6": "半小时更新", "NiREvil IPv6": "每日更新",
    "微测 IPv6": "半小时更新",
    "优选域名（svip-s）": "整点更新", "优选域名（BestCF 全量）": "不定期 · 随源站",
    "优选域名（BestCF 亚洲）": "不定期 · 随源站",
    "优选域名（cf-nodes）": "不定期 · 仓库维护",
    "优选域名（cmliu 官方）": "不定期 · 投稿合并",
    "优选域名（BestCF 高访问量）": "不定期 · 随源站",
    "S5 公益": "一天三次", "Joname 优选": "约 4 小时更新", "辣子鸡优选": "不定期 · 随源站",
    "Kristi 优选": "不定期 · 随源站", "MJZ 优选": "不定期 · 随源站",
    "love-ztm 优选": "不定期 · 随源站", "yuanxiawan 优选": "每日更新",
    "Joname IPv6": "约 4 小时更新", "ahang39 优选": "不定期 · 随源站",
    "优选域名（甬哥）": "不定期 · 随源站", "优选域名（秋名山）": "不定期 · 随源站",
    "优选域名（Senflare）": "不定期 · 随源站", "优选域名（IRCF）": "不定期 · 随源站",
    "Lancelot 扫描": "约 6 小时更新", "luckyops 测速": "每日更新",
    "MingYu IPv6": "每小时更新",
    "中转IP · CM打包": "每日 08:00", "中转IP · IPDB优选": "每小时",
    "中转IP · 天诚实测": "每日 5 次",
    "中转IP · NiREvil每日池": "每日更新", "中转IP · 万物社区": "约每日更新",
    "中转IP · CB验证": "约每日更新", "中转IP · 千启聚合": "随源站",
    "中转IP · RX扫描": "每周更新",
    "中转IP · LeilaoMi": "约每日更新",
    "中转IP · Emilia验证": "每 6 小时", "中转IP · Farel扫描": "每 12 小时",
    "中转IP · 美国家宽": "每 4 小时", "中转IP · Wwuyi": "约每日更新",
    "中转IP · IPDB全量": "每小时",
    "WARP优选（BestCF）": "不定期 · 随源站",
}
# ---------- 中转IP池（v1.36 新增） ----------
# 与官方池完全分开的一类：条目是第三方中转/反代服务器（阿里云 / AWS /
# DigitalOcean 等 VPS），IP 不在 Cloudflare 官方段内，靠它们把流量转进
# CF。官方池的源全是 CF 段扫描，这类整类此前不在覆盖内。四个来源的
# 行格式各不相同，解析函数按 kind 分派（见 parse_relay_* 一组）；
# 共同口径：只收非 CF 官方段（_is_cf_ip 为真的一律剔除，官方段归官方
# 池）、合法全球单播、地区以来源标注为准（本站不实测中转落地）。
RELAY_SOURCES = [
    {"name": "中转IP · CM打包", "tag": "CM中转", "kind": "zipcm",
     "url": "https://zip.cm.edu.kg/all.txt"},
    {"name": "中转IP · IPDB优选", "tag": "IPDB中转", "kind": "ipdb",
     "url": "https://ipdb.api.030101.xyz/?type=bestproxy&country=true"},
    # Xiaobei09/proxyip 2026-12-11 前后被 GitHub 官方停用（disabled，
    # violation of terms），兜底 6 轮用满后于 2026-12-12 停用本源。
    # 万一只是临时停用、申诉恢复：把下面三行取消注释即加回（解析器
    # parse_relay_xiaobei 与端口白名单都保留未删），无需改其他代码。
    # {"name": "中转验证池 · Xiaobei09", "tag": "小贝验证", "kind": "xiaobei",
    #  "url": "https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.txt"},
    {"name": "中转IP · 天诚实测", "tag": "天诚中转", "kind": "autosub",
     "url": "https://api.soso.sryze.cc/AutoSubFBot.txt"},
    # 以下七源 2026-12-12 全网核查后入源（逐个真拉验过口径：非 CF
    # 官方段的真中转）。NiREvil 池无地区标注，地区用 GeoLite2 注册地
    # 补标，标签带「注册地」与来源标注/实测落地明确区分。
    {"name": "中转IP · NiREvil每日池", "tag": "NiREvil中转·注册地",
     "kind": "baregeo",
     "url": "https://raw.githubusercontent.com/arynsr/proxyip-daily/main/proxy-ips.txt"},
    {"name": "中转IP · 万物社区", "tag": "万物中转", "kind": "barecc",
     "urls": [("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/CA.txt", "CA"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/CH.txt", "CH"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/DE.txt", "DE"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/FI.txt", "FI"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/FR.txt", "FR"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/GB.txt", "GB"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/HK.txt", "HK"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/IN.txt", "IN"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/JP.txt", "JP"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/KR.txt", "KR"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/LV.txt", "LV"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/NL.txt", "NL"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/PL.txt", "PL"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/RU.txt", "RU"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/SE.txt", "SE"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/SG.txt", "SG"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/TW.txt", "TW"),
            ("https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/US.txt", "US")]},
    {"name": "中转IP · CB验证", "tag": "CB中转", "kind": "cbjson",
     "url": "https://raw.githubusercontent.com/CB-X2-Jun/cf-proxyip-lists/main/public/proxyips.json"},
    {"name": "中转IP · 千启聚合", "tag": "千启中转", "kind": "qianqi",
     "url": "https://raw.githubusercontent.com/qianqikang900-lang/proxyip/main/proxyip.txt"},
    {"name": "中转IP · RX扫描", "tag": "RX中转", "kind": "rxcsv",
     "urls": ["https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_AE.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_AM.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_AR.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_AT.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_AU.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_BE.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_BG.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_BR.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_CA.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_CH.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_CN.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_CY.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_CZ.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_DE.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_DK.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_EE.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_ES.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_FI.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_FR.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_GB.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_HK.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_HU.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_ID.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_IE.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_IN.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_IR.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_IT.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_JP.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_KR.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_KZ.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_LT.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_LV.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_MD.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_MU.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_MX.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_MY.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_NL.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_NZ.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_PH.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_PL.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_PT.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_RO.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_RS.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_RU.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_SE.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_SG.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_SK.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_TH.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_TR.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_TW.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_UA.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_US.txt",
            "https://raw.githubusercontent.com/rxsweet/scan-proxyip/Master/proxy-scaner/proxy_list/proxyList_VN.txt"]},
    # KafeMars 数据文件 2026-10-20 后停更（2026-12-12 审计确认约 53 天
    # 未更新、仅 8 条），停用防旧数据充数；源恢复更新取消注释即加回。
    # {"name": "中转IP · KafeMars", "tag": "KafeMars中转", "kind": "kafemars",
    #  "url": "https://raw.githubusercontent.com/KafeMars/best-ips-domains/main/BestProxyIPs_US"},
    {"name": "中转IP · LeilaoMi", "tag": "LeilaoMi中转", "kind": "barecc",
     "urls": [("https://raw.githubusercontent.com/LeilaoMi/cf-proxyip-us/main/docs/all.txt", "US")]},
    # 以下五源 2026-12-12 全球全网复查后入源（逐个真拉验口径：0% CF
    # 官方段混入）。Emilia/Farel 为发布方实测落地标注；美国家宽为
    # ip-api 核验的住宅出口；Wwuyi 为来源标注；IPDB全量裸 IP 无地区，
    # 与 NiREvil 同口径 GeoLite2 注册地补标、标签注明。
    {"name": "中转IP · Emilia验证", "tag": "Emilia中转", "kind": "emilia",
     "url": "https://raw.githubusercontent.com/papapapapdelesia/Emilia/main/Data/alive.txt"},
    {"name": "中转IP · Farel扫描", "tag": "Farel中转", "kind": "farel",
     "url": "https://raw.githubusercontent.com/FarelRA/proxyip-tracker/main/result/ips.csv"},
    {"name": "中转IP · 美国家宽", "tag": "家宽中转", "kind": "barecc",
     "urls": [("https://raw.githubusercontent.com/wshdliu/cf-us-residential-edgetunnel/main/output/proxyip.txt", "US")]},
    {"name": "中转IP · Wwuyi", "tag": "Wwuyi中转", "kind": "wwuyi",
     "url": "https://raw.githubusercontent.com/Wwuyi123/CF-Proxyip/main/ips_with_country/all_ips_with_country.txt"},
    {"name": "中转IP · IPDB全量", "tag": "IPDB中转·注册地", "kind": "baregeo",
     "url": "https://ipdb.api.030101.xyz/?type=proxy&country=true"},
]
# 中转去重优先级：同一 IP:端口多源都有时，地区标签以口径最扎实的源
# 为准——出口实测 > 实测落地 > 验活/延迟标注 > 来源标注 > 注册地补标。
# 注册地补标（NiREvil/IPDB全量）永远垫底，绝不覆盖任何来源标注。
RELAY_TAG_PRIO = {"CB中转": 1, "Emilia中转": 2, "Farel中转": 3,
                  "LeilaoMi中转": 4, "天诚中转": 5, "千启中转": 6,
                  "RX中转": 7, "IPDB中转": 8, "CM中转": 9, "家宽中转": 10,
                  "Wwuyi中转": 11, "万物中转": 12,
                  "NiREvil中转·注册地": 13, "IPDB中转·注册地": 14}
# Xiaobei09 已验证池只收代理常用 TLS 端口（其余端口多为源站自测残留）
RELAY_PORT_WHITELIST = {443, 8443, 2053, 2083, 2087, 2096}
# Xiaobei09 单源贡献上限：该池全量可达数万条，只取存活率最高的一截
XIAOBEI_CAP = 25000

# WARP 池（v1.36 新增）：Cloudflare WARP 官方接入端点（BestCF 整理），
# 裸 IP / 域名行，统一补 443 端口；与 IP 池性质不同，单独成池、行不编号
WARP_SOURCES = [
    "https://bestcf.tools12345.com/WARP/WARP-MINI-443.txt",
    "https://bestcf.tools12345.com/WARP/WARP-MINI.txt",
]
WARP_NAME = "WARP优选（BestCF）"

DOM_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$", re.I)


def parse_domains(text, fmt, default_label=""):
    out = []
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}", line):
            continue  # IP 行不收（BestCF 全量含官方入口 IP）
        if fmt == "bestcf":
            m = re.match(r"^([A-Za-z0-9.-]+)(?::\d+)?\s*(?:#(.*))?$", line)
            if not m:
                continue
            dom, lab = m.group(1), (m.group(2) or "").strip()
            if "|" in lab:
                lab = lab.split("|")[-1].strip()
            label = lab or default_label
        elif fmt == "hash":
            dom, _, lab = line.partition("#")
            dom = dom.strip().split(":")[0]
            label = lab.strip() or default_label
        else:
            dom, label = line.split()[0], default_label
        dom = dom.strip().lower().rstrip(".")
        if DOM_RE.match(dom):
            out.append((dom, clean_label(label)))
    return out


def resolves(dom):
    try:
        socket.getaddrinfo(dom, 443, proto=socket.IPPROTO_TCP)
        return True
    except Exception:  # noqa: BLE001
        return False


# 域名 DNS 筛选的整轮截止（秒）：getaddrinfo 本身没有超时参数，单个域名
# 的解析挂死时，旧版 24 线程池 ex.map 等全部结果，能把一轮聚合拖到
# 工作流被平台杀掉为止。现给整批解析设总截止：到点未出结果的一律按
# 解析失败（筛除）处理，本轮照常往下走。
DNS_DEADLINE_SEC = 30


def _resolve_all(doms):
    """批量解析并返回与 doms 同序的布尔列表，整体不超过 DNS_DEADLINE_SEC。"""
    doms = list(doms)
    out = [False] * len(doms)
    if not doms:
        return out
    ex = ThreadPoolExecutor(max_workers=24)
    try:
        fut2idx = {ex.submit(resolves, d): i for i, d in enumerate(doms)}
        try:
            for fut in as_completed(fut2idx, timeout=DNS_DEADLINE_SEC):
                out[fut2idx[fut]] = bool(fut.result())
        except FuturesTimeoutError:
            pending = sum(1 for f in fut2idx if not f.done())
            print(f"[warn] dns screening deadline {DNS_DEADLINE_SEC}s hit: "
                  f"{pending} domains treated as unresolvable",
                  file=sys.stderr)
    finally:
        # 不等挂死的解析线程：超时域名已按失败处理，线程留后台自行结束
        ex.shutdown(wait=False, cancel_futures=True)
    return out


def parse_v6(text, tag):
    out = []
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        m = V6_RE.search(line)
        if not m:
            continue
        # 与 v4 路径同口径校验：地址须合法且全球单播，端口须在合法范围，
        # 否则上游文件里的环回/链路本地/非法地址与超限端口会直接进池发布
        if not _v6_ok(m.group(1)) or not valid_port(m.group(2)):
            continue
        carrier = CARRIER_RE.search(line)
        label = tag + (f"·{carrier.group(1)}" if carrier else "")
        out.append(f"[{m.group(1).lower()}]:{m.group(2)} [{label}]")
    return out


# ---------- 中转IP池解析（v1.36） ----------
# 四个源行格式各异，共同把关在 _relay_ok：合法全球单播 + 非内网/特殊段
# + 非 CF 官方段。地区码一律须落在 CC_WHITELIST 内才收（防源站乱标）。

def _relay_ok(ip, port):
    return (valid_ipv4(ip) and valid_port(str(port))
            and not PRIVATE_RE.match(ip) and not _is_cf_ip(ip))


def parse_relay_zipcm(text, tag):
    """zip.cm 打包：`IP:端口#地区`，# 后实测多为两位代码，也兼容中文国名
    （CN_NAME2CC / extract_cc 兜底识别）。"""
    out = []
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        m = LOOSE_RE.match(line)
        if not m:
            continue
        ip, port = m.group(1), m.group(2)
        if not _relay_ok(ip, port):
            continue
        cc = extract_cc(line[m.end():].lstrip("#"), tag)
        if cc:
            out.append(f"{ip}:{port}#{cc} [{tag}]")
    return out


def parse_relay_ipdb(text, tag):
    """IPDB bestproxy：`IP#CC`，无端口，按其口径补 443。"""
    out = []
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        m = re.match(rf"^({IPV4})#([A-Z]{{2}})\b", line)
        if not m:
            continue
        ip, cc = m.group(1), m.group(2)
        if cc in CC_WHITELIST and _relay_ok(ip, 443):
            out.append(f"{ip}:443#{cc} [{tag}]")
    return out


def parse_relay_xiaobei(text, tag):
    """Xiaobei09 已验证池：`IP:端口#<国旗>CC←入口-运营商-延迟-速度-…-U<NN>`。
    取国旗后的两位国家码；端口只收 RELAY_PORT_WHITELIST；按 U（7 天
    存活率）降序、解析不到 U 的排最后；截断到 XIAOBEI_CAP 条。"""
    rows = []
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        m = LOOSE_RE.match(line)
        if not m:
            continue
        ip, port = m.group(1), m.group(2)
        if int(port) not in RELAY_PORT_WHITELIST:
            continue
        if not _relay_ok(ip, port):
            continue
        tail = line[m.end():]
        cm = re.search(r"([A-Z]{2})←", tail) or re.search(r"\b([A-Z]{2})\b", tail)
        if not cm or cm.group(1) not in CC_WHITELIST:
            continue
        um = re.search(r"-U(\d+)\s*$", line)
        u = int(um.group(1)) if um else -1
        rows.append((u, f"{ip}:{port}#{cm.group(1)} [{tag}]"))
    rows.sort(key=lambda r: -r[0])
    return [ln for _, ln in rows[:XIAOBEI_CAP]]


def parse_relay_autosub(text, tag):
    """天诚 AutoSubFBot：`IP:端口#CC›colo…` 混合池（官方段与中转混排），
    只收非 CF 段（CF 段官方池已有天诚源，不重复收）。地区取 › 后的
    colo 实测机房国优先于 # 后标签国——2026-12-12 审计实测 12.3% 条目
    两者不一致（如 #HK›LAX），colo 是实测落地、标签会标错。"""
    out = []
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        m = re.match(rf"^({IPV4}):(\d+)#([A-Z]{{2}})(?:[›>]([A-Z]{{3}}))?", line)
        if not m:
            continue
        ip, port, cc = m.group(1), m.group(2), m.group(3)
        cc = COLO2CC.get(m.group(4) or "", cc)
        if cc in CC_WHITELIST and _relay_ok(ip, port):
            out.append(f"{ip}:{port}#{cc} [{tag}]")
    return out


def parse_relay_barecc(text, tag, cc):
    """分国裸 IP 文件（万物社区 / LeilaoMi）：一行一个 IP、无端口无行内
    地区，地区取文件名/源定义，端口按反代惯例补 443。"""
    out = []
    if cc not in CC_WHITELIST:
        return out
    for raw in text.splitlines():
        tok = ZW_RE.sub("", raw.strip()).split()[0] if raw.strip() else ""
        ip, _, port = tok.partition(":")
        port = int(port) if port.isdigit() else 443
        if _relay_ok(ip, port):
            out.append(f"{ip}:{port}#{cc} [{tag}]")
    return out


def parse_relay_baregeo(text, tag, lookup):
    """NiREvil 每日池（arynsr 转载）：裸 IP、无端口无地区。端口补 443；
    地区用 GeoLite2 注册地补标（lookup 由聚合主流程注入），查不到或
    不在白名单的丢弃——宁缺毋滥，不给没地区的条目乱标。"""
    out = []
    for raw in text.splitlines():
        ip = ZW_RE.sub("", raw.strip()).split()[0] if raw.strip() else ""
        if not _relay_ok(ip, 443):
            continue
        try:
            hit = lookup(ip)
        except Exception:  # noqa: BLE001 — 单个 IP 查询异常不拖垮整批
            hit = None
        if hit and hit[0] in CC_WHITELIST:
            out.append(f"{ip}:443#{hit[0]} [{tag}]")
    return out


def parse_relay_cbjson(text, tag):
    """CB-X2-Jun 活名单 JSON：对象数组，ip/port/country（出口实测国家）。
    只收代理常用 TLS 端口（与 Xiaobei09 同一白名单）。"""
    out = []
    for obj in json.loads(text):
        ip, port, cc = obj.get("ip"), obj.get("port"), obj.get("country")
        if (isinstance(port, int) and port in RELAY_PORT_WHITELIST
                and cc in CC_WHITELIST and _relay_ok(ip, port)):
            out.append(f"{ip}:{port}#{cc} [{tag}]")
    return out


def parse_relay_qianqi(text, tag):
    """千启聚合：`IP:端口#CC-tcpXXms-tlsXXms`，# 后两位即地区码。"""
    out = []
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        m = re.match(rf"^({IPV4}):(\d+)#([A-Z]{{2}})(?=-|$)", line)
        if not m:
            continue
        ip, port, cc = m.group(1), m.group(2), m.group(3)
        if cc in CC_WHITELIST and _relay_ok(ip, port):
            out.append(f"{ip}:{port}#{cc} [{tag}]")
    return out


def parse_relay_rxcsv(text, tag):
    """RX 扫描分国 CSV：`IP,端口,CC,运营商`。只收代理常用 TLS 端口，
    怪端口（扫描残留）一律丢弃。"""
    out = []
    for raw in text.splitlines():
        m = re.match(rf"^({IPV4}),(\d+),([A-Z]{{2}}),", raw.strip())
        if not m:
            continue
        ip, port, cc = m.group(1), int(m.group(2)), m.group(3)
        if (port in RELAY_PORT_WHITELIST and cc in CC_WHITELIST
                and _relay_ok(ip, port)):
            out.append(f"{ip}:{port}#{cc} [{tag}]")
    return out


def parse_relay_kafemars(text, tag):
    """KafeMars BestProxyIPs：中文地区标题行（美国：/新加坡：/日本：）
    分段，段内裸 IP，端口补 443；# 注释行跳过。"""
    out, cc = [], None
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        if not line or line.startswith("#"):
            continue
        if line.endswith(("：", ":")) and not line[0].isdigit():
            cc = CN_NAME2CC.get(line.rstrip("：:"))
            continue
        ip = line.split()[0]
        if cc in CC_WHITELIST and _relay_ok(ip, 443):
            out.append(f"{ip}:443#{cc} [{tag}]")
    return out


def parse_relay_emilia(text, tag):
    """Emilia alive 名单：CSV `IP,端口,国家码,运营商`，发布方每 6 小时
    三层真转发验证（Worker 出口/trace/checkip），国家为实测落地。
    只收代理常用 TLS 端口。"""
    out = []
    for raw in text.splitlines():
        m = re.match(rf"^({IPV4}),(\d+),([A-Z]{{2}}),", raw.strip())
        if not m:
            continue
        ip, port, cc = m.group(1), int(m.group(2)), m.group(3)
        if (port in RELAY_PORT_WHITELIST and cc in CC_WHITELIST
                and _relay_ok(ip, port)):
            out.append(f"{ip}:{port}#{cc} [{tag}]")
    return out


def parse_relay_farel(text, tag):
    """FarelRA proxyip-tracker：CSV `IP,Colo,Region`（含表头），独立扫描
    Oracle 段、TLS 握手确认 CF 边缘，Colo 为实测机房码→国家，端口 443。
    Colo 不在映射表内的丢弃（宁缺毋滥，不乱标）。"""
    out = []
    for raw in text.splitlines():
        m = re.match(rf"^({IPV4}),([A-Z]{{3}}),", raw.strip())
        if not m:
            continue
        ip, cc = m.group(1), COLO2CC.get(m.group(2))
        if cc in CC_WHITELIST and _relay_ok(ip, 443):
            out.append(f"{ip}:443#{cc} [{tag}]")
    return out


def parse_relay_wwuyi(text, tag):
    """Wwuyi123 CF-Proxyip：`IP#CC中文名`，无端口补 443，地区来源标注。"""
    out = []
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        m = re.match(rf"^({IPV4})#([A-Z]{{2}})", line)
        if not m:
            continue
        ip, cc = m.group(1), m.group(2)
        if cc in CC_WHITELIST and _relay_ok(ip, 443):
            out.append(f"{ip}:443#{cc} [{tag}]")
    return out


RELAY_PARSERS = {"zipcm": parse_relay_zipcm, "ipdb": parse_relay_ipdb,
                 "emilia": parse_relay_emilia, "farel": parse_relay_farel,
                 "wwuyi": parse_relay_wwuyi,
                 "xiaobei": parse_relay_xiaobei, "autosub": parse_relay_autosub,
                 "cbjson": parse_relay_cbjson, "qianqi": parse_relay_qianqi,
                 "rxcsv": parse_relay_rxcsv, "kafemars": parse_relay_kafemars}


def parse_warp(text):
    """WARP 端点：裸 IPv4 / 域名行（个别行自带端口时保留），统一成
    `端点:端口#WARP [WARP优选 · BestCF]`，无端口一律补 443。"""
    out = []
    for raw in text.splitlines():
        line = ZW_RE.sub("", raw.strip())
        if not line or line.startswith(("#", "//")):
            continue
        host = line.split()[0].split("#", 1)[0]
        port = "443"
        if ":" in host:
            h, _, p = host.rpartition(":")
            if p.isdigit():
                host, port = h, p
        if re.fullmatch(IPV4, host):
            if not valid_ipv4(host) or PRIVATE_RE.match(host):
                continue
        else:
            host = host.lower().rstrip(".")
            if not DOM_RE.match(host):
                continue
        if not valid_port(port):
            continue
        out.append(f"{host}:{port}#WARP [WARP优选 · BestCF]")
    return out


# ---------- 注册地补标（v1.32）：非 CF 段 IP 的所在地国家 + 运营商 ----------
# 「检测地区」只能实测 Cloudflare 任播 IP 的机房；总池里大量第三方中转
# 服务器（阿里云 / AWS 等的 VPS）多数不回 trace、读不到机房。但这类
# 服务器物理位置固定，聚合时给它们补一份「所在地国家 + 运营商」写进
# data/geo.json，页面对实测读不到的条目用注册地补标（与实测明确分开），
# 按地区导出的名单才能把这批节点正确收回去。
#
# 数据源选型（2026-11-28 实测）：同为 ip-location-db 的免费库、无需
# 密钥、无调用限额。先试过 iptoasn-country：它给的是 ASN 登记国（阿里
# 云整段记 CN）且 mmdb 里没有运营商字段——东京的阿里云会被标成 CN，
# 正是本站最忌讳的假地区，不合用；geo-asn-country 是「一个 ASN 一个
# 国家」更粗（阿里云整段记 SG）。最终用同项目的 GeoLite2-Country
# （按网段的所在地国家）+ GeoLite2-ASN（运营商）：实测 8.216.44.94 →
# JP / Alibaba (US) Technology、47.237.85.7 → SG / Alibaba、
# 13.193.212.73 → JP / Amazon，与 ipinfo、ip-api 的结果一致。
GEO_DB_URLS = {
    "country": [
        "https://github.com/sapics/ip-location-db/releases/download/latest/geolite2-country-ipv4.mmdb",
        "https://cdn.jsdelivr.net/npm/@ip-location-db/geolite2-country-mmdb/geolite2-country-ipv4.mmdb",
    ],
    "asn": [
        "https://github.com/sapics/ip-location-db/releases/download/latest/geolite2-asn-ipv4.mmdb",
        "https://cdn.jsdelivr.net/npm/@ip-location-db/geolite2-asn-mmdb/geolite2-asn-ipv4.mmdb",
    ],
}
# CF 官方任播段：与页面 index.html 的 CF_RANGES 同口径（那边是数值
# 写法），改一处必须同步另一处。这些段只认实测落地，不进 geo.json。
GEO_CF_CIDRS = ["104.16.0.0/12", "172.64.0.0/13", "162.159.0.0/16",
                "198.41.128.0/17", "173.245.48.0/20", "103.21.244.0/22",
                "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
                "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
                "197.234.240.0/22"]
_GEO_CF_NETS = [ipaddress.IPv4Network(c) for c in GEO_CF_CIDRS]


def _is_cf_ip(ip):
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _GEO_CF_NETS)


# 运营商短名归一化：ASN org 原始串 → 页面展示短名（大小写不敏感子串
# 匹配，先匹配先得）。没命中的走 _org_short 的兜底清洗（剥公司后缀、
# 截断），不硬编造。
GEO_ORG_SHORT = [
    ("alibaba", "阿里云"), ("amazon", "AWS"), ("google", "Google Cloud"),
    ("oracle", "Oracle"), ("tencent", "腾讯云"), ("microsoft", "Azure"),
    ("digitalocean", "DigitalOcean"), ("vultr", "Vultr"),
    ("choopa", "Vultr"), ("the constant", "Vultr"),
    ("ovh", "OVH"), ("hetzner", "Hetzner"),
    ("linode", "Linode"), ("akamai", "Akamai"), ("huawei", "华为云"),
    ("baidu", "百度云"), ("ucloud", "UCloud"),
    ("cloudflare", "Cloudflare"), ("leaseweb", "LeaseWeb"),
    ("contabo", "Contabo"), ("zenlayer", "Zenlayer"), ("gcore", "Gcore"),
    ("g-core", "Gcore"), ("cogent", "Cogent"), ("m247", "M247"),
    ("hostinger", "Hostinger"), ("kamatera", "Kamatera"),
    ("lightnode", "LightNode"),
]
_ORG_SUFFIX_RE = re.compile(
    r"[\s,]+(inc|llc|ltd|limited|corp|corporation|company|co|gmbh|"
    r"pte|pty|holdings|group|technologies|technology)\.?$", re.I)


def _org_short(org):
    raw = (org or "").strip()
    if not raw:
        return ""
    low = raw.lower()
    for key, short in GEO_ORG_SHORT:
        if key in low:
            return short
    s = raw
    for _ in range(3):
        s2 = _ORG_SUFFIX_RE.sub("", s).strip(" ,")
        if s2 == s:
            break
        s = s2
    return (s or raw)[:24]


def build_geo_map(ips, lookup):
    """ips: 唯一 IPv4 列表；lookup(ip) -> (cc, org 原始串) | None。
    CF 段不查不写；查不到不写；cc 不在白名单不写。
    返回 {ip: [cc, 运营商短名]}。"""
    out = {}
    for ip in ips:
        if _is_cf_ip(ip):
            continue
        try:
            hit = lookup(ip)
        except Exception:  # noqa: BLE001 — 单个 IP 查询异常不拖垮整批
            hit = None
        if not hit:
            continue
        cc, org = hit
        if cc not in CC_WHITELIST:
            continue
        out[ip] = [cc, _org_short(org)]
    return out


def _download_mmdb(urls, dest):
    last = None
    for url in urls:
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = resp.read()
            if len(data) < 100_000:  # 404 页/空文件不是 mmdb
                raise ValueError(f"file too small: {len(data)}")
            dest.write_bytes(data)
            return
        except Exception as exc:  # noqa: BLE001 — 逐个备用地址试
            last = exc
    raise RuntimeError(f"mmdb download failed: {last}")


def _open_geo_lookup():
    """下载两个 mmdb 并打开，返回 lookup(ip) -> (cc, org) | None。
    下载/打开失败直接抛异常，由调用方保留上轮 geo.json 兜底。"""
    import tempfile

    import maxminddb  # update.yml 里 pip install；没装时 ImportError 给调用方兜
    tmp = Path(tempfile.mkdtemp(prefix="ymcfip-geo-"))
    cpath, apath = tmp / "country.mmdb", tmp / "asn.mmdb"
    _download_mmdb(GEO_DB_URLS["country"], cpath)
    _download_mmdb(GEO_DB_URLS["asn"], apath)
    rc = maxminddb.open_database(str(cpath))
    ra = maxminddb.open_database(str(apath))

    def lookup(ip):
        crec = rc.get(ip) or {}
        cc = crec.get("country_code") or \
            (crec.get("country") or {}).get("iso_code")
        if not cc:
            return None
        arec = ra.get(ip) or {}
        return cc, arec.get("autonomous_system_organization") or ""

    return lookup


def write_geo_json(lines, lookup=None):
    """从总池行里抽唯一 IPv4，生成 data/geo.json（只收非 CF 段）。
    lookup 为 None 时走真实数据库——下载失败会抛异常且不写文件，
    由 main 的兜底保留上一轮 geo.json。返回写入条数。"""
    ips = sorted({m.group(1) for line in lines
                  if (m := LOOSE_RE.match(line))
                  and valid_ipv4(m.group(1))})
    if lookup is None:
        lookup = _open_geo_lookup()
    geo = build_geo_map(ips, lookup)
    (DATA / "geo.json").write_text(
        json.dumps(geo, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8")
    return len(geo)


def main():
    baseline = load_baseline()
    fallbacks = []  # 本轮用上轮基线兜底的源名（写进 meta 便于巡检发现）
    meta_sources = []
    groups = {}
    # 兜底连续计数：达到 FALLBACK_MAX 的源本轮起不再沿用上轮数据（防陈旧
    # 数据无限续命）；用了兜底的源在 meta 里如实标 ok=False，不谎报正常
    agg_state = baseline.get("state") or {"guard_streak": 0, "fb": {}}
    fb_prev = agg_state.get("fb") or {}
    round_fb = {}

    def fb_allowed(name):
        return fb_prev.get(name, 0) < FALLBACK_MAX

    def fb_use(name):
        round_fb[name] = fb_prev.get(name, 0) + 1
        return round_fb[name]

    for src in SOURCES_NATIVE:
        text, used_url = fetch(src["urls"])
        lines = []
        if text is not None:
            try:
                lines = dedupe(parse_native(text))
            except Exception as exc:  # noqa: BLE001 — 单源数据异常不得拖垮整轮
                print(f"[warn] native parse failed {src['name']}: {exc}", file=sys.stderr)
                lines = []
        if not lines and baseline[src["key"]] and fb_allowed(src["name"]):
            # 本轮抓取失败/为空：沿用上一轮已发布数据兜底（如实标未恢复）
            groups[src["key"]] = list(baseline[src["key"]])
            fallbacks.append(src["name"])
            meta_sources.append({"name": src["name"], "url": src["urls"][0],
                                 "ok": False, "lines_in": 0,
                                 "lines_used": len(groups[src["key"]]),
                                 "fallback_streak": fb_use(src["name"]),
                                 "note": src["note"] + "；本轮抓取失败/为空，已沿用上轮数据"})
            continue
        if text is None:
            meta_sources.append({**{"name": src["name"], "url": src["urls"][0]},
                                 "ok": False, "lines_in": 0, "lines_used": 0,
                                 "note": src["note"]})
            groups[src["key"]] = []
            continue
        groups[src["key"]] = lines
        meta_sources.append({"name": src["name"], "url": used_url, "ok": True,
                             "lines_in": len(text.splitlines()),
                             "lines_used": len(lines),
                             # 抓到内容却解析出 0 条要和真失败区分开标注：
                             # 多半是源改版/发空文件，静默 ok 会掩盖问题
                             "note": src["note"] + ("" if lines else
                                 "；本轮抓取成功但解析为 0 条（源可能改版或内容为空）")})

    # 静态精选（人工整理，不随源更新）
    seed = ROOT / "seed-usjp.txt"
    usjp = []
    if seed.exists():
        # 种子文件同样过原生格式校验（合法 IP + 合法端口 + 非特殊段），
        # 与抓取源同一把关口径，避免手改种子时把非法/内网条目带进总池
        usjp = dedupe(parse_native(
            seed.read_text(encoding="utf-8")))
    groups["usjp"] = usjp
    meta_sources.append({"name": "美日精选（静态整理）", "url": "", "ok": True,
                         "lines_in": len(usjp), "lines_used": len(usjp),
                         "note": "2026-11-03 多源交叉整理，JP 86 + US 264"})

    extra_all, sw_all = [], []
    for src in SOURCES_LOOSE:
        # 通道链：转载 txt 通道逐个试（先到先用、解析为空自动换下一路），
        # 配了原头 API 的源把 API 挂在链尾作互备（转载全断时原头顶上）。
        cands = [("url", u) for u in
                 (src["urls"] if src.get("urls") else with_twin(src["url"]))]
        if src.get("api"):
            cands.append(("api", src["api"]))
        got, last_text, last_url = None, None, src["url"]
        for kind, val in cands:
            if kind == "api":
                try:
                    res = API_HANDLERS[val](src["tag"])
                except Exception as exc:  # noqa: BLE001 — 单通道异常换下一路
                    print(f"[warn] api handler failed {src['name']}: {exc}",
                          file=sys.stderr)
                    res = None
                if res:
                    l_, s_, n_ = res
                    got = (l_, s_, 0, n_, API_DISPLAY_URL[val], True, "标准")
                    break
                continue
            text, used_url = fetch(val)
            if text is None:
                continue
            last_text, last_url = text, used_url
            try:
                lines, sw_lines, skipped, pmode = parse_loose_any(text, src["tag"])
            except Exception as exc:  # noqa: BLE001 — 解析异常换下一通道，不崩整轮
                print(f"[warn] loose parse failed {src['name']}: {exc}",
                      file=sys.stderr)
                continue
            if lines or sw_lines:
                got = (lines, sw_lines, skipped, len(text.splitlines()),
                       used_url, False, pmode)
                break
        if got is None and last_text is None:
            fb = _loose_fallback(baseline, src["tag"]) \
                if fb_allowed(src["name"]) else None
            if fb:
                fb_lines, fb_sw = fb
                extra_all.extend(fb_lines)
                sw_all.extend(fb_sw)
                fallbacks.append(src["name"])
                meta_sources.append({"name": src["name"], "url": src["url"],
                                     "ok": False, "lines_in": 0,
                                     "lines_used": len(fb_lines) + len(fb_sw),
                                     "fallback_streak": fb_use(src["name"]),
                                     "note": "本轮抓取失败，已沿用上轮数据"})
                continue
            meta_sources.append({"name": src["name"], "url": src["url"],
                                 "ok": False, "lines_in": 0, "lines_used": 0,
                                 "note": "抓取失败，保留上次数据外本次跳过"})
            continue
        if got is None:
            got = ([], [], (0, 0), len(last_text.splitlines()), last_url,
                   False, "标准")
        lines, sw_lines, skipped, lines_in, used_url, via_api, pmode = got
        if not lines and not sw_lines and fb_allowed(src["name"]):
            fb = _loose_fallback(baseline, src["tag"])
            if fb:
                lines, sw_lines = fb
                fallbacks.append(src["name"])
                pmode = "上轮兜底"  # 下方 note 生成据此标注
        text = last_text or ""
        extra_all.extend(lines)
        sw_all.extend(sw_lines)
        if not lines and not sw_lines:
            note = ("源内容异常（混入网页代码），本轮自动跳过"
                    if ("<!DOCTYPE" in text or "<html" in text.lower())
                    else "源格式无法识别（可能改版），本轮未收录，已自动尝试 Base64 / 分享链接 / 兼容扫描")
        else:
            sk_bad, sk_noreg = skipped if isinstance(skipped, tuple) \
                else (0, skipped)
            note = "全国源补充"
            if sk_bad:
                note += f"；{sk_bad} 条非法/内网行已剔除"
            if sk_noreg:
                note += f"；{sk_noreg} 条无地区标注已剔除"
            if sw_lines:
                note += f"；另 {len(sw_lines)} 条无地区但带运营商实测，收进三网专区"
            if pmode == "上轮兜底":
                note += "；本轮抓取为空/无法识别，已沿用上轮数据"
            elif via_api:
                note += "；本轮走原头 API 直连（转载通道不可用时自动顶上）"
            elif pmode != "标准":
                note += f"；源格式已变化，本站以「{pmode}」兼容解析自动适配"
            elif "<!DOCTYPE" in text or "<html" in text.lower():
                note += "；源文件另混有网页代码，相关行已剔除"
        _on_fb = pmode == "上轮兜底"
        meta_sources.append({"name": src["name"], "url": used_url,
                             "ok": not _on_fb,
                             **({"fallback_streak": fb_use(src["name"])}
                                if _on_fb else {}),
                             "lines_in": lines_in,
                             "lines_used": len(lines) + len(sw_lines),
                             "note": note})
    groups["extra"] = dedupe(extra_all)

    merged = dedupe(groups["best"] + groups["usjp"] + groups["extra"] + groups["full"])
    # 三网专区：与总池同地址的以地区版为准，这里只收总池没有的
    merged_addrs = {LOOSE_RE.match(l).group(0) for l in merged if LOOSE_RE.match(l)}
    groups["sw"] = [l for l in dedupe(sw_all)
                    if not LOOSE_RE.match(l) or LOOSE_RE.match(l).group(0) not in merged_addrs]
    groups["all"] = merged + groups["sw"]

    # 今日推荐：高速优选前 20（源内按测速排名）
    top_lines = groups["best"][:20]
    # 注：各产物先只在内存里算齐，过总池跌幅保护后才统一落盘（见下方）

    group_meta = {
        "best": ("高速优选", "实测源里下载最快的一批，条数少、质量优先"),
        "usjp": ("美日精选", "静态整理：日本 86 + 美国 264（2026-11-03 多源交叉汇编）"),
        "full": ("全部可用", "实测源全量池，条数多，自己再筛"),
        "extra": ("全国补充", "微测 / CFYes / 麒麟 / CM / 辣椒 / 洛璃 / Mia 等源合并去重，全国口径，非单地区专测"),
        "sw": ("三网专区", "无地区标注、但带运营商实测的条目（CFYes / 麒麟 / vvHan 等），破例收录：只有运营商口径、没有地区"),
        "all": ("合并总表", "以上各组合并去重，一份拿全"),
    }
    meta_groups = {}
    for key, lines in groups.items():
        name, note = group_meta[key]
        meta_groups[key] = {"name": name, "count": len(lines),
                            "file": f"data/{key}.txt", "note": note}

    regions = {}
    for line in groups["all"]:
        m = re.search(r"#([A-Z]{2})\b", line)
        if m:
            regions[m.group(1)] = regions.get(m.group(1), 0) + 1
    regions = dict(sorted(regions.items(), key=lambda kv: -kv[1]))

    # IPv6 池（源不带地区标注，单独成池）
    v6_all = []
    for src in V6_SOURCES:
        cands = []
        if not src.get("api_only"):
            cands += [("url", u) for u in
                      (src["urls"] if src.get("urls") else with_twin(src["url"]))]
        if src.get("api"):
            cands.append(("api", src["api"]))
        lines, used_url, lines_in, via_api, last_text = None, src["url"], 0, False, None
        for kind, val in cands:
            if kind == "api":
                try:
                    res = API_V6_HANDLERS[val](src["tag"])
                except Exception as exc:  # noqa: BLE001 — 单通道异常换下一路
                    print(f"[warn] v6 api failed {src['name']}: {exc}",
                          file=sys.stderr)
                    res = None
                if res:
                    lines, lines_in = res
                    used_url, via_api = API_DISPLAY_URL[val], True
                    break
                continue
            text, used2 = fetch(val)
            if text is None:
                continue
            last_text = text
            try:
                ls = parse_v6(text, src["tag"])
            except Exception as exc:  # noqa: BLE001
                print(f"[warn] v6 parse failed {src['name']}: {exc}",
                      file=sys.stderr)
                continue
            if ls:
                lines, used_url, lines_in = ls, used2, len(text.splitlines())
                break
        used_fb = False
        if lines is None and last_text is None and not src.get("api_only"):
            fb = baseline["v6_by_tag"].get(src["tag"]) \
                if fb_allowed(src["name"]) else None
            if fb:
                v6_all.extend(fb)
                fallbacks.append(src["name"])
                meta_sources.append({"name": src["name"], "url": src["url"],
                                     "ok": False, "lines_in": 0,
                                     "lines_used": len(fb),
                                     "fallback_streak": fb_use(src["name"]),
                                     "note": "IPv6 源，本轮抓取失败，已沿用上轮数据"})
                continue
            meta_sources.append({"name": src["name"], "url": src["url"],
                                 "ok": False, "lines_in": 0, "lines_used": 0,
                                 "note": "IPv6 源，抓取失败"})
            continue
        if lines is None:
            lines, lines_in = [], (len(last_text.splitlines()) if last_text else 0)
        if not lines and fb_allowed(src["name"]):
            fb = baseline["v6_by_tag"].get(src["tag"])
            if fb:
                lines, used_fb = list(fb), True
                fallbacks.append(src["name"])
        v6_all.extend(lines)
        note = "IPv6 源，源不带地区标注"
        if used_fb:
            note += "；本轮抓取失败/为空，已沿用上轮数据"
        elif via_api:
            note += "；本轮走原头 API 直连"
        meta_sources.append({"name": src["name"], "url": used_url,
                             "ok": not used_fb,
                             **({"fallback_streak": fb_use(src["name"])}
                                if used_fb else {}),
                             "lines_in": lines_in,
                             "lines_used": len(lines),
                             "note": note})
    v6_all = dedupe(v6_all)

    # 优选域名（多源聚合：合并去重 + DNS 解析筛除失效域名）
    dom_map = {}
    for src in DOMAIN_SOURCES:
        text, used_url = fetch(src["urls"] if src.get("urls") else with_twin(src["url"]))
        pairs = []
        if text is not None:
            try:
                pairs = parse_domains(text, src["fmt"], src.get("default_label", ""))
            except Exception as exc:  # noqa: BLE001 — 单源异常不拖垮整轮
                print(f"[warn] domain parse failed {src['name']}: {exc}", file=sys.stderr)
                pairs = []
        if not pairs:
            # 本轮抓取失败/为空：沿用上轮该源域名（上轮已通过 DNS 解析筛选，免重复解析）
            fb = baseline["domains_by_short"].get(src["short"], []) \
                if fb_allowed(src["name"]) else []
            if fb:
                for dom, lab in fb:
                    if dom not in dom_map:
                        dom_map[dom] = lab
                fallbacks.append(src["name"])
                meta_sources.append({"name": src["name"], "url": src["url"],
                                     "ok": False, "lines_in": 0,
                                     "lines_used": len(fb),
                                     "fallback_streak": fb_use(src["name"]),
                                     "note": "域名源，本轮抓取失败/为空，已沿用上轮数据"})
                continue
            if text is None:
                meta_sources.append({"name": src["name"], "url": src["url"],
                                     "ok": False, "lines_in": 0, "lines_used": 0,
                                     "note": "域名源，抓取失败"})
                continue
        for dom, label in pairs:
            if dom not in dom_map:
                dom_map[dom] = f"{label} · {src['short']}" if label else f"优选域名 · {src['short']}"
        meta_sources.append({"name": src["name"], "url": used_url, "ok": True,
                             "lines_in": len(text.splitlines()),
                             "lines_used": len(pairs),
                             "note": "优选域名源，与其他域名源合并去重"})
    alive = _resolve_all(list(dom_map.keys()))
    domains, screened = [], 0
    for (dom, lab), ok_ in zip(dom_map.items(), alive):
        if ok_:
            domains.append(f"{dom}#{lab}")
        else:
            screened += 1
    meta_groups["domains"] = {"name": "优选域名", "count": len(domains),
                               "file": "data/domains.txt",
                               "note": f"{len(DOMAIN_SOURCES)} 个域名源聚合去重，本轮解析筛除 {screened} 个"}

    # 中转IP池（v1.36）：非 CF 官方段的第三方中转服务器，四源逐个拉取、
    # 单源异常不拖垮整轮；抓取失败/为空沿用上轮该标签基线（与 IPv6 池
    # 同机制）。合并去重后按 (地区, IP, 端口) 排序。绝不并入总池——
    # 官方池是 CF 段实测口径，中转条目地区为来源标注、本站未实测，
    # 混池会把两套口径搅在一起（前端按独立类目展示）。
    relay_all = []
    relay_used = {}
    geo_lookup = None  # baregeo 源用，整轮只打开一次
    for src in RELAY_SOURCES:
        lines, lines_in = [], 0
        text = None
        if src["kind"] == "barecc":
            # 分国裸 IP：逐文件拉、地区取源定义；单文件失败不拖垮整源
            used_url = src["urls"][0][0]
            got = 0
            for u, cc in src["urls"]:
                t, _ = fetch(u)
                if t is None:
                    continue
                got += 1
                lines_in += len(t.splitlines())
                lines.extend(parse_relay_barecc(t, src["tag"], cc))
            text = "" if got else None
        elif src["kind"] == "rxcsv":
            used_url = src["urls"][0]
            got = 0
            for u in src["urls"]:
                t, _ = fetch(u)
                if t is None:
                    continue
                got += 1
                lines_in += len(t.splitlines())
                lines.extend(parse_relay_rxcsv(t, src["tag"]))
            text = "" if got else None
        else:
            text, used_url = fetch(src["url"])
            if text is not None:
                lines_in = len(text.splitlines())
                try:
                    if src["kind"] == "baregeo":
                        if geo_lookup is None:
                            geo_lookup = _open_geo_lookup()
                        lines = parse_relay_baregeo(text, src["tag"],
                                                    geo_lookup)
                    else:
                        lines = RELAY_PARSERS[src["kind"]](text, src["tag"])
                except Exception as exc:  # noqa: BLE001 — 单源异常不拖垮整轮
                    print(f"[warn] relay parse failed {src['name']}: {exc}",
                          file=sys.stderr)
                    lines = []
        used_fb = False
        if not lines and fb_allowed(src["name"]):
            fb = baseline["relay_by_tag"].get(src["tag"])
            if fb:
                lines, used_fb = list(fb), True
                fallbacks.append(src["name"])
        relay_all.extend((RELAY_TAG_PRIO.get(src["tag"], 99), ln) for ln in lines)
        relay_used[src["tag"]] = len(lines)
        note = "中转IP源（非 CF 官方段，第三方中转服务器）"
        if used_fb:
            note += "；本轮抓取失败/为空，已沿用上轮数据"
        elif text is None:
            note += "；本轮抓取失败"
        elif not lines:
            note += "；本轮抓取成功但解析为 0 条（源可能改版或内容为空）"
        meta_sources.append({"name": src["name"], "url": used_url,
                             "ok": not used_fb and text is not None,
                             **({"fallback_streak": fb_use(src["name"])}
                                if used_fb else {}),
                             "lines_in": lines_in,
                             "lines_used": len(lines),
                             "note": note})
    # 按标签口径优先级去重：同 IP:端口只留口径最扎实的那条
    relay_best = {}
    for prio, ln in relay_all:
        m = LOOSE_RE.match(ln)
        key = m.group(0) if m else ln
        if key not in relay_best or prio < relay_best[key][0]:
            relay_best[key] = (prio, ln)
    relay_all = [ln for _, ln in relay_best.values()]

    def _relay_key(line):
        m = re.match(r"^(\d+)\.(\d+)\.(\d+)\.(\d+):(\d+)#([A-Z]{2})", line)
        if not m:
            return ("", (0, 0, 0, 0), 0)
        return (m.group(6),
                tuple(int(m.group(i)) for i in range(1, 5)),
                int(m.group(5)))

    relay_all.sort(key=_relay_key)
    groups["relay"] = relay_all
    regions_relay = {}
    for line in relay_all:
        m = re.search(r"#([A-Z]{2})\b", line)
        if m:
            regions_relay[m.group(1)] = regions_relay.get(m.group(1), 0) + 1
    regions_relay = dict(sorted(regions_relay.items(), key=lambda kv: -kv[1]))
    meta_groups["relay"] = {
        "name": "中转IP", "count": len(relay_all), "file": "data/relay.txt",
        "note": ("非 Cloudflare 官方段的第三方中转/反代服务器（借道它们的"
                 " IP 把流量转进 CF），地区分三档：发布方实测落地"
                 "（CB/Emilia/Farel/LeilaoMi/天诚 colo）、来源标注、"
                 "注册地补标（NiREvil/IPDB全量，标签已注明）；本站未实测，"
                 "同条目多源冲突时按口径优先级取舍；各源合并去重："
                 + " / ".join(f"{src['name'].split('· ')[-1]} "
                              f"{relay_used.get(src['tag'], 0)}"
                              for src in RELAY_SOURCES)
                 + "（各源去重前条数）")}

    # WARP 池（v1.36）：两份 BestCF 端点文件合并去重；整轮抓空时沿用
    # 上轮 data/warp.txt 全量基线（行不编号，落盘时单独处理）。
    warp_lines, warp_in, warp_url = [], 0, WARP_SOURCES[0]
    for u in WARP_SOURCES:
        text, used_url = fetch(with_twin(u))
        if text is None:
            continue
        warp_in += len(text.splitlines())
        warp_url = used_url
        try:
            warp_lines.extend(parse_warp(text))
        except Exception as exc:  # noqa: BLE001 — 单文件异常不拖垮整轮
            print(f"[warn] warp parse failed {u}: {exc}", file=sys.stderr)
    warp_lines = dedupe(warp_lines)
    warp_fb = False
    if not warp_lines and baseline["warp"] and fb_allowed(WARP_NAME):
        warp_lines, warp_fb = list(baseline["warp"]), True
        fallbacks.append(WARP_NAME)
    groups["warp"] = warp_lines
    meta_sources.append({"name": WARP_NAME, "url": warp_url,
                         "ok": not warp_fb and warp_in > 0,
                         **({"fallback_streak": fb_use(WARP_NAME)}
                            if warp_fb else {}),
                         "lines_in": warp_in,
                         "lines_used": len(warp_lines),
                         "note": "WARP 官方接入端点（BestCF 整理两份文件合并）"
                                 + ("；本轮抓取失败/为空，已沿用上轮数据"
                                    if warp_fb else "")})
    meta_groups["warp"] = {"name": "WARP端点", "count": len(warp_lines),
                            "file": "data/warp.txt",
                            "note": "Cloudflare WARP 官方接入端点，供 WARP 客户端导入，与 IP 池分开"}

    # 总池保护：任一池较上轮跌幅 >20% 时先保留上轮产物、本轮不覆盖写出。
    # 只告警不报错：工作流后续的提交步会因无改动自然跳过，保活步照常执行。
    # 但保护不能永久冻结：跌幅连续两轮成立，说明上游缩水已成常态（基线就是
    # 上轮产物，旧逻辑下新数据永远过不了线、站点数据被永久冻在旧值），第二
    # 轮起接受发布并在 meta 里显式标注，仍发告警请人工复核上游。
    # 绝对地板（2026-11-19 审计修复）：总池为 0 或极低量（< POOL_FLOOR）
    # 永不放行——相对跌幅 + streak 的「连续两轮接受新常态」是防永久冻结
    # 的有意设计，但上游整体故障时第 2 轮把空池/近空池当新常态发布、
    # 站点清单被清空的后果不可接受。故地板检查排在跌幅保护之前且不受
    # streak 影响：继续冻结旧池、写清日志，并以非零退出让工作流标红
    # 告警（旧跌幅冻结是只告警不报错，地板触发必须让人看见）。
    total_all = len(groups["all"])
    if total_all < POOL_FLOOR:
        _floor_detail = (f"总池本轮仅 {total_all} 条，低于绝对地板 "
                         f"{POOL_FLOOR} 条")
        print(f"::error::聚合绝对地板触发：{_floor_detail}，"
              "已保留上轮产物、本轮不覆盖发布")
        print(f"[error] pool floor guard: {_floor_detail}", file=sys.stderr)
        _summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if _summary:
            try:
                with open(_summary, "a", encoding="utf-8") as fh:
                    fh.write("## 🛑 聚合绝对地板触发\n\n"
                             f"{_floor_detail}。已保留上一轮产物、本轮不"
                             "覆盖发布；请排查上游源站（疑似整体故障）。\n")
            except Exception:  # noqa: BLE001 — 摘要写失败不影响主流程
                pass
        # 冻结轮同样保存本轮兜底计数 round_fb（与 L5 修复同口径，见下）
        _save_agg_state(int(agg_state.get("guard_streak") or 0), round_fb)
        print(json.dumps({"guard": "pool-floor", "kept_previous": True,
                          "total": total_all}, ensure_ascii=False))
        sys.exit(1)

    drops = _pool_drops(baseline, total_all, len(v6_all), len(domains),
                        len(relay_all))
    guard_streak = 0
    if drops:
        guard_streak = int(agg_state.get("guard_streak") or 0) + 1
        if guard_streak < 2:
            alert_pool_drop(drops)
            # L5 修复：冻结分支旧版存的是上一轮的 fb_prev，本轮实际用掉
            # 的兜底次数（round_fb）被丢掉，同一批源的 FALLBACK_MAX=6
            # 计数在冻结轮不推进、可被反复续命。与发布分支统一存
            # round_fb，状态机口径一致。
            _save_agg_state(guard_streak, round_fb)
            print(json.dumps({"guard": "pool-drop", "kept_previous": True},
                             ensure_ascii=False))
            return
        _detail = "；".join(
            f"{n} {p} → {c}（跌幅 {(1 - c / p) * 100:.1f}%）"
            for n, p, c in drops)
        print(f"::warning::聚合总池保护连续 {guard_streak} 轮触发：{_detail}；"
              "跌幅持续成立，判定上游缩水已成常态，本轮按新数据发布，请复核上游")
        print(f"[warn] pool drop guard accepted on streak {guard_streak}: "
              f"{_detail}", file=sys.stderr)

    # —— 通过保护检查后才统一落盘 ——
    (DATA / "top.txt").write_text("\n".join(number_lines(top_lines)) + "\n",
                                  encoding="utf-8")
    for key, lines in groups.items():
        # WARP 行自带 #WARP 标记、不走地区编号（编号逻辑会给它误加
        # #IPv6 序号），原样落盘；其余池与既往口径一致
        body = lines if key == "warp" else number_lines(lines)
        (DATA / f"{key}.txt").write_text(
            "\n".join(body) + "\n", encoding="utf-8")
    (DATA / "all6.txt").write_text("\n".join(number_lines(v6_all)) + "\n",
                                   encoding="utf-8")
    (DATA / "domains.txt").write_text("\n".join(domains) + "\n",
                                      encoding="utf-8")

    generated_at = datetime.now(CST).strftime("%Y-%m-%d %H:%M CST")
    for e in meta_sources:
        e["cadence"] = CADENCE.get(e["name"], "—")
        e["fetched_at"] = "—" if e["name"] == "美日精选（静态整理）" else generated_at[11:16]

    # 更新历史（保留最近 30 次）
    hist_file = DATA / "history.json"
    history = []
    if hist_file.exists():
        try:
            history = json.loads(hist_file.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            history = []
    history.insert(0, {"at": generated_at, "total": len(groups["all"]),
                       "v6": len(v6_all),
                       "regions": len([k for k in regions if k != "SW"]),
                       "domains": len(domains),
                       "relay": len(relay_all)})
    hist_file.write_text(json.dumps(history[:30], ensure_ascii=False, indent=1),
                         encoding="utf-8")

    meta = {
        "generated_at": generated_at,
        "top": {"count": len(top_lines), "file": "data/top.txt"},
        "total": len(groups["all"]),
        "v6_total": len(v6_all),
        "domains_total": len(domains),
        "relay_total": len(relay_all),
        "warp_total": len(warp_lines),
        "domains_screened": screened,
        "groups": meta_groups,
        "regions": regions,
        "regions_relay": regions_relay,
        "sources": meta_sources,
        "fallback_sources": fallbacks,
        "pool_guard_streak": guard_streak,
    }
    _save_agg_state(guard_streak, round_fb)
    (DATA / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    # 注册地补标数据（v1.32）：失败不影响主流程——异常时不覆盖
    # data/geo.json，沿用上一轮的（页面对缺失条目按「未知」处理）。
    try:
        geo_n = write_geo_json(groups["all"] + groups["relay"])
        print(f"[geo] 注册地补标：非 CF 段 {geo_n} 条已写入 data/geo.json")
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] 注册地补标生成失败，保留上轮 geo.json：{exc}",
              file=sys.stderr)

    print(json.dumps({k: v["count"] for k, v in meta_groups.items()},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()

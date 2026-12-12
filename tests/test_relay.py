#!/usr/bin/env python3
"""中转IP池 + WARP 池解析（scripts/aggregate.py 的 v1.36 段）本地测试。

跑法：python3 tests/test_relay.py（无网络依赖，样例行按四源真实格式造）。
覆盖口径：zip.cm 中文国名/#代码两种行、CF 官方段一律剔除、Xiaobei09
端口白名单 + U 降序、IPDB 无端口补 443、AutoSubFBot 只留非 CF 条目、
中转 dedupe 按 IP:端口、WARP 裸行补 443。
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import aggregate as agg  # noqa: E402

PASS = 0


def check(name, cond):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"PASS {name}")


# 1) zip.cm：中文国名行与 #CC 代码行都解析出正确地区码
out = agg.parse_relay_zipcm(
    "43.153.78.145:443#日本\n"
    "43.153.78.146:8443#US\n"
    "43.153.78.147:2053#德国\n", "CM中转")
check("zip.cm 中文国名→JP", "43.153.78.145:443#JP [CM中转]" in out)
check("zip.cm 代码行→US", "43.153.78.146:8443#US [CM中转]" in out)
check("zip.cm 中文国名→DE", "43.153.78.147:2053#DE [CM中转]" in out)
check("zip.cm 条数", len(out) == 3)

# 2) CF 官方段 IP 在中转解析里一律剔除（四个解析器共用 _relay_ok）
check("zip.cm 剔 CF 段 104.16",
      agg.parse_relay_zipcm("104.16.0.1:443#US\n", "CM中转") == [])
check("zip.cm 剔 CF 段 172.64",
      agg.parse_relay_zipcm("172.64.0.1:443#美国\n", "CM中转") == [])
check("zip.cm 剔内网",
      agg.parse_relay_zipcm("192.168.1.1:443#US\n", "CM中转") == [])
check("ipdb 剔 CF 段",
      agg.parse_relay_ipdb("104.16.0.1#US\n", "IPDB中转") == [])
check("autosub 剔 CF 段",
      agg.parse_relay_autosub(
          "104.16.0.1:443#US›IAD天诚🌐官方🌐交流🌐群组™：@AutoSubFBot\n",
          "天诚中转") == [])

# 3) IPDB：无端口行按 443
out = agg.parse_relay_ipdb("8.212.12.98#HK\n47.57.245.232#HK\n", "IPDB中转")
check("ipdb 无端口补 443", out == ["8.212.12.98:443#HK [IPDB中转]",
                                   "47.57.245.232:443#HK [IPDB中转]"])

# 4) Xiaobei09：端口白名单过滤（8080 丢弃）、白名单内保留、U 降序、
#    解析不到 U 的排最后（样例行按源站真实格式造）
xb = ("208.103.161.83:2096#🇺🇸US←ALL-电信-15ms-5.68MB/s-DC-fast-V4-CNH-63-U100\n"
      "181.214.1.143:2053#🇩🇪DE←DE-联通-15ms-5.11MB/s-fast-CNS-U86\n"
      "45.32.10.99:8080#🇺🇸US←ALL-电信-15ms-5.00MB/s-DC-fast-U99\n"
      "45.32.10.20:443#🇺🇸US←ALL-移动-15ms-5.00MB/s-DC-fast\n")
out = agg.parse_relay_xiaobei(xb, "小贝验证")
check("xiaobei 8080 被白名单过滤",
      all(":8080" not in ln for ln in out))
check("xiaobei 白名单内保留", len(out) == 3)
check("xiaobei U 降序 + 无 U 垫底",
      [ln.split("#")[1].split(" ")[0] for ln in out] == ["US", "DE", "US"]
      and out[0].startswith("208.103.161.83:2096")
      and out[1].startswith("181.214.1.143:2053")
      and out[2].startswith("45.32.10.20:443"))

# 5) AutoSubFBot：混合池只留非 CF 条目，# 后两位即地区码
out = agg.parse_relay_autosub(
    "23.27.48.235:8443#HK›HKG天诚🌐官方🌐交流🌐群组™：@zyssadmin\n"
    "104.16.0.1:443#US›IAD天诚🌐官方🌐分享🌐群组™：@AutoSubFBot\n"
    "69.8.134.204:8443#HK›LAX天诚🌐官方🌐更新🌐群组™：@AutoSubFBot\n",
    "天诚中转")
check("autosub 只留非 CF", len(out) == 2
      and all(not ln.startswith("104.16.") for ln in out))
check("autosub 地区取 colo 实测机房国（v1.38 起，不取标签）",
      "23.27.48.235:8443#HK [天诚中转]" in out
      and "69.8.134.204:8443#US [天诚中转]" in out)

# 6) relay dedupe 按 IP:端口：同地址不同来源标签只留第一条
merged = agg.dedupe(["43.153.78.145:443#JP [CM中转]",
                     "43.153.78.145:443#JP [IPDB中转]",
                     "43.153.78.145:8443#JP [CM中转]"])
check("relay dedupe 按 IP:端口", merged == ["43.153.78.145:443#JP [CM中转]",
                                            "43.153.78.145:8443#JP [CM中转]"])

# 7) WARP：裸 IPv4 / 域名行统一补 443，自带端口保留
out = agg.parse_warp("162.159.192.1\nengage.cloudflareclient.com\n"
                     "162.159.193.10:8443\n")
check("warp 裸行补 443", out == [
    "162.159.192.1:443#WARP [WARP优选 · BestCF]",
    "engage.cloudflareclient.com:443#WARP [WARP优选 · BestCF]",
    "162.159.193.10:8443#WARP [WARP优选 · BestCF]"])

# 8) 2026-12-12 新增七源解析（样例按各源真实格式造）
out = agg.parse_relay_barecc("68.183.9.103\n104.16.0.1\n", "万物中转", "NL")
check("barecc 裸IP补443+剔CF段", out == ["68.183.9.103:443#NL [万物中转]"])
out = agg.parse_relay_baregeo("2.7.113.69\n104.16.0.1\n9.9.9.9\n",
                              "NiREvil中转·注册地",
                              lambda ip: ("US", "x") if ip.startswith("2.") else None)
check("baregeo 注册地补标+查不到丢弃",
      out == ["2.7.113.69:443#US [NiREvil中转·注册地]"])
out = agg.parse_relay_cbjson(
    '[{"ip":"91.215.154.88","port":443,"country":"BG"},'
    '{"ip":"45.32.10.99","port":8080,"country":"US"}]', "CB中转")
check("cbjson 白名单端口", out == ["91.215.154.88:443#BG [CB中转]"])
out = agg.parse_relay_qianqi("47.57.181.17:443#US-tcp42ms-tls651ms\n",
                             "千启中转")
check("qianqi 地区码", out == ["47.57.181.17:443#US [千启中转]"])
out = agg.parse_relay_rxcsv(
    "77.221.157.32,443,DE,AEZA\n47.253.87.21,52315,US,Alibaba\n", "RX中转")
check("rxcsv 怪端口丢弃", out == ["77.221.157.32:443#DE [RX中转]"])
out = agg.parse_relay_kafemars(
    "美国：\n38.58.108.84\n新加坡：\n103.195.191.121\n# 说明\n",
    "KafeMars中转")
check("kafemars 中文标题分段", out == ["38.58.108.84:443#US [KafeMars中转]",
                                       "103.195.191.121:443#SG [KafeMars中转]"])
check("xiaobei 源已停用但解析器保留",
      all(src["kind"] != "xiaobei" for src in agg.RELAY_SOURCES)
      and "xiaobei" in agg.RELAY_PARSERS)

# 9) 2026-12-12 v1.38 新增五源 + 天诚 colo 优先 + 优先级表
out = agg.parse_relay_emilia(
    "146.70.131.99,443,AE,M247 Europe\n45.32.10.99,8080,US,Vultr\n"
    "104.16.0.1,443,US,CF\n", "Emilia中转")
check("emilia CSV+端口白名单+剔CF段", out == ["146.70.131.99:443#AE [Emilia中转]"])
out = agg.parse_relay_farel(
    "IP,Colo,Region\n129.146.109.177,LAX,North_America\n"
    "129.146.1.1,XXX,Nowhere\n", "Farel中转")
check("farel colo→国家+未知colo丢弃", out == ["129.146.109.177:443#US [Farel中转]"])
out = agg.parse_relay_wwuyi("152.67.125.174#AU澳大利亚\n", "Wwuyi中转")
check("wwuyi 代码+中文名", out == ["152.67.125.174:443#AU [Wwuyi中转]"])
out = agg.parse_relay_barecc("107.149.33.183:443\n154.21.206.231\n",
                             "家宽中转", "US")
check("barecc 带端口保留/裸IP补443",
      out == ["107.149.33.183:443#US [家宽中转]",
              "154.21.206.231:443#US [家宽中转]"])
out = agg.parse_relay_autosub(
    "69.8.134.204:8443#HK›LAX天诚\n23.27.0.160:8443#HK›HKG天诚\n",
    "天诚中转")
check("天诚 colo实测优先于标签",
      out == ["69.8.134.204:8443#US [天诚中转]",
              "23.27.0.160:8443#HK [天诚中转]"])
check("注册地补标优先级垫底",
      agg.RELAY_TAG_PRIO["NiREvil中转·注册地"] > agg.RELAY_TAG_PRIO["CM中转"]
      and agg.RELAY_TAG_PRIO["IPDB中转·注册地"] > agg.RELAY_TAG_PRIO["万物中转"]
      and agg.RELAY_TAG_PRIO["CB中转"] < agg.RELAY_TAG_PRIO["Emilia中转"])
check("kafemars 源已停用但解析器保留",
      all(src["kind"] != "kafemars" for src in agg.RELAY_SOURCES)
      and "kafemars" in agg.RELAY_PARSERS)
check("中转源共十四", len(agg.RELAY_SOURCES) == 14)

print(f"\nTOTAL pass={PASS} fail=0")

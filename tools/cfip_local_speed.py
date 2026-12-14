#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
YM 优选 IP · 本机真实下载测速（借鉴 cfscan 的 SNI 直连测速法）

为什么要本机跑：浏览器不许网页直连裸 IP 测下载（证书对不上、也改不了
SNI），站内「本地测速」只能测握手耗时。本脚本在你自己的电脑/手机
（Termux 等）上跑：对每个候选 IP 直接建 TLS 连接、SNI 写
speed.cloudflare.com，再真实下载一段数据算带宽，并从响应头 cf-ray
读出这次连接实际落到的机房（colo）。

测到的是你当前网络路径的真实结果：下载速度 + 实测落地机房。
colo 属于「实测落地」一档（路径相关，换网络可能变），不等于中转
服务器的出口地区；站内三档标签（出口实测 > 实测落地 > 注册地补标）
里，它只能覆盖/核对「实测落地」这一档，不能拿去改出口标注。

用法（纯 Python 标准库，零依赖，Python 3.8+）：
  python3 cfip_local_speed.py 104.16.0.1 172.64.0.1
  python3 cfip_local_speed.py -f 清单.txt            # 每行一个 IP，
                                                     # 带 #地区/端口后缀也认
  python3 cfip_local_speed.py -f 清单.txt --bytes 5000000 --top 20
  python3 cfip_local_speed.py -f 清单.txt --csv 结果.csv
  cat 清单.txt | python3 cfip_local_speed.py -

每条还会先做 3 次 TCP 握手采样（--samples 可调，1=只测一次），
报 P50 延迟、抖动（max-min）与握手失败率——单次握手快不等于稳，
抖动大/失败率高的 IP 排前面也容易卡（借鉴多采样排序口径）。
注意：每条默认下载 2 MB，测 100 条约吃 200 MB 流量，手机流量慎用，
可用 --bytes 500000 调小（太小测速不准）。开着代理测的是经代理的
路径，想测直连先关代理。并发默认 4，太高会互相抢带宽、结果失真。
"""
import argparse
import concurrent.futures
import csv
import json
import ipaddress
import re
import socket
import ssl
import sys
import time

HOST = "speed.cloudflare.com"


def parse_targets(lines):
    """从清单行里抽 IP（容忍 #地区、:端口、空格、域名行跳过）。"""
    out, seen = [], set()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        m = re.search(r"\[([0-9a-fA-F:]+)\]", line) or \
            re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line) or \
            re.search(r"\b([0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})\b", line)
        if not m:
            continue
        try:
            ip = str(ipaddress.ip_address(m.group(1)))
        except ValueError:
            continue
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def tcp_stats(samples_ms, total):
    """由成功的握手耗时算 P50/抖动/失败率；全失败时延迟字段为 None。"""
    if not samples_ms:
        return {"tcp_ms": None, "tcp_jitter_ms": None,
                "tcp_loss_pct": 100.0 if total else None}
    v = sorted(samples_ms)
    n = len(v)
    p50 = v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2
    return {"tcp_ms": round(p50),
            "tcp_jitter_ms": round(v[-1] - v[0]),
            "tcp_loss_pct": round((total - n) * 100.0 / total, 1)
            if total else None}


def probe_tcp(ip, port, timeout, samples):
    """连做 samples 次 TCP 握手采样（只握手不下载，流量可忽略）。"""
    got = []
    for _ in range(max(1, samples)):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                got.append((time.perf_counter() - t0) * 1000)
        except OSError:
            pass
    return tcp_stats(got, max(1, samples))


def measure(ip, nbytes=2_000_000, timeout=12.0, host=HOST, port=443,
            insecure=False, samples=3):
    """对单个 IP 做 TCP 多采样 + SNI 直连真实下载测速，返回 dict。

    tcp_ms 为采样 P50（兼容旧字段），另带 tcp_jitter_ms 抖动与
    tcp_loss_pct 握手失败率。"""
    r = {"ip": ip, "tcp_ms": None, "tcp_jitter_ms": None,
         "tcp_loss_pct": None, "mbps": None, "colo": "",
         "bytes": 0, "ok": False, "error": ""}
    r.update(probe_tcp(ip, port, timeout, samples))
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
        ctx = ssl._create_unverified_context() if insecure \
            else ssl.create_default_context()
        with ctx.wrap_socket(raw, server_hostname=host) as ss:
            ss.settimeout(timeout)
            req = ("GET /__down?bytes=%d HTTP/1.1\r\nHost: %s\r\n"
                   "User-Agent: ym-cfip-local-speed\r\n"
                   "Connection: close\r\n\r\n" % (nbytes, host))
            t1 = time.perf_counter()
            ss.sendall(req.encode())
            buf = b""
            head_done = False
            body = 0
            while True:
                chunk = ss.recv(65536)
                if not chunk:
                    break
                if not head_done:
                    buf += chunk
                    if b"\r\n\r\n" in buf:
                        head, rest = buf.split(b"\r\n\r\n", 1)
                        head_done = True
                        body += len(rest)
                        text = head.decode("iso-8859-1", "ignore")
                        m = re.search(r"cf-ray:\s*[0-9a-f]+-([A-Z]{3})",
                                      text, re.I)
                        if m:
                            r["colo"] = m.group(1).upper()
                        m = re.search(r"cf-meta-colo:\s*([A-Z]{3})",
                                      text, re.I)
                        if m and not r["colo"]:
                            r["colo"] = m.group(1).upper()
                        if not re.search(r"HTTP/1\.[01] 200", text):
                            r["error"] = "HTTP 非 200：" + \
                                text.splitlines()[0][:60]
                            return r
                else:
                    body += len(chunk)
                if body >= nbytes:
                    break
            dt = time.perf_counter() - t1
            r["bytes"] = body
            if body > 0 and dt > 0:
                r["mbps"] = round(body * 8 / dt / 1e6, 2)
                r["ok"] = True
            else:
                r["error"] = "没下到数据"
    except Exception as e:  # 单条失败不拖垮整批，如实记原因
        r["error"] = "%s: %s" % (type(e).__name__, str(e)[:80])
    return r


def main(argv=None):
    ap = argparse.ArgumentParser(description="本机 SNI 直连真实下载测速")
    ap.add_argument("targets", nargs="*", help="IP，可多个；- 表示读标准输入")
    ap.add_argument("-f", "--file", help="清单文件（每行一个 IP）")
    ap.add_argument("--bytes", type=int, default=2_000_000,
                    help="每条下载字节数（默认 2000000）")
    ap.add_argument("--workers", type=int, default=4, help="并发（默认 4）")
    ap.add_argument("--samples", type=int, default=3,
                    help="TCP 握手采样次数，算 P50/抖动/失败率（默认 3）")
    ap.add_argument("--timeout", type=float, default=12.0)
    ap.add_argument("--top", type=int, default=0, help="只显示最快 N 条")
    ap.add_argument("--csv", help="结果另存 CSV 文件")
    ap.add_argument("--json", help="结果另存 JSON 文件")
    args = ap.parse_args(argv)

    lines = []
    if args.file:
        with open(args.file, encoding="utf-8", errors="ignore") as f:
            lines += f.read().splitlines()
    for t in args.targets:
        if t == "-":
            lines += sys.stdin.read().splitlines()
        else:
            lines.append(t)
    ips = parse_targets(lines)
    if not ips:
        print("没找到可测的 IP。用法见 --help。", file=sys.stderr)
        return 2
    print("共 %d 条，每条下载 %.1f MB，约吃流量 %.0f MB，开始测……"
          % (len(ips), args.bytes / 1e6, len(ips) * args.bytes / 1e6))
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, args.workers)) as ex:
        results = list(ex.map(
            lambda ip: measure(ip, args.bytes, args.timeout,
                           samples=args.samples), ips))
    results.sort(key=lambda r: (not r["ok"], -(r["mbps"] or 0)))
    shown = results[:args.top] if args.top else results
    print("%-42s %8s %8s %8s %10s %6s  %s" % (
        "IP", "P50 ms", "抖动 ms", "失败%", "Mbps", "colo", "备注"))
    for r in shown:
        print("%-42s %8s %8s %8s %10s %6s  %s" % (
            r["ip"], r["tcp_ms"] if r["tcp_ms"] is not None else "-",
            r["tcp_jitter_ms"] if r["tcp_jitter_ms"] is not None else "-",
            r["tcp_loss_pct"] if r["tcp_loss_pct"] is not None else "-",
            r["mbps"] if r["mbps"] is not None else "-",
            r["colo"] or "-", "" if r["ok"] else r["error"]))
    ok = [r for r in results if r["ok"]]
    print("测通 %d/%d。colo 是这次连接的实测落地机房（换网络可能变），"
          "只作「实测落地」核对，不代表中转出口地区。" % (len(ok), len(results)))
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=["ip", "tcp_ms", "tcp_jitter_ms",
                                              "tcp_loss_pct", "mbps",
                                              "colo", "bytes", "ok", "error"])
            w.writeheader()
            w.writerows(results)
        print("CSV 已存：" + args.csv)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=1)
        print("JSON 已存：" + args.json)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

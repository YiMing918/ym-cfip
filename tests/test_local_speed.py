#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/cfip_local_speed.py 的本地替身测试（无外网依赖）：
清单解析 + 本地 TLS mock 服务器真下载测速 + colo 解析 + 失败如实记。"""
import importlib.util
import os
import re
import socket
import ssl
import subprocess
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "cfip_local_speed", os.path.join(ROOT, "tools", "cfip_local_speed.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

# 清单解析：容忍 #地区 / :端口 / IPv6 方括号，去重，域名与坏 IP 跳过
got = m.parse_targets(["104.16.0.1#US", "1.2.3.4:443", "[2606:4700::1]#HK",
                       "example.com", "999.1.1.1", "104.16.0.1", ""])
assert got == ["104.16.0.1", "1.2.3.4", "2606:4700::1"], got

# 本地 TLS mock：回 CF-RAY 带 colo + 定长 body
tmp = tempfile.mkdtemp()
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", tmp + "/k.pem", "-out", tmp + "/c.pem",
                "-days", "1", "-nodes", "-subj", "/CN=localhost"],
               capture_output=True, check=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(tmp + "/c.pem", tmp + "/k.pem")
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(5)
port = srv.getsockname()[1]


def serve():
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return

        def handle(c):
            try:
                ss = ctx.wrap_socket(c, server_side=True)
                req = ss.recv(4096).decode()
                n = int(re.search(r"bytes=(\d+)", req).group(1))
                ss.sendall(("HTTP/1.1 200 OK\r\nCF-RAY: abc123-HKG\r\n"
                            "Content-Length: %d\r\n\r\n" % n).encode()
                           + b"x" * n)
                ss.close()
            except Exception:
                pass
        threading.Thread(target=handle, args=(c,), daemon=True).start()


threading.Thread(target=serve, daemon=True).start()
r = m.measure("127.0.0.1", nbytes=500000, host="localhost", port=port,
              insecure=True)
assert r["ok"] and r["colo"] == "HKG" and r["bytes"] == 500000 \
    and r["mbps"] > 0 and r["tcp_ms"] is not None, r

# 连不上：如实记失败原因，不假装可用
r2 = m.measure("127.0.0.1", nbytes=1000, host="localhost", port=9,
               insecure=True, timeout=2)
assert not r2["ok"] and r2["error"], r2

# 多采样统计：P50/抖动/失败率口径
st = m.tcp_stats([10.0, 30.0, 20.0], 4)
assert st == {"tcp_ms": 20, "tcp_jitter_ms": 20, "tcp_loss_pct": 25.0}, st
st = m.tcp_stats([], 3)
assert st["tcp_ms"] is None and st["tcp_loss_pct"] == 100.0, st
# 真测带采样字段：本地 mock 握手全通，失败率 0、抖动有数
assert r["tcp_loss_pct"] == 0.0 and r["tcp_jitter_ms"] is not None, r
# 连不上：失败率 100，不假装
assert r2["tcp_loss_pct"] == 100.0 and r2["tcp_ms"] is None, r2

print("test_local_speed: 全部通过")

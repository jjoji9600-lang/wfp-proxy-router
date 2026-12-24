#!/usr/bin/env python3
"""
OR（或关系）真机 4 象限实测脚本：
在不修改本机 Clash（SOCKS5/Mixed 端口 + TUN）的前提下，验证：
  配置：--process curl.exe --domains github.com（进程 OR 域名）
    1. 仅命中进程:     curl.exe   -> https://www.baidu.com  (预期 PROXY:PROC)
    2. 仅命中域名:     python.exe -> https://github.com     (预期 PROXY:DOMAIN)
    3. 进程+域名双命中: curl.exe   -> https://github.com     (预期 PROXY:BOTH)
    4. 均未命中:       python.exe -> https://www.baidu.com  (预期 DIRECT)
同时验证：无 WINDIVERT_LAYER_SOCKET err=87 警告、非 verbose 下无 verge-mihomo 刷屏、requests.csv 完整落盘。
"""

import argparse
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
BUILD_DIR = os.path.join(PROJECT_ROOT, "build")
CURL_EXE = r"C:\Windows\System32\curl.exe"


def run_curl(url: str, timeout: int = 12) -> str:
    cmd = [
        CURL_EXE,
        "--noproxy", "*",
        "-sS",
        "-o", "NUL",
        "-w", "HTTP=%{http_code} remote=%{remote_ip} time=%{time_total}s",
        "--max-time", str(timeout),
        url,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = proc.stdout.strip()
    err = proc.stderr.strip()
    return f"rc={proc.returncode} {out}" + (f" err={err}" if err else "")


def run_python_https(host: str, timeout: int = 12) -> str:
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
        remote_ip = infos[0][4][0]
        ctx = ssl.create_default_context()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout)
            raw.connect((remote_ip, 443))
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: wfp-proxy-router-v030\r\n\r\n"
                tls.sendall(req.encode("ascii"))
                first_chunk = tls.recv(256).decode("latin-1", errors="replace")
                status_line = first_chunk.split("\r\n", 1)[0]
        elapsed = time.perf_counter() - t0
        return f"OK remote={remote_ip} status='{status_line}' time={elapsed:.3f}s"
    except Exception as exc:
        elapsed = time.perf_counter() - t0
        return f"ERR {type(exc).__name__}: {exc} time={elapsed:.3f}s"


def main() -> int:
    parser = argparse.ArgumentParser(description="WFP Proxy Router OR 路由真机 4 象限实测")
    parser.add_argument("--proxy", default="127.0.0.1:9988", help="上游 SOCKS5 代理地址")
    parser.add_argument("--listen-port", default="34011", help="本地透明监听端口（默认避开 UI 的 34010）")
    args = parser.parse_args()

    src_exe = os.path.join(BUILD_DIR, "wfp_proxy_poc.exe")
    if not os.path.exists(src_exe):
        print(f"[ERR] 找不到 {src_exe}")
        return 1

    run_dir = tempfile.mkdtemp(prefix="wfp_proxy_v030_")
    try:
        for fname in ("wfp_proxy_poc.exe", "WinDivert.dll", "WinDivert64.sys"):
            shutil.copy2(os.path.join(BUILD_DIR, fname), os.path.join(run_dir, fname))
        poc_exe = os.path.join(run_dir, "wfp_proxy_poc.exe")
        csv_path = os.path.join(run_dir, "requests.csv")

        proc = subprocess.Popen(
            [
                poc_exe,
                "--process", "curl.exe",
                "--domains", "github.com",
                "--proxy", args.proxy,
                "--listen-port", args.listen_port,
                "--record-file", csv_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        lines: list[str] = []
        t = threading.Thread(target=lambda: [lines.append(ln.rstrip("\r\n")) for ln in proc.stdout], daemon=True)
        t.start()

        cases = [
            ("Q1 [仅命中进程 -> 预期 PROXY:PROC] curl.exe -> https://www.baidu.com",
             lambda: run_curl("https://www.baidu.com")),
            ("Q2 [仅命中域名 -> 预期 PROXY:DOMAIN] python.exe -> github.com",
             lambda: run_python_https("github.com")),
            ("Q3 [进程+域名双命中 -> 预期 PROXY:BOTH] curl.exe -> https://github.com",
             lambda: run_curl("https://github.com")),
            ("Q4 [均未命中 -> 预期 DIRECT] python.exe -> www.baidu.com",
             lambda: run_python_https("www.baidu.com")),
        ]

        try:
            time.sleep(1.2)
            for label, fn in cases:
                mark = len(lines)
                res = fn()
                time.sleep(0.4)
                print(f"\n--- {label} ---", flush=True)
                print(f"客户端结果: {res}", flush=True)
                for ln in lines[mark:]:
                    print(f"  {ln}", flush=True)
        finally:
            try:
                proc.send_signal(signal.CTRL_BREAK_EVENT)
                proc.wait(timeout=3)
            except Exception:
                proc.terminate()
                proc.wait(timeout=3)
            t.join(timeout=2)

        all_text = "\n".join(lines)
        print("\n=== 关键断言汇总 ===", flush=True)
        checks = [
            ("无 WINDIVERT_LAYER_SOCKET err=87 警告", "err=87" not in all_text),
            ("无 verge-mihomo 刷屏", "verge-mihomo.exe" not in all_text),
            ("命中 PROXY:PROC", "[PROXY:PROC]" in all_text),
            ("命中 PROXY:DOMAIN", "[PROXY:DOMAIN]" in all_text),
            ("命中 PROXY:BOTH", "[PROXY:BOTH]" in all_text),
            ("命中 DIRECT", "[DIRECT]" in all_text),
            ("requests.csv 已生成", os.path.exists(csv_path)),
        ]
        failed = 0
        for name, ok in checks:
            print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)
            if not ok:
                failed += 1
        return 0 if failed == 0 else 1
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

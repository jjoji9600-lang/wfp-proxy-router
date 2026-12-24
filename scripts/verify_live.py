#!/usr/bin/env python3
"""
真机对照实测脚本：在不修改本机 Clash（SOCKS5/Mixed 端口 + TUN）的前提下，
验证 wfp_proxy_poc.exe 的 IPv4 + IPv6 + QUIC 拦截 + 进程引流 + 域名引流效果。

用法：
  python scripts/verify_live.py --proxy 127.0.0.1:9988 --listen-port 34010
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


def run_curl(url: str, ipv4_only: bool = False, timeout: int = 12) -> str:
    """使用 curl.exe 请求目标 URL，禁用代理环境变量避免干扰透明引流结论。"""
    cmd = [CURL_EXE]
    if ipv4_only:
        cmd.append("-4")
    cmd += [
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
    """使用原生 Python IPv4 socket + TLS (SNI) 发送 HEAD 请求。"""
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
        remote_ip = infos[0][4][0]
        ctx = ssl.create_default_context()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout)
            raw.connect((remote_ip, 443))
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: wfp-proxy-router-verify\r\n\r\n"
                tls.sendall(req.encode("ascii"))
                first_chunk = tls.recv(256).decode("latin-1", errors="replace")
                status_line = first_chunk.split("\r\n", 1)[0]
        elapsed = time.perf_counter() - t0
        return f"OK remote={remote_ip} status='{status_line}' time={elapsed:.3f}s"
    except Exception as exc:
        elapsed = time.perf_counter() - t0
        return f"ERR {type(exc).__name__}: {exc} time={elapsed:.3f}s"


def start_poc(poc_exe: str, proxy_addr: str, listen_port: str, process_list: str, domains_list: str, record_file: str):
    cmd = [
        poc_exe,
        "--process", process_list,
        "--domains", domains_list,
        "--proxy", proxy_addr,
        "--listen-port", listen_port,
        "--record-file", record_file,
        "--verbose",
    ]
    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        creationflags=creationflags,
    )
    lines: list[str] = []

    def reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line.rstrip("\r\n"))

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    return proc, lines, t


def stop_poc(proc: subprocess.Popen, t: threading.Thread) -> None:
    if proc.poll() is not None:
        t.join(timeout=2)
        return
    try:
        proc.send_signal(signal.CTRL_BREAK_EVENT)
        proc.wait(timeout=3)
    except Exception:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
            proc.wait(timeout=3)
    t.join(timeout=2)


def run_round(poc_exe: str, proxy_addr: str, listen_port: str, record_file: str, title: str, proc_wl: str, domains_wl: str, cases) -> None:
    print(f"\n==================== {title} ====================", flush=True)
    proc, lines, t = start_poc(poc_exe, proxy_addr, listen_port, proc_wl, domains_wl, record_file)
    try:
        time.sleep(1.2)
        if proc.poll() is not None:
            print(f"[ERR] wfp_proxy_poc.exe 启动失败 rc={proc.returncode}", flush=True)
            print("\n".join(lines), flush=True)
            return

        for label, fn in cases:
            mark = len(lines)
            result = fn()
            time.sleep(0.35)
            new_logs = lines[mark:]
            print(f"\n--- {label} ---", flush=True)
            print(f"客户端结果: {result}", flush=True)
            if new_logs:
                print("PoC 增量日志:", flush=True)
                for ln in new_logs:
                    print(f"  {ln}", flush=True)
            else:
                print("PoC 增量日志: (无)", flush=True)
    finally:
        stop_poc(proc, t)
        print(f"[清理] wfp_proxy_poc.exe 已退出 (rc={proc.returncode})", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="WFP Proxy Router 真机对照实测脚本")
    parser.add_argument("--proxy", default="127.0.0.1:9988", help="上游 SOCKS5 代理地址（默认 127.0.0.1:9988）")
    parser.add_argument("--listen-port", default="34010", help="本地透明监听端口（默认 34010）")
    args = parser.parse_args()

    src_exe = os.path.join(BUILD_DIR, "wfp_proxy_poc.exe")
    if not os.path.exists(src_exe):
        print(f"[ERR] 找不到 {src_exe}，请先运行 scripts/build.ps1")
        return 1

    # 拷贝到系统临时目录运行，规避部分工作目录 ACL 对 OpenSCManagerW 的限制
    run_dir = tempfile.mkdtemp(prefix="wfp_proxy_verify_")
    try:
        for fname in ("wfp_proxy_poc.exe", "WinDivert.dll", "WinDivert64.sys"):
            shutil.copy2(os.path.join(BUILD_DIR, fname), os.path.join(run_dir, fname))
        poc_exe = os.path.join(run_dir, "wfp_proxy_poc.exe")
        csv_path = os.path.join(run_dir, "requests.csv")

        run_round(
            poc_exe, args.proxy, args.listen_port, csv_path,
            "第一轮(双栈IPv4+IPv6+QUIC拦截+全量观测): 白名单=curl.exe, 代理域名=google.com",
            "curl.exe",
            "google.com",
            [
                ("Case 1A [默认双栈, 验证IPv6 PROXY] curl.exe -> https://www.google.com",
                 lambda: run_curl("https://www.google.com", ipv4_only=False)),
                ("Case 1B [显式-4, 验证IPv4 PROXY] curl.exe -4 -> https://www.google.com",
                 lambda: run_curl("https://www.google.com", ipv4_only=True)),
                ("Case 1C [命中进程+未命中域名 DIRECT] curl.exe -> https://www.baidu.com",
                 lambda: run_curl("https://www.baidu.com", ipv4_only=False)),
                ("Case 1D-1 [未命中进程 BYPASS观测] python.exe -> www.google.com",
                 lambda: run_python_https("www.google.com")),
                ("Case 1D-2 [未命中进程 BYPASS观测] python.exe -> www.baidu.com",
                 lambda: run_python_https("www.baidu.com")),
            ],
        )

        print("\n==================== CSV 记录文件核验 ====================", flush=True)
        if os.path.exists(csv_path):
            with open(csv_path, "rb") as f:
                raw = f.read()
            has_bom = raw.startswith(b"\xef\xbb\xbf")
            text = raw.decode("utf-8-sig", errors="replace")
            rows = [ln for ln in text.splitlines() if ln.strip()]
            print(f"CSV exists=True, UTF8-BOM={has_bom}, rows={len(rows)}", flush=True)
            for ln in rows:
                print(f"  {ln}", flush=True)
        else:
            print("[ERR] requests.csv 未生成", flush=True)
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())

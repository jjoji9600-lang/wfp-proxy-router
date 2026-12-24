#!/usr/bin/env python3
"""
极简本地模拟 SOCKS5 服务器（无认证，支持 IPv4 与 DOMAINNAME）。
用途：在不触碰本机 Clash 的情况下，独立验证 wfp_proxy_poc.exe 或 test_core.exe 的引流与 SOCKS5 转发。

示例：
  # 转发模式（按真实目标或指定 --remap-host/--remap-port 转发，打印每条收到的域名）
  python mock_socks5.py --port 34099

  # 自测映射模式（把指定域名映射到本机 echo 服务）
  python mock_socks5.py --port 34099 --remap-host 127.0.0.1 --remap-port 34098
"""

import argparse
import ipaddress
import socket
import struct
import threading


def recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(16384)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(conn: socket.socket, remap_host: str | None, remap_port: int | None) -> None:
    upstream = None
    try:
        # 1. 认证方法协商
        ver, nmethods = recv_exact(conn, 2)
        if ver != 5:
            return
        methods = recv_exact(conn, nmethods)
        if 0 not in methods:
            conn.sendall(b"\x05\xff")
            return
        conn.sendall(b"\x05\x00")

        # 2. 读取 CONNECT 请求
        ver, cmd, _rsv, atyp = recv_exact(conn, 4)
        if ver != 5 or cmd != 1:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return

        if atyp == 1:  # IPv4
            target_host = str(ipaddress.IPv4Address(recv_exact(conn, 4)))
            atyp_name = "IPv4"
        elif atyp == 3:  # DOMAINNAME
            dlen = recv_exact(conn, 1)[0]
            target_host = recv_exact(conn, dlen).decode("utf-8", errors="replace")
            atyp_name = "DOMAIN"
        elif atyp == 4:  # IPv6
            target_host = str(ipaddress.IPv6Address(recv_exact(conn, 16)))
            atyp_name = "IPv6"
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return

        target_port = struct.unpack("!H", recv_exact(conn, 2))[0]

        connect_host = remap_host if remap_host else target_host
        connect_port = remap_port if remap_port else target_port
        print(
            f"[MOCK-SOCKS5] CONNECT {atyp_name} {target_host}:{target_port}"
            + (f" -> remapped to {connect_host}:{connect_port}" if remap_host or remap_port else ""),
            flush=True,
        )

        upstream = socket.create_connection((connect_host, connect_port), timeout=8)
        # 3. 返回成功响应 (BND.ADDR = 0.0.0.0:0)
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

        t = threading.Thread(target=pipe, args=(upstream, conn), daemon=True)
        t.start()
        pipe(conn, upstream)
        t.join(timeout=2)
    except Exception as exc:
        print(f"[MOCK-SOCKS5] error: {exc}", flush=True)
        try:
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        except OSError:
            pass
    finally:
        if upstream is not None:
            upstream.close()
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="极简本地模拟 SOCKS5 服务器")
    parser.add_argument("--listen", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=34099, help="监听端口（默认 34099）")
    parser.add_argument("--remap-host", default=None, help="可选：将所有目标重定向到指定主机")
    parser.add_argument("--remap-port", type=int, default=None, help="可选：将所有目标重定向到指定端口")
    args = parser.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.listen, args.port))
    srv.listen(64)
    print(f"[MOCK-SOCKS5] listening on {args.listen}:{args.port}", flush=True)

    try:
        while True:
            conn, _addr = srv.accept()
            threading.Thread(
                target=handle_client,
                args=(conn, args.remap_host, args.remap_port),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()


if __name__ == "__main__":
    main()

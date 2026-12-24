#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace wfp_poc {

// SOCKS5 目标地址类型 (RFC 1928)
enum class Socks5Atyp : uint8_t {
    Ipv4 = 0x01,
    Domain = 0x03,
    Ipv6 = 0x04
};

// 完整发送指定长度数据
inline bool SendAll(SOCKET s, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = send(s, reinterpret_cast<const char*>(data + sent),
                     static_cast<int>(len - sent), 0);
        if (n <= 0) {
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

// 完整接收指定长度数据
inline bool RecvExact(SOCKET s, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = recv(s, reinterpret_cast<char*>(buf + got),
                     static_cast<int>(len - got), 0);
        if (n <= 0) {
            return false;
        }
        got += static_cast<size_t>(n);
    }
    return true;
}

// 为连接套接字设置收发超时（毫秒）
inline void SetSocketTimeout(SOCKET s, DWORD timeoutMs) {
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));
}

// 纯函数：构造 RFC 1928 SOCKS5 CONNECT 请求报文字节序列
inline bool BuildSocks5ConnectRequest(const std::string& targetHost,
                                      uint16_t targetPort,
                                      Socks5Atyp atyp,
                                      std::vector<uint8_t>& outBytes,
                                      std::string& errMsg) {
    outBytes.clear();
    errMsg.clear();

    if (targetPort == 0) {
        errMsg = "SOCKS5 目标端口不能为 0";
        return false;
    }

    outBytes.push_back(0x05);  // VER
    outBytes.push_back(0x01);  // CMD = CONNECT
    outBytes.push_back(0x00);  // RSV
    outBytes.push_back(static_cast<uint8_t>(atyp));

    switch (atyp) {
        case Socks5Atyp::Domain: {
            if (targetHost.empty() || targetHost.size() > 255) {
                errMsg = "SOCKS5 目标域名长度非法";
                outBytes.clear();
                return false;
            }
            outBytes.push_back(static_cast<uint8_t>(targetHost.size()));
            outBytes.insert(outBytes.end(), targetHost.begin(), targetHost.end());
            break;
        }
        case Socks5Atyp::Ipv4: {
            IN_ADDR ipv4{};
            if (inet_pton(AF_INET, targetHost.c_str(), &ipv4) != 1) {
                errMsg = "SOCKS5 目标 IPv4 地址格式非法: " + targetHost;
                outBytes.clear();
                return false;
            }
            const uint8_t* p = reinterpret_cast<const uint8_t*>(&ipv4.S_un.S_addr);
            outBytes.insert(outBytes.end(), p, p + 4);
            break;
        }
        case Socks5Atyp::Ipv6: {
            IN6_ADDR ipv6{};
            if (inet_pton(AF_INET6, targetHost.c_str(), &ipv6) != 1) {
                errMsg = "SOCKS5 目标 IPv6 地址格式非法: " + targetHost;
                outBytes.clear();
                return false;
            }
            outBytes.insert(outBytes.end(), ipv6.u.Byte, ipv6.u.Byte + 16);
            break;
        }
        default:
            errMsg = "SOCKS5 未知地址类型";
            outBytes.clear();
            return false;
    }

    outBytes.push_back(static_cast<uint8_t>((targetPort >> 8) & 0xFF));
    outBytes.push_back(static_cast<uint8_t>(targetPort & 0xFF));
    return true;
}

// 纯函数：解析 RFC 1928 SOCKS5 响应前 4 字节头部（VER, REP, RSV, ATYP）
// 成功时 outTailLen 返回后续需读取的固定字节数；若为 DOMAINNAME 则 outNeedDomainLen=true
inline bool ParseSocks5ReplyHeader(const uint8_t hdr4[4],
                                   size_t& outTailLen,
                                   bool& outNeedDomainLen,
                                   std::string& errMsg) {
    outTailLen = 0;
    outNeedDomainLen = false;
    errMsg.clear();

    if (!hdr4) {
        errMsg = "SOCKS5 响应头为空";
        return false;
    }
    if (hdr4[0] != 0x05) {
        errMsg = "SOCKS5 响应版本不匹配: " + std::to_string(hdr4[0]);
        return false;
    }
    if (hdr4[1] != 0x00) {
        errMsg = "SOCKS5 CONNECT 被拒绝，REP=" + std::to_string(hdr4[1]);
        return false;
    }

    switch (hdr4[3]) {
        case 0x01:  // IPv4(4) + Port(2)
            outTailLen = 6;
            return true;
        case 0x03:  // DomainLen(1) + Domain + Port(2)
            outNeedDomainLen = true;
            outTailLen = 0;
            return true;
        case 0x04:  // IPv6(16) + Port(2)
            outTailLen = 18;
            return true;
        default:
            errMsg = "SOCKS5 未知绑定地址类型 ATYP=" + std::to_string(hdr4[3]);
            return false;
    }
}

// 连接上游代理 TCP 套接字（自动支持 IPv4/IPv6 上游地址）
inline SOCKET ConnectProxySocket(const std::string& proxyHost,
                                 uint16_t proxyPort,
                                 DWORD timeoutMs,
                                 std::string& errMsg) {
    errMsg.clear();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* res = nullptr;
    const std::string portStr = std::to_string(proxyPort);
    if (getaddrinfo(proxyHost.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
        errMsg = "解析上游代理地址失败: " + proxyHost + ":" + portStr;
        return INVALID_SOCKET;
    }

    int lastErr = 0;
    SOCKET sock = INVALID_SOCKET;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == INVALID_SOCKET) {
            lastErr = WSAGetLastError();
            continue;
        }
        SetSocketTimeout(sock, timeoutMs);
        if (connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) != SOCKET_ERROR) {
            freeaddrinfo(res);
            return sock;
        }
        lastErr = WSAGetLastError();
        closesocket(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    errMsg = "连接上游代理失败 (" + proxyHost + ":" + portStr + "), WSA=" + std::to_string(lastErr);
    return INVALID_SOCKET;
}

// 测试上游 SOCKS5 代理是否可用（无认证问候握手并测量毫秒耗时）
inline bool TestSocks5Proxy(const std::string& proxyHost,
                            uint16_t proxyPort,
                            double& outLatencyMs,
                            std::string& errMsg) {
    outLatencyMs = 0.0;
    errMsg.clear();

    const auto t0 = std::chrono::steady_clock::now();
    SOCKET sock = ConnectProxySocket(proxyHost, proxyPort, 3000, errMsg);
    if (sock == INVALID_SOCKET) {
        return false;
    }

    const uint8_t greet[3] = {0x05, 0x01, 0x00};
    uint8_t methodResp[2] = {0, 0};
    const bool ok = SendAll(sock, greet, sizeof(greet)) &&
                    RecvExact(sock, methodResp, sizeof(methodResp));
    closesocket(sock);
    const auto t1 = std::chrono::steady_clock::now();

    if (!ok) {
        errMsg = "SOCKS5 握手读写失败（请确认端口开启了 SOCKS5 或 Mixed 模式）";
        return false;
    }
    if (methodResp[0] != 0x05 || methodResp[1] != 0x00) {
        errMsg = "代理不支持无认证 SOCKS5 (reply=" +
                 std::to_string(methodResp[0]) + "," + std::to_string(methodResp[1]) + ")";
        return false;
    }

    outLatencyMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
    return true;
}

// 通过无认证 SOCKS5 (RFC 1928) 建立到目标的 TCP 隧道（支持 IPv4 / IPv6 / Domain）
inline SOCKET ConnectViaSocks5Ex(const std::string& proxyHost,
                                 uint16_t proxyPort,
                                 const std::string& targetHost,
                                 uint16_t targetPort,
                                 Socks5Atyp atyp,
                                 std::string& errMsg) {
    errMsg.clear();
    std::vector<uint8_t> req;
    if (!BuildSocks5ConnectRequest(targetHost, targetPort, atyp, req, errMsg)) {
        return INVALID_SOCKET;
    }

    SOCKET sock = ConnectProxySocket(proxyHost, proxyPort, 8000, errMsg);
    if (sock == INVALID_SOCKET) {
        return INVALID_SOCKET;
    }

    // 1. 认证方法协商：VER=5, NMETHODS=1, METHOD=0(NO AUTH)
    const uint8_t greet[3] = {0x05, 0x01, 0x00};
    uint8_t methodResp[2] = {0, 0};
    if (!SendAll(sock, greet, sizeof(greet)) || !RecvExact(sock, methodResp, sizeof(methodResp))) {
        closesocket(sock);
        errMsg = "SOCKS5 认证协商失败";
        return INVALID_SOCKET;
    }
    if (methodResp[0] != 0x05 || methodResp[1] != 0x00) {
        closesocket(sock);
        errMsg = "SOCKS5 代理不支持无认证模式或版本不匹配";
        return INVALID_SOCKET;
    }

    // 2. 发送 CONNECT 请求
    if (!SendAll(sock, req.data(), req.size())) {
        closesocket(sock);
        errMsg = "SOCKS5 发送 CONNECT 请求失败";
        return INVALID_SOCKET;
    }

    // 3. 解析响应头与尾部
    uint8_t respHdr[4] = {0};
    if (!RecvExact(sock, respHdr, sizeof(respHdr))) {
        closesocket(sock);
        errMsg = "SOCKS5 读取 CONNECT 响应头失败";
        return INVALID_SOCKET;
    }

    size_t tailLen = 0;
    bool needDomainLen = false;
    if (!ParseSocks5ReplyHeader(respHdr, tailLen, needDomainLen, errMsg)) {
        closesocket(sock);
        return INVALID_SOCKET;
    }

    if (needDomainLen) {
        uint8_t dlen = 0;
        if (!RecvExact(sock, &dlen, 1)) {
            closesocket(sock);
            errMsg = "SOCKS5 读取绑定域名长度失败";
            return INVALID_SOCKET;
        }
        tailLen = static_cast<size_t>(dlen) + 2;
    }

    std::vector<uint8_t> tail(tailLen);
    if (!RecvExact(sock, tail.data(), tail.size())) {
        closesocket(sock);
        errMsg = "SOCKS5 读取绑定地址负载失败";
        return INVALID_SOCKET;
    }

    SetSocketTimeout(sock, 0);
    return sock;
}

// 兼容旧签名：useDomain=true 使用 DOMAINNAME，否则按 IPv4 处理
inline SOCKET ConnectViaSocks5(const std::string& proxyHost,
                               uint16_t proxyPort,
                               const std::string& targetHost,
                               uint16_t targetPort,
                               bool useDomain,
                               std::string& errMsg) {
    return ConnectViaSocks5Ex(proxyHost, proxyPort, targetHost, targetPort,
                              useDomain ? Socks5Atyp::Domain : Socks5Atyp::Ipv4, errMsg);
}

// 直连原始 IPv4:Port（用于未命中域名规则时的透明放行转发）
inline SOCKET ConnectDirectIpv4(uint32_t dstIpNetOrder,
                                uint16_t dstPortHostOrder,
                                std::string& errMsg) {
    errMsg.clear();
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        errMsg = "创建 IPv4 直连 socket 失败";
        return INVALID_SOCKET;
    }

    SetSocketTimeout(sock, 8000);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.S_un.S_addr = dstIpNetOrder;
    addr.sin_port = htons(dstPortHostOrder);

    if (connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        int wsaErr = WSAGetLastError();
        closesocket(sock);
        errMsg = "直连 IPv4 目标失败, WSA=" + std::to_string(wsaErr);
        return INVALID_SOCKET;
    }

    SetSocketTimeout(sock, 0);
    return sock;
}

// 直连原始 IPv6:Port（用于未命中域名规则时的透明放行转发）
inline SOCKET ConnectDirectIpv6(const uint8_t dstIp[16],
                                uint16_t dstPortHostOrder,
                                std::string& errMsg) {
    errMsg.clear();
    SOCKET sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        errMsg = "创建 IPv6 直连 socket 失败";
        return INVALID_SOCKET;
    }

    SetSocketTimeout(sock, 8000);

    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    std::memcpy(addr.sin6_addr.u.Byte, dstIp, 16);
    addr.sin6_port = htons(dstPortHostOrder);

    if (connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        int wsaErr = WSAGetLastError();
        closesocket(sock);
        errMsg = "直连 IPv6 目标失败, WSA=" + std::to_string(wsaErr);
        return INVALID_SOCKET;
    }

    SetSocketTimeout(sock, 0);
    return sock;
}

}  // namespace wfp_poc

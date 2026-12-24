#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>

namespace wfp_poc {

// IPv6 地址统一采用 16 字节网络字节序存储
using Ipv6Bytes = std::array<uint8_t, 16>;

// 将网络字节序 IPv4 格式化为点分十进制字符串
inline std::string FormatIpv4(uint32_t ipNetOrder) {
    IN_ADDR addr{};
    addr.S_un.S_addr = ipNetOrder;
    char buf[INET_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
        return std::string(buf);
    }
    return "0.0.0.0";
}

// 将网络字节序 IPv6 格式化为标准文本表示
inline std::string FormatIpv6(const Ipv6Bytes& ip) {
    IN6_ADDR addr{};
    std::memcpy(addr.u.Byte, ip.data(), 16);
    char buf[INET6_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET6, &addr, buf, sizeof(buf))) {
        return std::string(buf);
    }
    return "::";
}

// 判断 IPv4 是否为私网 / 回环 / 链路本地 / 组播 / 保留地址
// 注意：保留 198.18.0.0/15（Clash Fake-IP 段）不被跳过，以便透明代理正确命中域名
inline bool IsPrivateOrSpecialIpv4(uint32_t ipNetOrder) {
    const uint32_t h = ntohl(ipNetOrder);
    const uint8_t a = static_cast<uint8_t>((h >> 24) & 0xFF);
    const uint8_t b = static_cast<uint8_t>((h >> 16) & 0xFF);

    if (a == 0 || a == 10 || a == 127) return true;                     // 0/8, 10/8, 127/8
    if (a == 100 && b >= 64 && b <= 127) return true;                   // 100.64/10 (CGNAT)
    if (a == 169 && b == 254) return true;                              // 169.254/16 (Link-Local)
    if (a == 172 && b >= 16 && b <= 31) return true;                    // 172.16/12
    if (a == 192 && b == 168) return true;                              // 192.168/16
    if (a >= 224) return true;                                          // 224/4 (组播/保留/广播)
    return false;
}

// 判断 IPv6 是否为未指定 / 回环 / 链路本地 / 唯一本地(ULA) / 组播 / IPv4-mapped 私网地址
// 注意：保留 2001:2::/48（Clash Fake-IPv6 段）及公网 IPv6 不被跳过
inline bool IsPrivateOrSpecialIpv6(const Ipv6Bytes& ip) {
    bool allZero = true;
    for (uint8_t b : ip) {
        if (b != 0) {
            allZero = false;
            break;
        }
    }
    if (allZero) return true;  // ::

    // ::1 回环
    bool isLoopback = true;
    for (size_t i = 0; i < 15; ++i) {
        if (ip[i] != 0) {
            isLoopback = false;
            break;
        }
    }
    if (isLoopback && ip[15] == 1) return true;

    // fe80::/10 链路本地
    if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) return true;

    // fc00::/7 唯一本地地址 (ULA)
    if ((ip[0] & 0xFE) == 0xFC) return true;

    // ff00::/8 组播
    if (ip[0] == 0xFF) return true;

    // ::ffff:a.b.c.d IPv4-mapped IPv6，递归按 IPv4 规则判定
    bool isV4Mapped = true;
    for (size_t i = 0; i < 10; ++i) {
        if (ip[i] != 0) {
            isV4Mapped = false;
            break;
        }
    }
    if (isV4Mapped && ip[10] == 0xFF && ip[11] == 0xFF) {
        uint32_t v4Net = 0;
        std::memcpy(&v4Net, ip.data() + 12, 4);
        return IsPrivateOrSpecialIpv4(v4Net);
    }

    return false;
}

// IPv4 对称反射 NAT 键与表项
struct NatKeyV4 {
    uint32_t remoteIpNet = 0;
    uint16_t clientPortHost = 0;

    bool operator==(const NatKeyV4& other) const {
        return remoteIpNet == other.remoteIpNet && clientPortHost == other.clientPortHost;
    }
};

struct NatKeyV4Hash {
    size_t operator()(const NatKeyV4& k) const {
        return (static_cast<size_t>(k.remoteIpNet) << 16) ^ static_cast<size_t>(k.clientPortHost);
    }
};

struct NatEntryV4 {
    uint32_t localIpNet = 0;
    uint16_t origDstPortHost = 0;
    uint32_t pid = 0;
    std::string processName;
    bool processMatched = false;  // SYN 阶段是否命中「代理进程」规则
    uint64_t lastSeenMs = 0;
};

// IPv6 对称反射 NAT 键与表项
struct NatKeyV6 {
    Ipv6Bytes remoteIp{};
    uint16_t clientPortHost = 0;

    bool operator==(const NatKeyV6& other) const {
        return remoteIp == other.remoteIp && clientPortHost == other.clientPortHost;
    }
};

struct NatKeyV6Hash {
    size_t operator()(const NatKeyV6& k) const {
        size_t h = static_cast<size_t>(k.clientPortHost);
        for (size_t i = 0; i < 16; ++i) {
            h = (h * 131u) ^ k.remoteIp[i];
        }
        return h;
    }
};

struct NatEntryV6 {
    Ipv6Bytes localIp{};
    uint16_t origDstPortHost = 0;
    uint32_t pid = 0;
    std::string processName;
    bool processMatched = false;  // SYN 阶段是否命中「代理进程」规则
    uint64_t lastSeenMs = 0;
};

// 线程安全泛型 NAT 表（同时服务 IPv4 与 IPv6）
template <typename Key, typename Entry, typename Hash>
class ThreadSafeNatTable {
public:
    void Upsert(const Key& key, const Entry& entry) {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        map_[key] = entry;
    }

    bool Find(const Key& key, Entry& outEntry) const {
        std::shared_lock<std::shared_mutex> lock(mutex_);
        auto it = map_.find(key);
        if (it == map_.end()) {
            return false;
        }
        outEntry = it->second;
        return true;
    }

    // 命中已有表项时刷新最后活跃时间，避免长连接被误清理
    bool Touch(const Key& key, uint64_t nowMs) {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        auto it = map_.find(key);
        if (it == map_.end()) {
            return false;
        }
        it->second.lastSeenMs = nowMs;
        return true;
    }

    bool Erase(const Key& key) {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        return map_.erase(key) > 0;
    }

    size_t CleanupExpired(uint64_t nowMs, uint64_t ttlMs) {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        size_t removed = 0;
        for (auto it = map_.begin(); it != map_.end();) {
            if (nowMs >= it->second.lastSeenMs && (nowMs - it->second.lastSeenMs) > ttlMs) {
                it = map_.erase(it);
                ++removed;
            } else {
                ++it;
            }
        }
        return removed;
    }

    size_t Size() const {
        std::shared_lock<std::shared_mutex> lock(mutex_);
        return map_.size();
    }

    void Clear() {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        map_.clear();
    }

private:
    mutable std::shared_mutex mutex_;
    std::unordered_map<Key, Entry, Hash> map_;
};

using NatTableV4 = ThreadSafeNatTable<NatKeyV4, NatEntryV4, NatKeyV4Hash>;
using NatTableV6 = ThreadSafeNatTable<NatKeyV6, NatEntryV6, NatKeyV6Hash>;

}  // namespace wfp_poc

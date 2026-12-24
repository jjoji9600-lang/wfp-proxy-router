#pragma once

// 严格保持头文件顺序：winsock2 -> ws2tcpip -> iphlpapi -> windows -> tlhelp32 -> windivert
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <tlhelp32.h>

#include "windivert.h"
#include "nat_table.h"
#include "process_rules.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace wfp_poc {

// 进程识别器（双通道：WinDivert SOCKET 嗅探缓存 + GetExtendedTcpTable/UdpTable 兜底）
// 同时支持 IPv4/IPv6 TCP 与 UDP 443（QUIC 拦截），并复用 ProcessRuleSet 做线程安全热更新
class ProcessTracker {
public:
    using LogCallback = std::function<void(const std::string&)>;

    ProcessTracker() {
        rules_.SetSelfPid(GetCurrentProcessId());
    }

    ~ProcessTracker() {
        Stop();
    }

    void SetLogCallback(LogCallback cb) {
        std::unique_lock<std::shared_mutex> lock(logMutex_);
        logCb_ = std::move(cb);
    }

    // 线程安全热更新目标进程白名单（运行中可随时调用）
    void UpdateTargetProcesses(const std::string& text) {
        std::unique_lock<std::shared_mutex> lock(ruleMutex_);
        rules_.LoadFromText(text);
    }

    void SetVerbose(bool verbose) { verbose_ = verbose; }

    // 判断是否应拦截指定 PID 与进程名（线程安全）
    bool ShouldIntercept(uint32_t pid, const std::string& baseNameLower) const {
        std::shared_lock<std::shared_mutex> lock(ruleMutex_);
        return rules_.ShouldIntercept(pid, baseNameLower);
    }

    // 判断是否为被排除进程（自身 PID 或 Clash/Mihomo 等代理内核，线程安全）
    bool IsExcluded(uint32_t pid, const std::string& baseNameLower) const {
        std::shared_lock<std::shared_mutex> lock(ruleMutex_);
        return rules_.IsExcluded(pid, baseNameLower);
    }

    // 纯函数：构造 WINDIVERT_LAYER_SOCKET 合法过滤表达式（注意 SOCKET 层使用 remotePort 而非 udp.DstPort）
    static std::string BuildSocketLayerFilter(bool enableIpv6, bool trackUdp443) {
        if (enableIpv6) {
            return trackUdp443
                ? "outbound and (tcp or (udp and remotePort == 443))"
                : "outbound and tcp";
        }
        return trackUdp443
            ? "outbound and ip and (tcp or (udp and remotePort == 443))"
            : "outbound and ip and tcp";
    }

    // 启动 SOCKET 层只读嗅探线程（非致命失败：若失败仍可完全依赖系统表兜底）
    bool Start(bool enableIpv6, bool trackUdp443) {
        if (running_.exchange(true)) {
            return true;
        }
        const std::string filter = BuildSocketLayerFilter(enableIpv6, trackUdp443);

        socketHandle_ = WinDivertOpen(
            filter.c_str(),
            WINDIVERT_LAYER_SOCKET,
            0,
            WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_READ_ONLY);

        if (socketHandle_ == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            EmitLog("[WARN] 无法打开 WINDIVERT_LAYER_SOCKET (err=" + std::to_string(err) +
                    ")，将仅使用系统 TCP/UDP 表识别进程。");
            running_.store(false);
            return false;
        }

        worker_ = std::thread([this]() { SocketSniffLoop(); });
        return true;
    }

    void Stop() {
        if (!running_.exchange(false)) {
            return;
        }
        if (socketHandle_ != INVALID_HANDLE_VALUE) {
            WinDivertShutdown(socketHandle_, WINDIVERT_SHUTDOWN_BOTH);
            WinDivertClose(socketHandle_);
            socketHandle_ = INVALID_HANDLE_VALUE;
        }
        if (worker_.joinable()) {
            worker_.join();
        }
    }

    // 查询 IPv4 TCP/UDP 本地端点的 PID 与进程名
    bool LookupProcessV4(uint8_t protocol,
                         uint32_t localIpNetOrder,
                         uint16_t localPortHostOrder,
                         uint32_t& outPid,
                         std::string& outName) {
        outPid = 0;
        outName.clear();

        const uint64_t nowMs = NowMs();
        {
            std::shared_lock<std::shared_mutex> lock(cacheMutex_);
            auto it = cacheV4_.find(MakeKeyV4(protocol, localIpNetOrder, localPortHostOrder));
            if (it == cacheV4_.end()) {
                it = cacheV4_.find(MakeKeyV4(protocol, 0, localPortHostOrder));
            }
            if (it != cacheV4_.end() && (nowMs - it->second.lastSeenMs) < 30000) {
                outPid = it->second.pid;
            }
        }

        if (outPid == 0) {
            if (protocol == IPPROTO_TCP) {
                outPid = QueryPidFromTcpTableV4(localIpNetOrder, localPortHostOrder);
            } else if (protocol == IPPROTO_UDP) {
                outPid = QueryPidFromUdpTableV4(localIpNetOrder, localPortHostOrder);
            }
        }

        if (outPid == 0) {
            return false;
        }
        outName = ResolveProcessBaseName(outPid);
        return !outName.empty();
    }

    // 查询 IPv6 TCP/UDP 本地端点的 PID 与进程名
    bool LookupProcessV6(uint8_t protocol,
                         const Ipv6Bytes& localIp,
                         uint16_t localPortHostOrder,
                         uint32_t& outPid,
                         std::string& outName) {
        outPid = 0;
        outName.clear();

        const uint64_t nowMs = NowMs();
        {
            std::shared_lock<std::shared_mutex> lock(cacheMutex_);
            auto it = cacheV6_.find(KeyV6{protocol, localIp, localPortHostOrder});
            if (it == cacheV6_.end()) {
                Ipv6Bytes zero{};
                it = cacheV6_.find(KeyV6{protocol, zero, localPortHostOrder});
            }
            if (it != cacheV6_.end() && (nowMs - it->second.lastSeenMs) < 30000) {
                outPid = it->second.pid;
            }
        }

        if (outPid == 0) {
            if (protocol == IPPROTO_TCP) {
                outPid = QueryPidFromTcpTableV6(localIp, localPortHostOrder);
            } else if (protocol == IPPROTO_UDP) {
                outPid = QueryPidFromUdpTableV6(localIp, localPortHostOrder);
            }
        }

        if (outPid == 0) {
            return false;
        }
        outName = ResolveProcessBaseName(outPid);
        return !outName.empty();
    }

    // 清理过期端口缓存
    void CleanupStaleEntries() {
        const uint64_t nowMs = NowMs();
        std::unique_lock<std::shared_mutex> lock(cacheMutex_);
        for (auto it = cacheV4_.begin(); it != cacheV4_.end();) {
            if (nowMs - it->second.lastSeenMs > 60000) it = cacheV4_.erase(it);
            else ++it;
        }
        for (auto it = cacheV6_.begin(); it != cacheV6_.end();) {
            if (nowMs - it->second.lastSeenMs > 60000) it = cacheV6_.erase(it);
            else ++it;
        }
    }

    // 枚举当前系统运行中的去重排序进程基名列表（供 UI 进程选择弹窗使用）
    static std::vector<std::string> ListRunningProcessNames() {
        std::set<std::string> uniqueNames;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            return {};
        }
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == 0) {
                    continue;
                }
                std::wstring fileW(pe.szExeFile);
                int utf8Len = WideCharToMultiByte(CP_UTF8, 0, fileW.c_str(), static_cast<int>(fileW.size()),
                                                  nullptr, 0, nullptr, nullptr);
                if (utf8Len > 0) {
                    std::string name(static_cast<size_t>(utf8Len), '\0');
                    WideCharToMultiByte(CP_UTF8, 0, fileW.c_str(), static_cast<int>(fileW.size()),
                                        &name[0], utf8Len, nullptr, nullptr);
                    name = ToLowerAscii(TrimAscii(name));
                    if (!name.empty() && name != "[system process]") {
                        uniqueNames.insert(name);
                    }
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        return std::vector<std::string>(uniqueNames.begin(), uniqueNames.end());
    }

private:
    struct CacheEntry {
        uint32_t pid = 0;
        uint64_t lastSeenMs = 0;
    };

    struct KeyV6 {
        uint8_t protocol = 0;
        Ipv6Bytes ip{};
        uint16_t portHost = 0;

        bool operator==(const KeyV6& o) const {
            return protocol == o.protocol && portHost == o.portHost && ip == o.ip;
        }
    };

    struct KeyV6Hash {
        size_t operator()(const KeyV6& k) const {
            size_t h = (static_cast<size_t>(k.protocol) << 16) ^ k.portHost;
            for (size_t i = 0; i < 16; ++i) {
                h = (h * 131u) ^ k.ip[i];
            }
            return h;
        }
    };

    static uint64_t NowMs() {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    static uint64_t MakeKeyV4(uint8_t protocol, uint32_t ipNetOrder, uint16_t portHostOrder) {
        return (static_cast<uint64_t>(protocol) << 48) ^
               (static_cast<uint64_t>(ipNetOrder) << 16) ^
               static_cast<uint64_t>(portHostOrder);
    }

    void EmitLog(const std::string& msg) {
        std::shared_lock<std::shared_mutex> lock(logMutex_);
        if (logCb_) {
            logCb_(msg);
        }
    }

    void SocketSniffLoop() {
        WINDIVERT_ADDRESS addr{};
        UINT64 cleanupTick = 0;
        while (running_.load()) {
            UINT recvLen = 0;
            if (!WinDivertRecv(socketHandle_, nullptr, 0, &recvLen, &addr)) {
                if (!running_.load()) break;
                const DWORD err = GetLastError();
                if (err == ERROR_INVALID_HANDLE || err == ERROR_OPERATION_ABORTED || err == ERROR_NO_DATA) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            if (addr.Layer != WINDIVERT_LAYER_SOCKET) continue;

            const auto& sock = addr.Socket;
            if ((sock.Protocol != IPPROTO_TCP && sock.Protocol != IPPROTO_UDP) ||
                sock.ProcessId == 0 || sock.LocalPort == 0) {
                continue;
            }

            const bool isRecordEvent = (addr.Event == WINDIVERT_EVENT_SOCKET_CONNECT ||
                                        addr.Event == WINDIVERT_EVENT_SOCKET_BIND);
            const bool isCloseEvent = (addr.Event == WINDIVERT_EVENT_SOCKET_CLOSE);
            if (!isRecordEvent && !isCloseEvent) continue;

            const uint64_t nowMs = NowMs();
            const uint8_t proto = sock.Protocol;
            const uint16_t portHost = sock.LocalPort;

            if (addr.IPv6) {
                UINT32 netAddr[4] = {0};
                WinDivertHelperHtonIPv6Address(sock.LocalAddr, netAddr);
                Ipv6Bytes ipBytes{};
                std::memcpy(ipBytes.data(), netAddr, 16);
                Ipv6Bytes zero{};

                std::unique_lock<std::shared_mutex> lock(cacheMutex_);
                if (isRecordEvent) {
                    cacheV6_[KeyV6{proto, ipBytes, portHost}] = {sock.ProcessId, nowMs};
                    cacheV6_[KeyV6{proto, zero, portHost}] = {sock.ProcessId, nowMs};
                } else {
                    cacheV6_.erase(KeyV6{proto, ipBytes, portHost});
                    cacheV6_.erase(KeyV6{proto, zero, portHost});
                }
            } else {
                const uint32_t localIpNet = htonl(sock.LocalAddr[0]);
                std::unique_lock<std::shared_mutex> lock(cacheMutex_);
                if (isRecordEvent) {
                    cacheV4_[MakeKeyV4(proto, localIpNet, portHost)] = {sock.ProcessId, nowMs};
                    cacheV4_[MakeKeyV4(proto, 0, portHost)] = {sock.ProcessId, nowMs};
                } else {
                    cacheV4_.erase(MakeKeyV4(proto, localIpNet, portHost));
                    cacheV4_.erase(MakeKeyV4(proto, 0, portHost));
                }
            }

            if ((++cleanupTick % 4096) == 0) {
                CleanupStaleEntries();
            }
        }
    }

    static uint32_t QueryPidFromTcpTableV4(uint32_t localIpNetOrder, uint16_t localPortHostOrder) {
        ULONG bufSize = 0;
        if (GetExtendedTcpTable(nullptr, &bufSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != ERROR_INSUFFICIENT_BUFFER ||
            bufSize == 0) {
            return 0;
        }
        std::vector<uint8_t> buf(bufSize);
        auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        if (GetExtendedTcpTable(table, &bufSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) {
            return 0;
        }
        uint32_t wildcardPid = 0;
        const DWORD targetPortNet = htons(localPortHostOrder);
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& row = table->table[i];
            if ((row.dwLocalPort & 0xFFFF) != targetPortNet) continue;
            if (row.dwLocalAddr == localIpNetOrder) return row.dwOwningPid;
            if (row.dwLocalAddr == 0 && wildcardPid == 0) wildcardPid = row.dwOwningPid;
        }
        return wildcardPid;
    }

    static uint32_t QueryPidFromTcpTableV6(const Ipv6Bytes& localIp, uint16_t localPortHostOrder) {
        ULONG bufSize = 0;
        if (GetExtendedTcpTable(nullptr, &bufSize, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != ERROR_INSUFFICIENT_BUFFER ||
            bufSize == 0) {
            return 0;
        }
        std::vector<uint8_t> buf(bufSize);
        auto* table = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(buf.data());
        if (GetExtendedTcpTable(table, &bufSize, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) {
            return 0;
        }
        uint32_t wildcardPid = 0;
        const DWORD targetPortNet = htons(localPortHostOrder);
        const Ipv6Bytes zero{};
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& row = table->table[i];
            if ((row.dwLocalPort & 0xFFFF) != targetPortNet) continue;
            if (std::memcmp(row.ucLocalAddr, localIp.data(), 16) == 0) return row.dwOwningPid;
            if (std::memcmp(row.ucLocalAddr, zero.data(), 16) == 0 && wildcardPid == 0) {
                wildcardPid = row.dwOwningPid;
            }
        }
        return wildcardPid;
    }

    static uint32_t QueryPidFromUdpTableV4(uint32_t localIpNetOrder, uint16_t localPortHostOrder) {
        ULONG bufSize = 0;
        if (GetExtendedUdpTable(nullptr, &bufSize, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) != ERROR_INSUFFICIENT_BUFFER ||
            bufSize == 0) {
            return 0;
        }
        std::vector<uint8_t> buf(bufSize);
        auto* table = reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(buf.data());
        if (GetExtendedUdpTable(table, &bufSize, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) != NO_ERROR) {
            return 0;
        }
        uint32_t wildcardPid = 0;
        const DWORD targetPortNet = htons(localPortHostOrder);
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& row = table->table[i];
            if ((row.dwLocalPort & 0xFFFF) != targetPortNet) continue;
            if (row.dwLocalAddr == localIpNetOrder) return row.dwOwningPid;
            if (row.dwLocalAddr == 0 && wildcardPid == 0) wildcardPid = row.dwOwningPid;
        }
        return wildcardPid;
    }

    static uint32_t QueryPidFromUdpTableV6(const Ipv6Bytes& localIp, uint16_t localPortHostOrder) {
        ULONG bufSize = 0;
        if (GetExtendedUdpTable(nullptr, &bufSize, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) != ERROR_INSUFFICIENT_BUFFER ||
            bufSize == 0) {
            return 0;
        }
        std::vector<uint8_t> buf(bufSize);
        auto* table = reinterpret_cast<MIB_UDP6TABLE_OWNER_PID*>(buf.data());
        if (GetExtendedUdpTable(table, &bufSize, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) != NO_ERROR) {
            return 0;
        }
        uint32_t wildcardPid = 0;
        const DWORD targetPortNet = htons(localPortHostOrder);
        const Ipv6Bytes zero{};
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& row = table->table[i];
            if ((row.dwLocalPort & 0xFFFF) != targetPortNet) continue;
            if (std::memcmp(row.ucLocalAddr, localIp.data(), 16) == 0) return row.dwOwningPid;
            if (std::memcmp(row.ucLocalAddr, zero.data(), 16) == 0 && wildcardPid == 0) {
                wildcardPid = row.dwOwningPid;
            }
        }
        return wildcardPid;
    }

    std::string ResolveProcessBaseName(uint32_t pid) {
        {
            std::shared_lock<std::shared_mutex> lock(nameMutex_);
            auto it = pidNameCache_.find(pid);
            if (it != pidNameCache_.end()) {
                return it->second;
            }
        }

        std::string baseName;
        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hProc != nullptr) {
            wchar_t pathBuf[MAX_PATH * 2] = {0};
            DWORD pathLen = static_cast<DWORD>(sizeof(pathBuf) / sizeof(pathBuf[0]));
            if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &pathLen) && pathLen > 0) {
                std::wstring fullPath(pathBuf, pathLen);
                const size_t slash = fullPath.find_last_of(L"\\/");
                std::wstring fileW = (slash != std::wstring::npos) ? fullPath.substr(slash + 1) : fullPath;
                int utf8Len = WideCharToMultiByte(CP_UTF8, 0, fileW.c_str(), static_cast<int>(fileW.size()),
                                                  nullptr, 0, nullptr, nullptr);
                if (utf8Len > 0) {
                    baseName.resize(static_cast<size_t>(utf8Len));
                    WideCharToMultiByte(CP_UTF8, 0, fileW.c_str(), static_cast<int>(fileW.size()),
                                        &baseName[0], utf8Len, nullptr, nullptr);
                    baseName = ToLowerAscii(baseName);
                }
            }
            CloseHandle(hProc);
        }

        if (!baseName.empty()) {
            std::unique_lock<std::shared_mutex> lock(nameMutex_);
            if (pidNameCache_.size() > 8192) {
                pidNameCache_.clear();
            }
            pidNameCache_[pid] = baseName;
        }
        return baseName;
    }

    mutable std::shared_mutex ruleMutex_;
    ProcessRuleSet rules_;

    mutable std::shared_mutex logMutex_;
    LogCallback logCb_;

    std::atomic<bool> running_{false};
    std::atomic<bool> verbose_{false};
    HANDLE socketHandle_ = INVALID_HANDLE_VALUE;
    std::thread worker_;

    std::shared_mutex cacheMutex_;
    std::unordered_map<uint64_t, CacheEntry> cacheV4_;
    std::unordered_map<KeyV6, CacheEntry, KeyV6Hash> cacheV6_;

    std::shared_mutex nameMutex_;
    std::unordered_map<uint32_t, std::string> pidNameCache_;
};

}  // namespace wfp_poc

#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>

#include "windivert.h"
#include "config.h"
#include "nat_table.h"
#include "process_tracker.h"
#include "request_recorder.h"
#include "sni_parser.h"
#include "socks5_client.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace wfp_poc {

// 引擎实时统计信息（供 UI 状态栏与 CLI 查询）
struct EngineStats {
    uint64_t proxyCount = 0;
    uint64_t directCount = 0;
    uint64_t quicDropCount = 0;
    uint64_t recordedCount = 0;
    int64_t activeConnections = 0;
    size_t natV4Count = 0;
    size_t natV6Count = 0;
};

// 判断当前进程是否以管理员权限运行
inline bool IsRunningAsAdmin() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuthority, 2,
                                 SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin == TRUE;
}

// 纯函数：根据开关构造 WinDivert NETWORK 层过滤表达式
inline std::string BuildWinDivertFilter(bool enableIpv6, bool blockQuic) {
    if (enableIpv6) {
        return blockQuic
            ? "outbound and (tcp or (udp and udp.DstPort == 443)) and !loopback"
            : "outbound and tcp and !loopback";
    }
    return blockQuic
        ? "outbound and ip and (tcp or (udp and udp.DstPort == 443)) and !loopback"
        : "outbound and ip and tcp and !loopback";
}

// 核心透明引流引擎（GUI 与 CLI 共用）：
//   - 支持 IPv4 + IPv6 双栈对称反射 NAT
//   - 支持目标进程 UDP 443 (QUIC) 拦截以回落 TCP 443 进行 SNI 域名分流
//   - 支持运行中热更新进程白名单、域名规则、私网与调试日志开关
class ProxyEngine {
public:
    using LogCallback = std::function<void(const std::string&)>;

    ProxyEngine() : selfPid_(GetCurrentProcessId()) {}
    ~ProxyEngine() { Stop(); }

    void SetLogCallback(LogCallback cb) {
        std::unique_lock<std::shared_mutex> lock(logMutex_);
        logCb_ = cb;
        tracker_.SetLogCallback(std::move(cb));
    }

    // 设置请求记录 CSV 输出路径（Start 时打开；留空则仅输出实时日志不写文件）
    void SetRecordFilePath(const std::string& path) {
        std::unique_lock<std::shared_mutex> lock(cfgMutex_);
        recordFilePath_ = path;
    }

    std::string RecordFilePath() const {
        return recorder_.FilePath();
    }

    // 热更新规则（无需重启 WinDivert 句柄，运行中立即生效）
    void UpdateRules(const std::string& processesText,
                     const std::string& domainsText,
                     bool includePrivate,
                     bool logAllConnections,
                     bool verbose) {
        tracker_.UpdateTargetProcesses(processesText);
        tracker_.SetVerbose(verbose);
        bool hasDomain = false;
        {
            std::unique_lock<std::shared_mutex> lock(cfgMutex_);
            cfg_.processesText = processesText;
            cfg_.domainsText = domainsText;
            cfg_.includePrivate = includePrivate;
            cfg_.logAllConnections = logAllConnections;
            cfg_.verbose = verbose;
            matcher_.LoadFromText(domainsText);
            hasDomain = matcher_.IsMatchAll() || !matcher_.Rules().empty();
        }
        hasDomainRules_.store(hasDomain);
        includePrivate_.store(includePrivate);
        logAllConnections_.store(logAllConnections);
        verbose_.store(verbose);
    }

    // 兼容旧 4 参数签名
    void UpdateRules(const std::string& processesText,
                     const std::string& domainsText,
                     bool includePrivate,
                     bool verbose) {
        UpdateRules(processesText, domainsText, includePrivate, logAllConnections_.load(), verbose);
    }

    bool IsRunning() const { return running_.load(); }

    EngineStats GetStats() const {
        EngineStats s;
        s.proxyCount = proxyCount_.load();
        s.directCount = directCount_.load();
        s.quicDropCount = quicDropCount_.load();
        s.recordedCount = recorder_.Count();
        s.activeConnections = activeConns_.load();
        s.natV4Count = natV4_.Size();
        s.natV6Count = natV6_.Size();
        return s;
    }

    // 启动引擎
    bool Start(const AppConfig& cfg, std::string& errMsg) {
        errMsg.clear();
        if (running_.load()) {
            errMsg = "引流引擎已经在运行中。";
            return false;
        }
        if (!ValidateConfig(cfg, errMsg)) {
            return false;
        }
        if (!IsRunningAsAdmin()) {
            errMsg = "当前不是管理员权限，无法加载 WinDivert64.sys 驱动。请以管理员身份运行。";
            return false;
        }

        // 重置统计与 NAT/观测表
        proxyCount_.store(0);
        directCount_.store(0);
        quicDropCount_.store(0);
        activeConns_.store(0);
        recorder_.ResetCount();
        natV4_.Clear();
        natV6_.Clear();
        observe_.Clear();

        UpdateRules(cfg.processesText, cfg.domainsText, cfg.includePrivate, cfg.logAllConnections, cfg.verbose);
        std::string recPath;
        {
            std::unique_lock<std::shared_mutex> lock(cfgMutex_);
            cfg_ = cfg;
            matcher_.LoadFromText(cfg.domainsText);
            hasDomainRules_.store(matcher_.IsMatchAll() || !matcher_.Rules().empty());
            recPath = recordFilePath_;
        }

        if (!recPath.empty()) {
            std::string recErr;
            if (!recorder_.Open(recPath, recErr)) {
                EmitLog("[WARN] " + recErr + "（将仅在实时日志窗口展示请求记录）");
            } else {
                EmitLog("[INFO] 请求记录 CSV: " + recPath);
            }
        }

        // 1. 启动 IPv4 本地监听套接字
        listenSockV4_ = CreateListenSocketV4(cfg.listenPort, errMsg);
        if (listenSockV4_ == INVALID_SOCKET) {
            return false;
        }

        // 2. 若开启 IPv6，启动独立 IPv6 监听套接字（IPV6_V6ONLY=1，与 IPv4 同端口不冲突）
        if (cfg.enableIpv6) {
            std::string v6Err;
            listenSockV6_ = CreateListenSocketV6(cfg.listenPort, v6Err);
            if (listenSockV6_ == INVALID_SOCKET) {
                EmitLog("[WARN] IPv6 监听启动失败，将仅启用 IPv4：" + v6Err);
            }
        }

        const bool effectiveIpv6 = (listenSockV6_ != INVALID_SOCKET);
        const std::string filter = BuildWinDivertFilter(effectiveIpv6, cfg.blockQuic);

        // 3. 打开 WinDivert NETWORK 层句柄
        networkHandle_ = WinDivertOpen(filter.c_str(), WINDIVERT_LAYER_NETWORK, 0, 0);
        if (networkHandle_ == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            CloseListenSockets();
            if (err == ERROR_ACCESS_DENIED) {
                errMsg = "WinDivertOpen 返回 err=5（拒绝访问）。虽然已是管理员权限，但当前所在目录可能存在 ACL 限制（例如 D:\\tmp），请将程序文件夹复制到普通路径（如 C:\\Tools\\WfpProxy）后再运行。";
            } else {
                errMsg = "WinDivertOpen 失败 (err=" + std::to_string(err) + ")，请确认同目录存在 WinDivert.dll 与 WinDivert64.sys。";
            }
            return false;
        }

        // 4. 启动 SOCKET 层进程嗅探线程（非致命）
        tracker_.Start(effectiveIpv6, cfg.blockQuic);
        running_.store(true);

        // 5. 启动重定向与 Accept 工作线程
        redirectThread_ = std::thread([this, effectiveIpv6]() {
            PacketRedirectLoop(effectiveIpv6);
        });
        acceptV4Thread_ = std::thread([this]() { AcceptLoopV4(); });
        if (effectiveIpv6) {
            acceptV6Thread_ = std::thread([this]() { AcceptLoopV6(); });
        }

        std::ostringstream banner;
        banner << "[INFO] 引流引擎已启动 (规则: 进程 OR 域名) | 过滤: " << filter
               << " | 上游 SOCKS5: " << cfg.proxyHost << ":" << cfg.proxyPort
               << " | 本地监听: :" << cfg.listenPort
               << " | IPv6=" << (effectiveIpv6 ? "开" : "关")
               << " | QUIC拦截=" << (cfg.blockQuic ? "开" : "关")
               << " | 全量记录=" << (cfg.logAllConnections ? "开" : "关");
        EmitLog(banner.str());
        return true;
    }

    // 优雅停止并释放所有句柄与工作线程
    void Stop() {
        if (!running_.exchange(false)) {
            CloseListenSockets();
            recorder_.Close();
            return;
        }

        EmitLog("[INFO] 正在停止引流引擎并释放 WinDivert 句柄...");
        CloseListenSockets();

        if (networkHandle_ != INVALID_HANDLE_VALUE) {
            WinDivertShutdown(networkHandle_, WINDIVERT_SHUTDOWN_BOTH);
            WinDivertClose(networkHandle_);
            networkHandle_ = INVALID_HANDLE_VALUE;
        }

        if (redirectThread_.joinable()) redirectThread_.join();
        if (acceptV4Thread_.joinable()) acceptV4Thread_.join();
        if (acceptV6Thread_.joinable()) acceptV6Thread_.join();
        tracker_.Stop();
        recorder_.Close();

        EmitLog("[INFO] 引流引擎已安全停止。");
    }

private:
    static uint64_t NowMs() {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    void EmitLog(const std::string& msg) {
        std::shared_lock<std::shared_mutex> lock(logMutex_);
        if (logCb_) {
            logCb_(msg);
        }
    }

    // 统一记录单条请求到 CSV 文件和实时日志回调
    void RecordAndLog(const std::string& action,
                      const std::string& processName,
                      uint32_t pid,
                      const std::string& domain,
                      const std::string& targetIp,
                      uint16_t targetPort,
                      const std::string& protocol,
                      const std::string& suffix = "") {
        RequestRecord rec;
        rec.timestamp = FormatCurrentTimestamp();
        rec.action = action;
        rec.processName = processName;
        rec.pid = pid;
        rec.domain = domain;
        rec.targetIp = targetIp;
        rec.targetPort = targetPort;
        rec.protocol = protocol;
        recorder_.Record(rec);
        EmitLog(FormatRequestLogLine(rec) + suffix);
    }

    static std::string MakeObserveKeyV4(uint32_t remoteIpNet, uint16_t clientPort, uint16_t dstPort) {
        return "4:" + std::to_string(remoteIpNet) + ":" + std::to_string(clientPort) + ":" + std::to_string(dstPort);
    }

    static std::string MakeObserveKeyV6(const Ipv6Bytes& remoteIp, uint16_t clientPort, uint16_t dstPort) {
        std::string key = "6:";
        key.reserve(48);
        key.append(reinterpret_cast<const char*>(remoteIp.data()), 16);
        key.push_back(':');
        key += std::to_string(clientPort);
        key.push_back(':');
        key += std::to_string(dstPort);
        return key;
    }

    void CloseListenSockets() {
        if (listenSockV4_ != INVALID_SOCKET) {
            closesocket(listenSockV4_);
            listenSockV4_ = INVALID_SOCKET;
        }
        if (listenSockV6_ != INVALID_SOCKET) {
            closesocket(listenSockV6_);
            listenSockV6_ = INVALID_SOCKET;
        }
    }

    static SOCKET CreateListenSocketV4(uint16_t port, std::string& errMsg) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) {
            errMsg = "创建 IPv4 监听 socket 失败";
            return INVALID_SOCKET;
        }
        int reuse = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.S_un.S_addr = htonl(INADDR_ANY);
        addr.sin_port = htons(port);

        if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
            listen(s, SOMAXCONN) == SOCKET_ERROR) {
            int wsaErr = WSAGetLastError();
            closesocket(s);
            errMsg = "监听 IPv4 0.0.0.0:" + std::to_string(port) + " 失败, WSA=" + std::to_string(wsaErr);
            return INVALID_SOCKET;
        }
        return s;
    }

    static SOCKET CreateListenSocketV6(uint16_t port, std::string& errMsg) {
        SOCKET s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) {
            errMsg = "创建 IPv6 监听 socket 失败";
            return INVALID_SOCKET;
        }
        int reuse = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
        int v6Only = 1;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6Only), sizeof(v6Only));

        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_any;
        addr.sin6_port = htons(port);

        if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
            listen(s, SOMAXCONN) == SOCKET_ERROR) {
            int wsaErr = WSAGetLastError();
            closesocket(s);
            errMsg = "监听 IPv6 [::]:" + std::to_string(port) + " 失败, WSA=" + std::to_string(wsaErr);
            return INVALID_SOCKET;
        }
        return s;
    }

    static void PumpStream(SOCKET src, SOCKET dst, const std::atomic<bool>& runningFlag) {
        char buf[16384];
        while (runningFlag.load()) {
            int n = recv(src, buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (!SendAll(dst, reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(n))) break;
        }
        shutdown(dst, SD_SEND);
    }

    struct SocketGuard {
        SOCKET s;
        ~SocketGuard() {
            if (s != INVALID_SOCKET) closesocket(s);
        }
    };

    struct ActiveConnGuard {
        std::atomic<int64_t>& counter;
        explicit ActiveConnGuard(std::atomic<int64_t>& c) : counter(c) { ++counter; }
        ~ActiveConnGuard() { --counter; }
    };

    // 统一处理被重定向进来的 IPv4 / IPv6 客户端连接（执行「进程 OR 域名」决策）
    void HandleAcceptedConnection(SOCKET clientSock,
                                  bool isIpv6,
                                  const std::string& remoteIpStr,
                                  uint32_t remoteIpV4Net,
                                  const Ipv6Bytes& remoteIpV6,
                                  uint16_t origDstPort,
                                  uint32_t pid,
                                  const std::string& procName,
                                  bool processMatched) {
        SocketGuard clientGuard{clientSock};
        ActiveConnGuard connGuard{activeConns_};

        // 读取首包以嗅探 TLS SNI / HTTP Host（500ms 超时避免服务端先说话协议卡死）
        SetSocketTimeout(clientSock, 500);
        std::vector<uint8_t> firstBuf(4096);
        int firstLen = recv(clientSock, reinterpret_cast<char*>(firstBuf.data()),
                            static_cast<int>(firstBuf.size()), 0);
        SetSocketTimeout(clientSock, 0);

        if (firstLen < 0) {
            if (WSAGetLastError() == WSAETIMEDOUT) {
                firstLen = 0;
            } else {
                return;
            }
        }

        std::string host;
        std::string proto;
        const bool hasDomain = (firstLen > 0) &&
                               SniffDomain(firstBuf.data(), static_cast<size_t>(firstLen), host, proto);

        std::string proxyHost;
        uint16_t proxyPort = 0;
        RouteDecision decision = RouteDecision::Direct;
        {
            std::shared_lock<std::shared_mutex> lock(cfgMutex_);
            proxyHost = cfg_.proxyHost;
            proxyPort = cfg_.proxyPort;
            const bool domainHit = hasDomain && matcher_.Match(host);
            decision = DecideRoute(processMatched, hasDomain, domainHit, matcher_.IsMatchAll());
        }
        const bool hitProxy = IsProxyDecision(decision);

        SOCKET upstream = INVALID_SOCKET;
        std::string errMsg;
        if (hitProxy) {
            ++proxyCount_;
            const Socks5Atyp atyp = hasDomain ? Socks5Atyp::Domain
                                              : (isIpv6 ? Socks5Atyp::Ipv6 : Socks5Atyp::Ipv4);
            upstream = ConnectViaSocks5Ex(proxyHost, proxyPort,
                                          hasDomain ? host : remoteIpStr,
                                          origDstPort, atyp, errMsg);
        } else {
            ++directCount_;
            upstream = isIpv6 ? ConnectDirectIpv6(remoteIpV6.data(), origDstPort, errMsg)
                              : ConnectDirectIpv4(remoteIpV4Net, origDstPort, errMsg);
        }

        std::string suffix;
        if (upstream == INVALID_SOCKET) {
            suffix = " -> 失败: " + errMsg;
        } else if (hitProxy) {
            suffix = " -> SOCKS5 " + proxyHost + ":" + std::to_string(proxyPort);
        }
        RecordAndLog(RouteDecisionAction(decision),
                     procName, pid,
                     hasDomain ? host : "",
                     remoteIpStr, origDstPort,
                     hasDomain ? proto : "TCP",
                     suffix);
        if (upstream == INVALID_SOCKET) {
            return;
        }

        SocketGuard upstreamGuard{upstream};
        if (firstLen > 0 && !SendAll(upstream, firstBuf.data(), static_cast<size_t>(firstLen))) {
            return;
        }

        std::thread upToDown([this, upstream, clientSock]() {
            PumpStream(upstream, clientSock, running_);
        });
        PumpStream(clientSock, upstream, running_);
        if (upToDown.joinable()) upToDown.join();
    }

    void AcceptLoopV4() {
        while (running_.load()) {
            sockaddr_in peer{};
            int peerLen = sizeof(peer);
            SOCKET clientSock = accept(listenSockV4_, reinterpret_cast<sockaddr*>(&peer), &peerLen);
            if (clientSock == INVALID_SOCKET) {
                if (!running_.load()) break;
                continue;
            }
            const uint32_t remoteIpNet = peer.sin_addr.S_un.S_addr;
            const uint16_t clientPort = ntohs(peer.sin_port);
            NatEntryV4 entry{};
            if (!natV4_.Find({remoteIpNet, clientPort}, entry)) {
                closesocket(clientSock);
                continue;
            }
            const std::string ipStr = FormatIpv4(remoteIpNet);
            Ipv6Bytes unused{};
            std::thread([this, clientSock, ipStr, remoteIpNet, unused, entry]() {
                HandleAcceptedConnection(clientSock, false, ipStr, remoteIpNet, unused,
                                         entry.origDstPortHost, entry.pid, entry.processName, entry.processMatched);
            }).detach();
        }
    }

    void AcceptLoopV6() {
        while (running_.load()) {
            sockaddr_in6 peer{};
            int peerLen = sizeof(peer);
            SOCKET clientSock = accept(listenSockV6_, reinterpret_cast<sockaddr*>(&peer), &peerLen);
            if (clientSock == INVALID_SOCKET) {
                if (!running_.load()) break;
                continue;
            }
            Ipv6Bytes remoteIp{};
            std::memcpy(remoteIp.data(), peer.sin6_addr.u.Byte, 16);
            const uint16_t clientPort = ntohs(peer.sin6_port);
            NatEntryV6 entry{};
            if (!natV6_.Find({remoteIp, clientPort}, entry)) {
                closesocket(clientSock);
                continue;
            }
            const std::string ipStr = FormatIpv6(remoteIp);
            std::thread([this, clientSock, ipStr, remoteIp, entry]() {
                HandleAcceptedConnection(clientSock, true, ipStr, 0, remoteIp,
                                         entry.origDstPortHost, entry.pid, entry.processName, entry.processMatched);
            }).detach();
        }
    }

    void PacketRedirectLoop(bool enableIpv6) {
        std::vector<uint8_t> packet(65535);
        WINDIVERT_ADDRESS addr{};
        UINT64 cleanupTick = 0;

        uint16_t listenPortHost = 0;
        {
            std::shared_lock<std::shared_mutex> lock(cfgMutex_);
            listenPortHost = cfg_.listenPort;
        }
        const uint16_t listenPortNet = htons(listenPortHost);

        while (running_.load()) {
            UINT packetLen = 0;
            if (!WinDivertRecv(networkHandle_, packet.data(), static_cast<UINT>(packet.size()),
                               &packetLen, &addr)) {
                if (!running_.load()) break;
                const DWORD err = GetLastError();
                if (err == ERROR_INVALID_HANDLE || err == ERROR_OPERATION_ABORTED || err == ERROR_NO_DATA) {
                    break;
                }
                continue;
            }

            PWINDIVERT_IPHDR ipHdr = nullptr;
            PWINDIVERT_IPV6HDR ipv6Hdr = nullptr;
            PWINDIVERT_TCPHDR tcpHdr = nullptr;
            PWINDIVERT_UDPHDR udpHdr = nullptr;
            PVOID payloadPtr = nullptr;
            UINT payloadLen = 0;
            WinDivertHelperParsePacket(packet.data(), packetLen,
                                       &ipHdr, &ipv6Hdr, nullptr, nullptr, nullptr,
                                       &tcpHdr, &udpHdr, &payloadPtr, &payloadLen, nullptr, nullptr);

            // 分支 A：UDP 443 (QUIC) 拦截（OR 模式：命中代理进程 OR 配有域名规则时拦截非排除进程）
            if (udpHdr != nullptr && ntohs(udpHdr->DstPort) == 443) {
                uint32_t pid = 0;
                std::string procName;
                std::string dstIpStr;
                bool dropQuic = false;
                const bool needDomainFallback = hasDomainRules_.load();
                if (ipHdr != nullptr) {
                    if (includePrivate_.load() || !IsPrivateOrSpecialIpv4(ipHdr->DstAddr)) {
                        if (tracker_.LookupProcessV4(IPPROTO_UDP, ipHdr->SrcAddr, ntohs(udpHdr->SrcPort), pid, procName) &&
                            pid != 0 && pid != selfPid_ && !tracker_.IsExcluded(pid, procName) &&
                            (tracker_.ShouldIntercept(pid, procName) || needDomainFallback)) {
                            dropQuic = true;
                            dstIpStr = FormatIpv4(ipHdr->DstAddr);
                        }
                    }
                } else if (enableIpv6 && ipv6Hdr != nullptr) {
                    Ipv6Bytes srcIp{}, dstIp{};
                    std::memcpy(srcIp.data(), ipv6Hdr->SrcAddr, 16);
                    std::memcpy(dstIp.data(), ipv6Hdr->DstAddr, 16);
                    if (includePrivate_.load() || !IsPrivateOrSpecialIpv6(dstIp)) {
                        if (tracker_.LookupProcessV6(IPPROTO_UDP, srcIp, ntohs(udpHdr->SrcPort), pid, procName) &&
                            pid != 0 && pid != selfPid_ && !tracker_.IsExcluded(pid, procName) &&
                            (tracker_.ShouldIntercept(pid, procName) || needDomainFallback)) {
                            dropQuic = true;
                            dstIpStr = FormatIpv6(dstIp);
                        }
                    }
                }
                if (dropQuic) {
                    ++quicDropCount_;
                    RecordAndLog("QUIC-DROP", procName, pid, "", dstIpStr, 443, "UDP");
                    // 直接不调用 WinDivertSend，即丢弃该包
                    continue;
                }
                WinDivertSend(networkHandle_, packet.data(), packetLen, nullptr, &addr);
                continue;
            }

            if (tcpHdr == nullptr) {
                WinDivertSend(networkHandle_, packet.data(), packetLen, nullptr, &addr);
                continue;
            }

            bool redirected = false;
            bool isLocalReflectReply = false;
            const uint64_t nowMs = NowMs();

            // 分支 B：IPv4 TCP 对称反射 NAT
            if (ipHdr != nullptr) {
                if (tcpHdr->SrcPort == listenPortNet) {
                    isLocalReflectReply = true;
                    const uint32_t remoteIpNet = ipHdr->DstAddr;
                    const uint16_t clientPort = ntohs(tcpHdr->DstPort);
                    NatEntryV4 entry{};
                    if (natV4_.Find({remoteIpNet, clientPort}, entry)) {
                        ipHdr->SrcAddr = remoteIpNet;
                        ipHdr->DstAddr = entry.localIpNet;
                        tcpHdr->SrcPort = htons(entry.origDstPortHost);
                        if (ipHdr->TTL < 64) ipHdr->TTL = 64;
                        addr.Outbound = 0;
                        redirected = true;
                    }
                } else {
                    const uint32_t remoteIpNet = ipHdr->DstAddr;
                    const uint16_t clientPort = ntohs(tcpHdr->SrcPort);
                    const uint32_t localIpNet = ipHdr->SrcAddr;
                    const uint16_t origDstPort = ntohs(tcpHdr->DstPort);

                    if (natV4_.Touch({remoteIpNet, clientPort}, nowMs)) {
                        ipHdr->SrcAddr = remoteIpNet;
                        ipHdr->DstAddr = localIpNet;
                        tcpHdr->DstPort = listenPortNet;
                        if (ipHdr->TTL < 64) ipHdr->TTL = 64;
                        addr.Outbound = 0;
                        redirected = true;
                    } else if (tcpHdr->Syn && !tcpHdr->Ack) {
                        if (includePrivate_.load() || !IsPrivateOrSpecialIpv4(remoteIpNet)) {
                            uint32_t pid = 0;
                            std::string procName;
                            if (tracker_.LookupProcessV4(IPPROTO_TCP, localIpNet, clientPort, pid, procName) &&
                                pid != 0 && pid != selfPid_ && !tracker_.IsExcluded(pid, procName)) {
                                const bool procHit = tracker_.ShouldIntercept(pid, procName);
                                if (procHit || hasDomainRules_.load()) {
                                    natV4_.Upsert({remoteIpNet, clientPort},
                                                  {localIpNet, origDstPort, pid, procName, procHit, nowMs});
                                    if (verbose_.load()) {
                                        EmitLog("[NAT4+] " + procName + " (pid=" + std::to_string(pid) + ") " +
                                                (procHit ? "[PROC] " : "[DOM-CHECK] ") +
                                                FormatIpv4(localIpNet) + ":" + std::to_string(clientPort) +
                                                " -> " + FormatIpv4(remoteIpNet) + ":" + std::to_string(origDstPort));
                                    }
                                    ipHdr->SrcAddr = remoteIpNet;
                                    ipHdr->DstAddr = localIpNet;
                                    tcpHdr->DstPort = listenPortNet;
                                    if (ipHdr->TTL < 64) ipHdr->TTL = 64;
                                    addr.Outbound = 0;
                                    redirected = true;
                                }
                            }
                        }
                    }
                }
            }
            // 分支 C：IPv6 TCP 对称反射 NAT
            else if (enableIpv6 && ipv6Hdr != nullptr) {
                if (tcpHdr->SrcPort == listenPortNet) {
                    isLocalReflectReply = true;
                    Ipv6Bytes remoteIp{};
                    std::memcpy(remoteIp.data(), ipv6Hdr->DstAddr, 16);
                    const uint16_t clientPort = ntohs(tcpHdr->DstPort);
                    NatEntryV6 entry{};
                    if (natV6_.Find({remoteIp, clientPort}, entry)) {
                        std::memcpy(ipv6Hdr->SrcAddr, remoteIp.data(), 16);
                        std::memcpy(ipv6Hdr->DstAddr, entry.localIp.data(), 16);
                        tcpHdr->SrcPort = htons(entry.origDstPortHost);
                        if (ipv6Hdr->HopLimit < 64) ipv6Hdr->HopLimit = 64;
                        addr.Outbound = 0;
                        redirected = true;
                    }
                } else {
                    Ipv6Bytes remoteIp{}, localIp{};
                    std::memcpy(remoteIp.data(), ipv6Hdr->DstAddr, 16);
                    std::memcpy(localIp.data(), ipv6Hdr->SrcAddr, 16);
                    const uint16_t clientPort = ntohs(tcpHdr->SrcPort);
                    const uint16_t origDstPort = ntohs(tcpHdr->DstPort);

                    if (natV6_.Touch({remoteIp, clientPort}, nowMs)) {
                        std::memcpy(ipv6Hdr->SrcAddr, remoteIp.data(), 16);
                        std::memcpy(ipv6Hdr->DstAddr, localIp.data(), 16);
                        tcpHdr->DstPort = listenPortNet;
                        if (ipv6Hdr->HopLimit < 64) ipv6Hdr->HopLimit = 64;
                        addr.Outbound = 0;
                        redirected = true;
                    } else if (tcpHdr->Syn && !tcpHdr->Ack) {
                        if (includePrivate_.load() || !IsPrivateOrSpecialIpv6(remoteIp)) {
                            uint32_t pid = 0;
                            std::string procName;
                            if (tracker_.LookupProcessV6(IPPROTO_TCP, localIp, clientPort, pid, procName) &&
                                pid != 0 && pid != selfPid_ && !tracker_.IsExcluded(pid, procName)) {
                                const bool procHit = tracker_.ShouldIntercept(pid, procName);
                                if (procHit || hasDomainRules_.load()) {
                                    natV6_.Upsert({remoteIp, clientPort},
                                                  {localIp, origDstPort, pid, procName, procHit, nowMs});
                                    if (verbose_.load()) {
                                        EmitLog("[NAT6+] " + procName + " (pid=" + std::to_string(pid) + ") " +
                                                (procHit ? "[PROC] " : "[DOM-CHECK] ") + "[" +
                                                FormatIpv6(localIp) + "]:" + std::to_string(clientPort) +
                                                " -> [" + FormatIpv6(remoteIp) + "]:" + std::to_string(origDstPort));
                                    }
                                    std::memcpy(ipv6Hdr->SrcAddr, remoteIp.data(), 16);
                                    std::memcpy(ipv6Hdr->DstAddr, localIp.data(), 16);
                                    tcpHdr->DstPort = listenPortNet;
                                    if (ipv6Hdr->HopLimit < 64) ipv6Hdr->HopLimit = 64;
                                    addr.Outbound = 0;
                                    redirected = true;
                                }
                            }
                        }
                    }
                }
            }

            if (redirected) {
                WinDivertHelperCalcChecksums(packet.data(), packetLen, &addr, 0);
            }
            // 先立即发回数据包（非白名单流量零延迟、零阻断），再按需做被动观测记录
            WinDivertSend(networkHandle_, packet.data(), packetLen, nullptr, &addr);

            // 分支 D：全量被动观测非白名单连接（记录 BYPASS：域名 + 端口 + 进程 + 目标IP）
            if (!redirected && !isLocalReflectReply && logAllConnections_.load()) {
                ObserveBypassTcp(ipHdr, enableIpv6 ? ipv6Hdr : nullptr, tcpHdr,
                                 reinterpret_cast<const uint8_t*>(payloadPtr),
                                 static_cast<size_t>(payloadLen), nowMs);
            }

            if ((++cleanupTick % 8192) == 0) {
                natV4_.CleanupExpired(nowMs, 300000);
                natV6_.CleanupExpired(nowMs, 300000);
                observe_.CleanupExpired(nowMs, 120000);
            }
        }
    }

    // 对已放行的非白名单 TCP 包做轻量被动观测（每个连接仅记录一次）
    void ObserveBypassTcp(PWINDIVERT_IPHDR ipHdr,
                          PWINDIVERT_IPV6HDR ipv6Hdr,
                          PWINDIVERT_TCPHDR tcpHdr,
                          const uint8_t* payload,
                          size_t payloadLen,
                          uint64_t nowMs) {
        const uint16_t clientPort = ntohs(tcpHdr->SrcPort);
        const uint16_t dstPort = ntohs(tcpHdr->DstPort);

        std::string key;
        std::string dstIpStr;
        auto lookupProc = [&](uint32_t& outPid, std::string& outProc) -> bool {
            if (ipHdr != nullptr) {
                return tracker_.LookupProcessV4(IPPROTO_TCP, ipHdr->SrcAddr, clientPort, outPid, outProc);
            }
            Ipv6Bytes localIp{};
            std::memcpy(localIp.data(), ipv6Hdr->SrcAddr, 16);
            return tracker_.LookupProcessV6(IPPROTO_TCP, localIp, clientPort, outPid, outProc);
        };

        if (ipHdr != nullptr) {
            if (!includePrivate_.load() && IsPrivateOrSpecialIpv4(ipHdr->DstAddr)) return;
            key = MakeObserveKeyV4(ipHdr->DstAddr, clientPort, dstPort);
            if (payloadLen > 0 || tcpHdr->Fin || tcpHdr->Rst) {
                dstIpStr = FormatIpv4(ipHdr->DstAddr);
            }
        } else if (ipv6Hdr != nullptr) {
            Ipv6Bytes remoteIp{};
            std::memcpy(remoteIp.data(), ipv6Hdr->DstAddr, 16);
            if (!includePrivate_.load() && IsPrivateOrSpecialIpv6(remoteIp)) return;
            key = MakeObserveKeyV6(remoteIp, clientPort, dstPort);
            if (payloadLen > 0 || tcpHdr->Fin || tcpHdr->Rst) {
                dstIpStr = FormatIpv6(remoteIp);
            }
        } else {
            return;
        }

        if (tcpHdr->Syn && !tcpHdr->Ack) {
            uint32_t pid = 0;
            std::string procName;
            // 非 verbose 模式下自动跳过自身及 Clash/Mihomo 等代理内核的底层隧道噪音
            if (lookupProc(pid, procName) && pid != 0 && pid != selfPid_ &&
                (verbose_.load() || !tracker_.IsExcluded(pid, procName))) {
                observe_.TrackSyn(key, pid, procName, nowMs);
            }
            return;
        }

        if (payloadLen > 0) {
            uint32_t pid = 0;
            std::string procName;
            if (observe_.ConsumeForPayload(key, pid, procName)) {
                std::string host, proto;
                const bool hasDom = (payload != nullptr) && SniffDomain(payload, payloadLen, host, proto);
                RecordAndLog("BYPASS", procName, pid,
                             hasDom ? host : "",
                             dstIpStr, dstPort,
                             hasDom ? proto : "TCP");
            }
            return;
        }

        if (tcpHdr->Fin || tcpHdr->Rst) {
            uint32_t pid = 0;
            std::string procName;
            if (observe_.ConsumeOnClose(key, pid, procName)) {
                RecordAndLog("BYPASS", procName, pid, "", dstIpStr, dstPort, "TCP");
            }
        }
    }

    uint32_t selfPid_ = 0;
    std::string recordFilePath_;
    mutable std::shared_mutex cfgMutex_;
    AppConfig cfg_;
    DomainMatcher matcher_;

    mutable std::shared_mutex logMutex_;
    LogCallback logCb_;

    ProcessTracker tracker_;
    RequestRecorder recorder_;
    ObserveTable observe_;
    NatTableV4 natV4_;
    NatTableV6 natV6_;

    std::atomic<bool> running_{false};
    std::atomic<bool> hasDomainRules_{false};
    std::atomic<bool> includePrivate_{false};
    std::atomic<bool> logAllConnections_{true};
    std::atomic<bool> verbose_{false};
    std::atomic<uint64_t> proxyCount_{0};
    std::atomic<uint64_t> directCount_{0};
    std::atomic<uint64_t> quicDropCount_{0};
    std::atomic<int64_t> activeConns_{0};

    HANDLE networkHandle_ = INVALID_HANDLE_VALUE;
    SOCKET listenSockV4_ = INVALID_SOCKET;
    SOCKET listenSockV6_ = INVALID_SOCKET;

    std::thread redirectThread_;
    std::thread acceptV4Thread_;
    std::thread acceptV6Thread_;
};

}  // namespace wfp_poc

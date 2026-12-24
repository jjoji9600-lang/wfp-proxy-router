// 极简 CLI 入口：直接复用 ProxyEngine 与 config.h（供脚本与真机自动化验证使用）
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>

#include "config.h"
#include "proxy_engine.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>

namespace {

using namespace wfp_poc;

std::atomic<bool> g_stopRequested{false};
std::mutex g_consoleMutex;

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
        g_stopRequested.store(true);
        return TRUE;
    }
    return FALSE;
}

void PrintUsage() {
    std::cout <<
        "WFP 透明引流工具 CLI (WinDivert + IPv4/IPv6 + QUIC回落 + 进程/域名分流)\n"
        "用法:\n"
        "  wfp_proxy_poc.exe --process <list> --domains <list> [选项]\n"
        "  wfp_proxy_poc.exe --config <config.json>\n\n"
        "参数:\n"
        "  --config <path>      从 JSON 配置文件加载参数\n"
        "  --process <list>     目标进程名白名单（逗号分隔，如 curl.exe,python.exe）\n"
        "  --domains <list>     代理域名列表（逗号分隔或 *；支持子域后缀匹配）\n"
        "  --proxy <ip:port>    上游 SOCKS5 代理地址（默认 127.0.0.1:9988）\n"
        "  --listen-port <port> 本地透明监听端口（默认 34010）\n"
        "  --no-ipv6            禁用 IPv6 TCP 重定向（默认开启）\n"
        "  --no-block-quic      不拦截目标进程 UDP 443 / QUIC（默认开启拦截）\n"
        "  --no-log-all         关闭全量观测（仅记录白名单命中请求）\n"
        "  --record-file <path> 指定请求记录 CSV 输出路径（UTF-8 带 BOM）\n"
        "  --include-private    包含私网/保留地址（默认跳过）\n"
        "  --verbose            输出详细重定向/丢包日志\n"
        "  --help               显示帮助信息\n";
}

bool ParseCliArgs(int argc, char* argv[], AppConfig& cfg, std::string& recordFile, bool& showHelp) {
    showHelp = false;
    recordFile.clear();
    bool loadedConfig = false;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            showHelp = true;
            return true;
        } else if (arg == "--config" && i + 1 < argc) {
            std::string err;
            if (!LoadConfigFile(argv[++i], cfg, err)) {
                std::cerr << "[ERR] " << err << "\n";
                return false;
            }
            loadedConfig = true;
        } else if (arg == "--process" && i + 1 < argc) {
            cfg.processesText = argv[++i];
        } else if (arg == "--domains" && i + 1 < argc) {
            cfg.domainsText = argv[++i];
        } else if (arg == "--proxy" && i + 1 < argc) {
            if (!ParseHostPort(argv[++i], cfg.proxyHost, cfg.proxyPort)) {
                std::cerr << "[ERR] 无效的 --proxy 格式，应为 ip:port\n";
                return false;
            }
        } else if (arg == "--listen-port" && i + 1 < argc) {
            char* endPtr = nullptr;
            unsigned long p = std::strtoul(argv[++i], &endPtr, 10);
            if (!endPtr || *endPtr != '\0' || p == 0 || p > 65535) {
                std::cerr << "[ERR] 无效的 --listen-port 端口（1-65535）\n";
                return false;
            }
            cfg.listenPort = static_cast<uint16_t>(p);
        } else if (arg == "--no-ipv6") {
            cfg.enableIpv6 = false;
        } else if (arg == "--no-block-quic") {
            cfg.blockQuic = false;
        } else if (arg == "--no-log-all") {
            cfg.logAllConnections = false;
        } else if (arg == "--record-file" && i + 1 < argc) {
            recordFile = argv[++i];
        } else if (arg == "--include-private") {
            cfg.includePrivate = true;
        } else if (arg == "--verbose") {
            cfg.verbose = true;
        } else {
            std::cerr << "[ERR] 未知或缺少参数值的选项: " << arg << "\n";
            return false;
        }
    }
    if (!loadedConfig) {
        // 未传入 --config 时必须显式指定进程和域名，避免误启动默认规则
        bool hasProc = false;
        bool hasDom = false;
        for (int i = 1; i < argc; ++i) {
            if (std::string(argv[i]) == "--process") hasProc = true;
            if (std::string(argv[i]) == "--domains") hasDom = true;
        }
        if (!hasProc || !hasDom) {
            std::cerr << "[ERR] 必须指定 --config，或同时指定 --process 与 --domains。\n";
            return false;
        }
    }
    return true;
}

}  // namespace

int main(int argc, char* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    AppConfig cfg;
    std::string recordFile;
    bool showHelp = false;
    if (!ParseCliArgs(argc, argv, cfg, recordFile, showHelp)) {
        std::cerr << "使用 --help 查看参数说明。\n";
        return 1;
    }
    if (showHelp) {
        PrintUsage();
        return 0;
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "[ERR] WSAStartup 失败。\n";
        return 3;
    }

    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    ProxyEngine engine;
    if (!recordFile.empty()) {
        engine.SetRecordFilePath(recordFile);
    }
    engine.SetLogCallback([](const std::string& line) {
        std::lock_guard<std::mutex> lock(g_consoleMutex);
        std::cout << line << std::endl;
    });

    std::string errMsg;
    if (!engine.Start(cfg, errMsg)) {
        std::cerr << "[ERR] " << errMsg << "\n";
        WSACleanup();
        return IsRunningAsAdmin() ? 5 : 2;
    }

    while (!g_stopRequested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    engine.Stop();
    WSACleanup();
    return 0;
}

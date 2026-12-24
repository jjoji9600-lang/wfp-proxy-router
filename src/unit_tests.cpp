// 全模块方法单元测试：覆盖 sni_parser / process_rules / nat_table / config / socks5_client / proxy_engine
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
#include "process_rules.h"
#include "proxy_engine.h"
#include "request_recorder.h"
#include "sni_parser.h"
#include "socks5_client.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using namespace wfp_poc;

namespace {

int g_passed = 0;
int g_failed = 0;

void Expect(bool cond, const std::string& label) {
    if (cond) {
        ++g_passed;
        std::cout << "[PASS] " << label << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << label << "\n";
    }
}

uint32_t ParseV4Net(const char* ip) {
    IN_ADDR a{};
    inet_pton(AF_INET, ip, &a);
    return a.S_un.S_addr;
}

Ipv6Bytes ParseV6Net(const char* ip) {
    IN6_ADDR a{};
    inet_pton(AF_INET6, ip, &a);
    Ipv6Bytes out{};
    std::memcpy(out.data(), a.u.Byte, 16);
    return out;
}

// 构造合法 TLS ClientHello 报文（可选是否带 SNI）
std::vector<uint8_t> BuildTlsClientHello(const std::string& sni, uint16_t legacyVersion) {
    std::vector<uint8_t> ext;
    ext.insert(ext.end(), {0x00, 0x17, 0x00, 0x00});  // extended_master_secret
    if (!sni.empty()) {
        std::vector<uint8_t> entry;
        entry.push_back(0x00);
        entry.push_back(static_cast<uint8_t>((sni.size() >> 8) & 0xFF));
        entry.push_back(static_cast<uint8_t>(sni.size() & 0xFF));
        entry.insert(entry.end(), sni.begin(), sni.end());
        ext.push_back(0x00);
        ext.push_back(0x00);
        const size_t pl = 2 + entry.size();
        ext.push_back(static_cast<uint8_t>((pl >> 8) & 0xFF));
        ext.push_back(static_cast<uint8_t>(pl & 0xFF));
        ext.push_back(static_cast<uint8_t>((entry.size() >> 8) & 0xFF));
        ext.push_back(static_cast<uint8_t>(entry.size() & 0xFF));
        ext.insert(ext.end(), entry.begin(), entry.end());
    }
    ext.insert(ext.end(), {0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04});

    std::vector<uint8_t> hello;
    hello.push_back(static_cast<uint8_t>((legacyVersion >> 8) & 0xFF));
    hello.push_back(static_cast<uint8_t>(legacyVersion & 0xFF));
    hello.insert(hello.end(), 32, 0xAB);
    hello.push_back(0x00);
    hello.insert(hello.end(), {0x00, 0x02, 0x13, 0x01});
    hello.insert(hello.end(), {0x01, 0x00});
    hello.push_back(static_cast<uint8_t>((ext.size() >> 8) & 0xFF));
    hello.push_back(static_cast<uint8_t>(ext.size() & 0xFF));
    hello.insert(hello.end(), ext.begin(), ext.end());

    std::vector<uint8_t> hs;
    hs.push_back(0x01);
    hs.push_back(static_cast<uint8_t>((hello.size() >> 16) & 0xFF));
    hs.push_back(static_cast<uint8_t>((hello.size() >> 8) & 0xFF));
    hs.push_back(static_cast<uint8_t>(hello.size() & 0xFF));
    hs.insert(hs.end(), hello.begin(), hello.end());

    std::vector<uint8_t> rec;
    rec.insert(rec.end(), {0x16, 0x03, 0x01});
    rec.push_back(static_cast<uint8_t>((hs.size() >> 8) & 0xFF));
    rec.push_back(static_cast<uint8_t>(hs.size() & 0xFF));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

void TestSniParser() {
    Expect(ToLowerAscii("HeLLo-123.EXE") == "hello-123.exe", "sni_parser::ToLowerAscii");
    Expect(TrimAscii(" \t\r\n abc \t\n ") == "abc", "sni_parser::TrimAscii");
    Expect(TrimAscii("   \t  ").empty(), "sni_parser::TrimAscii 纯空白");

    auto tokens = SplitRuleTokens(" # 顶部注释\n curl.exe, Python.exe # 行内注释\n\n  git.exe  ");
    Expect(tokens.size() == 3 && tokens[0] == "curl.exe" && tokens[1] == "Python.exe" && tokens[2] == "git.exe",
           "sni_parser::SplitRuleTokens 注释与多行逗号混合拆分");

    std::string host, proto;
    auto ch13 = BuildTlsClientHello("Api.GitHub.COM", 0x0303);
    Expect(SniffDomain(ch13.data(), ch13.size(), host, proto) && host == "api.github.com" && proto == "TLS",
           "sni_parser::SniffDomain TLS 1.3 SNI 小写归一化");
    auto chDot = BuildTlsClientHello("example.org.", 0x0303);
    Expect(ParseTlsSni(chDot.data(), chDot.size(), host) && host == "example.org",
           "sni_parser::ParseTlsSni 去除根域尾点");
    auto chNoSni = BuildTlsClientHello("", 0x0303);
    Expect(!ParseTlsSni(chNoSni.data(), chNoSni.size(), host),
           "sni_parser::ParseTlsSni 无 SNI 返回 false");
    Expect(!ParseTlsSni(nullptr, 0, host), "sni_parser::ParseTlsSni 空指针防御");
    Expect(!ParseTlsSni(ch13.data(), 10, host), "sni_parser::ParseTlsSni 截断防御(10B)");
    Expect(!ParseTlsSni(ch13.data(), ch13.size() - 8, host), "sni_parser::ParseTlsSni 截断扩展防御");

    Expect(StartsWithHttpMethod("GET / HTTP/1.1"), "sni_parser::StartsWithHttpMethod GET");
    Expect(StartsWithHttpMethod("CONNECT a:443 HTTP/1.1"), "sni_parser::StartsWithHttpMethod CONNECT");
    Expect(!StartsWithHttpMethod("SSH-2.0-OpenSSH"), "sni_parser::StartsWithHttpMethod 非 HTTP");

    const std::string http1 = "GET / HTTP/1.1\r\nhOsT: Example.COM:8080\r\n\r\n";
    Expect(SniffDomain(reinterpret_cast<const uint8_t*>(http1.data()), http1.size(), host, proto) &&
               host == "example.com" && proto == "HTTP",
           "sni_parser::ParseHttpHost 大小写与端口剥离");
    const std::string httpV6 = "POST /api HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n";
    Expect(ParseHttpHost(reinterpret_cast<const uint8_t*>(httpV6.data()), httpV6.size(), host) &&
               host == "[2001:db8::1]",
           "sni_parser::ParseHttpHost IPv6 字面量Host保留");
    const std::string httpNoHost = "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n";
    Expect(!ParseHttpHost(reinterpret_cast<const uint8_t*>(httpNoHost.data()), httpNoHost.size(), host),
           "sni_parser::ParseHttpHost 缺失 Host 返回 false");

    DomainMatcher m;
    m.LoadFromText("# 代理域名\ngithub.com\n*.google.com, .openai.com # AI\n");
    Expect(m.Match("github.com") && m.Match("api.github.com") && m.Match("a.b.github.com"),
           "DomainMatcher 精确与多级子域匹配");
    Expect(!m.Match("badgithub.com"), "DomainMatcher 防后缀误匹配");
    Expect(m.Match("google.com") && m.Match("www.google.com"), "DomainMatcher *. 前缀归一化");
    Expect(m.Match("api.openai.com"), "DomainMatcher . 前缀归一化");
    Expect(!m.Match("baidu.com") && !m.Match(""), "DomainMatcher 未命中与空串");
    m.LoadFromCsv("*");
    Expect(m.IsMatchAll() && m.Match("any.domain.invalid"), "DomainMatcher LoadFromCsv 通配 *");
}

void TestProcessRules() {
    Expect(ExtractBaseName(R"(C:\Windows\System32\CURL.EXE)") == "curl.exe",
           "process_rules::ExtractBaseName Windows 路径");
    Expect(ExtractBaseName("/usr/bin/Python.exe") == "python.exe",
           "process_rules::ExtractBaseName POSIX 路径");
    Expect(ExtractBaseName("  Edge.exe  ") == "edge.exe",
           "process_rules::ExtractBaseName 仅文件名去空白");

    ProcessRuleSet prs;
    prs.SetSelfPid(1000);
    prs.LoadFromText("# 白名单\nC:\\Tools\\Curl.exe\npython.exe, verge-mihomo.exe\n");
    prs.AddExcludedProcess("custom-proxy.exe");

    Expect(prs.ShouldIntercept(2000, "curl.exe"), "ProcessRuleSet 命中白名单 curl.exe");
    Expect(prs.ShouldIntercept(2001, R"(C:\Py\PYTHON.EXE)"), "ProcessRuleSet 完整路径大小写兼容");
    Expect(!prs.ShouldIntercept(1000, "curl.exe"), "ProcessRuleSet 强制排除自身 PID");
    Expect(!prs.ShouldIntercept(0, "curl.exe"), "ProcessRuleSet 排除 PID=0");
    Expect(prs.IsExcluded(3000, "verge-mihomo.exe") && !prs.ShouldIntercept(3000, "verge-mihomo.exe"),
           "ProcessRuleSet 强制排除 Clash 内核即使误填白名单");
    Expect(!prs.ShouldIntercept(3001, "custom-proxy.exe"), "ProcessRuleSet 自定义排除项");
    Expect(!prs.ShouldIntercept(4000, "notepad.exe"), "ProcessRuleSet 未在白名单不拦截");

    // OR（或关系）路由决策全真值表测试
    Expect(DecideRoute(false, false, false, false) == RouteDecision::Direct &&
               !IsProxyDecision(RouteDecision::Direct) &&
               std::string(RouteDecisionAction(RouteDecision::Direct)) == "DIRECT",
           "DecideRoute 均未命中 -> DIRECT");
    Expect(DecideRoute(true, false, false, false) == RouteDecision::ProxyByProcess &&
               IsProxyDecision(RouteDecision::ProxyByProcess) &&
               std::string(RouteDecisionAction(RouteDecision::ProxyByProcess)) == "PROXY:PROC",
           "DecideRoute 仅命中进程(无域名) -> PROXY:PROC");
    Expect(DecideRoute(true, true, false, false) == RouteDecision::ProxyByProcess,
           "DecideRoute 仅命中进程(域名未命中) -> PROXY:PROC");
    Expect(DecideRoute(false, true, true, false) == RouteDecision::ProxyByDomain &&
               IsProxyDecision(RouteDecision::ProxyByDomain) &&
               std::string(RouteDecisionAction(RouteDecision::ProxyByDomain)) == "PROXY:DOMAIN",
           "DecideRoute 仅命中域名 -> PROXY:DOMAIN");
    Expect(DecideRoute(true, true, true, false) == RouteDecision::ProxyByBoth &&
               IsProxyDecision(RouteDecision::ProxyByBoth) &&
               std::string(RouteDecisionAction(RouteDecision::ProxyByBoth)) == "PROXY:BOTH",
           "DecideRoute 进程与域名双命中 -> PROXY:BOTH");
    Expect(DecideRoute(false, false, false, true) == RouteDecision::ProxyByDomain,
           "DecideRoute 域名通配 * -> PROXY:DOMAIN");
}

void TestNatTable() {
    const uint32_t ipPub = ParseV4Net("8.8.8.8");
    const uint32_t ipFake = ParseV4Net("198.18.0.54");
    Expect(FormatIpv4(ipPub) == "8.8.8.8", "nat_table::FormatIpv4");
    Expect(IsPrivateOrSpecialIpv4(ParseV4Net("127.0.0.1")), "IsPrivateOrSpecialIpv4 回环");
    Expect(IsPrivateOrSpecialIpv4(ParseV4Net("10.0.0.1")), "IsPrivateOrSpecialIpv4 10/8");
    Expect(IsPrivateOrSpecialIpv4(ParseV4Net("172.16.5.1")), "IsPrivateOrSpecialIpv4 172.16/12");
    Expect(IsPrivateOrSpecialIpv4(ParseV4Net("192.168.1.2")), "IsPrivateOrSpecialIpv4 192.168/16");
    Expect(IsPrivateOrSpecialIpv4(ParseV4Net("100.64.0.1")), "IsPrivateOrSpecialIpv4 CGNAT");
    Expect(IsPrivateOrSpecialIpv4(ParseV4Net("169.254.1.1")), "IsPrivateOrSpecialIpv4 Link-Local");
    Expect(IsPrivateOrSpecialIpv4(ParseV4Net("224.0.0.1")), "IsPrivateOrSpecialIpv4 组播");
    Expect(!IsPrivateOrSpecialIpv4(ipPub), "IsPrivateOrSpecialIpv4 公网放行");
    Expect(!IsPrivateOrSpecialIpv4(ipFake), "IsPrivateOrSpecialIpv4 保留 Clash Fake-IP 198.18.0.54");

    const Ipv6Bytes v6Fake = ParseV6Net("2001:2::5b");
    Expect(FormatIpv6(v6Fake) == "2001:2::5b", "nat_table::FormatIpv6");
    Expect(IsPrivateOrSpecialIpv6(ParseV6Net("::")), "IsPrivateOrSpecialIpv6 ::");
    Expect(IsPrivateOrSpecialIpv6(ParseV6Net("::1")), "IsPrivateOrSpecialIpv6 ::1");
    Expect(IsPrivateOrSpecialIpv6(ParseV6Net("fe80::1")), "IsPrivateOrSpecialIpv6 fe80::/10");
    Expect(IsPrivateOrSpecialIpv6(ParseV6Net("fc00::1")), "IsPrivateOrSpecialIpv6 fc00::/7");
    Expect(IsPrivateOrSpecialIpv6(ParseV6Net("ff02::1")), "IsPrivateOrSpecialIpv6 组播");
    Expect(IsPrivateOrSpecialIpv6(ParseV6Net("::ffff:127.0.0.1")), "IsPrivateOrSpecialIpv6 v4-mapped 私网");
    Expect(!IsPrivateOrSpecialIpv6(ParseV6Net("::ffff:8.8.8.8")), "IsPrivateOrSpecialIpv6 v4-mapped 公网");
    Expect(!IsPrivateOrSpecialIpv6(ParseV6Net("240e:e9:6002:1fd::1")), "IsPrivateOrSpecialIpv6 公网放行");
    Expect(!IsPrivateOrSpecialIpv6(v6Fake), "IsPrivateOrSpecialIpv6 保留 Clash Fake-IPv6 2001:2::5b");

    NatTableV4 t4;
    t4.Upsert({ipPub, 50001}, {ipFake, 443, 1234, "curl.exe", false, 100});
    NatEntryV4 e4{};
    Expect(t4.Find({ipPub, 50001}, e4) && e4.origDstPortHost == 443 && e4.processName == "curl.exe",
           "NatTableV4 Upsert & Find");
    Expect(t4.Touch({ipPub, 50001}, 500), "NatTableV4 Touch 存在项");
    Expect(!t4.Touch({ipPub, 50002}, 500), "NatTableV4 Touch 不存在项");
    t4.Upsert({ipFake, 50003}, {ipFake, 80, 1235, "a.exe", false, 50});
    Expect(t4.CleanupExpired(550, 300) == 1 && t4.Size() == 1, "NatTableV4 CleanupExpired");
    Expect(t4.Erase({ipPub, 50001}) && t4.Size() == 0, "NatTableV4 Erase");

    NatTableV6 t6;
    const Ipv6Bytes v6Local = ParseV6Net("240e::1");
    t6.Upsert({v6Fake, 60001}, {v6Local, 443, 2222, "curl.exe", false, 200});
    NatEntryV6 e6{};
    Expect(t6.Find({v6Fake, 60001}, e6) && e6.pid == 2222 && e6.localIp == v6Local,
           "NatTableV6 Upsert & Find");
    // 简单并发读写压测（无崩溃无数据丢失）
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&t6, &v6Fake, &v6Local, i]() {
            for (uint16_t j = 0; j < 200; ++j) {
                uint16_t port = static_cast<uint16_t>(10000 + i * 200 + j);
                t6.Upsert({v6Fake, port}, {v6Local, 443, 1, "t.exe", false, 1000});
                t6.Touch({v6Fake, port}, 1001);
            }
        });
    }
    for (auto& th : threads) th.join();
    Expect(t6.Size() == 801, "NatTableV6 多线程并发写入一致性");
    t6.Clear();
    Expect(t6.Size() == 0, "NatTableV6 Clear");
}

void TestConfig() {
    std::string h;
    uint16_t p = 0;
    Expect(ParseHostPort("127.0.0.1:9988", h, p) && h == "127.0.0.1" && p == 9988,
           "config::ParseHostPort IPv4");
    Expect(ParseHostPort("[::1]:1080", h, p) && h == "::1" && p == 1080,
           "config::ParseHostPort IPv6");
    Expect(!ParseHostPort("127.0.0.1:0", h, p) && !ParseHostPort("127.0.0.1:70000", h, p) &&
               !ParseHostPort("badformat", h, p),
           "config::ParseHostPort 非法输入拒绝");

    AppConfig cfg;
    std::string err;
    Expect(ValidateConfig(cfg, err), "config::ValidateConfig 默认配置有效");
    AppConfig bad = cfg;
    bad.listenPort = bad.proxyPort;
    Expect(!ValidateConfig(bad, err), "config::ValidateConfig 端口冲突拒绝");
    bad = cfg;
    bad.processesText = " # 仅注释 \n ";
    Expect(ValidateConfig(bad, err), "config::ValidateConfig 仅域名模式合法");
    bad = cfg;
    bad.domainsText = "";
    Expect(ValidateConfig(bad, err), "config::ValidateConfig 仅进程模式合法");
    bad = cfg;
    bad.processesText = "";
    bad.domainsText = "";
    bad.logAllConnections = true;
    Expect(ValidateConfig(bad, err), "config::ValidateConfig 全空+全量观测合法");
    bad.logAllConnections = false;
    Expect(!ValidateConfig(bad, err), "config::ValidateConfig 全空且关闭观测拒绝");

    const std::string raw = "a\"b\\c\nd\te";
    std::string unesc;
    Expect(UnescapeJson(EscapeJson(raw), unesc) && unesc == raw, "config::Escape/UnescapeJson 往返");
    Expect(UnescapeJson("\\u4e2d\\u6587", unesc) && unesc == "中文", "config::UnescapeJson Unicode 中文");
    Expect(!UnescapeJson("bad\\q", unesc), "config::UnescapeJson 非法转义拒绝");

    cfg.proxyHost = "127.0.0.1";
    cfg.proxyPort = 7897;
    cfg.listenPort = 34020;
    cfg.processesText = "curl.exe\npython.exe # 中文注释";
    cfg.domainsText = "google.com\ngithub.com";
    cfg.enableIpv6 = false;
    cfg.blockQuic = true;
    cfg.includePrivate = true;
    cfg.logAllConnections = false;
    cfg.verbose = true;

    AppConfig roundTrip;
    Expect(DeserializeConfigJson(SerializeConfigJson(cfg), roundTrip, err) &&
               roundTrip.proxyPort == 7897 && roundTrip.listenPort == 34020 &&
               roundTrip.processesText == cfg.processesText &&
               roundTrip.domainsText == cfg.domainsText &&
               !roundTrip.enableIpv6 && roundTrip.blockQuic &&
               roundTrip.includePrivate && !roundTrip.logAllConnections && roundTrip.verbose,
           "config::Serialize/DeserializeConfigJson 完整往返");

    AppConfig partial;
    Expect(DeserializeConfigJson("{\"proxyPort\": 10808, \"extra\": {\"k\": [1,2]}}", partial, err) &&
               partial.proxyPort == 10808 && partial.listenPort == 34010 &&
               partial.enableIpv6 && partial.logAllConnections,
           "config::DeserializeConfigJson 缺失字段默认值回退与未知字段跳过");
    Expect(!DeserializeConfigJson("{broken json", partial, err), "config::DeserializeConfigJson 损坏 JSON 拒绝");

    char tempDir[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tempDir);
    std::string tmpPath = std::string(tempDir) + "wfp_poc_unit_cfg.json";
    std::string saveErr;
    const bool saveOk = SaveConfigFile(tmpPath, cfg, saveErr);
    Expect(saveOk, "config::SaveConfigFile (" + tmpPath + ")" + (saveErr.empty() ? "" : " err=" + saveErr));
    AppConfig loaded;
    std::string loadErr;
    const bool loadOk = LoadConfigFile(tmpPath, loaded, loadErr);
    Expect(loadOk && loaded.proxyPort == 7897,
           "config::LoadConfigFile" + (loadErr.empty() ? "" : " err=" + loadErr));
    std::remove(tmpPath.c_str());
    Expect(!LoadConfigFile(tmpPath, loaded, err), "config::LoadConfigFile 不存在文件返回 false");
}

void TestSocks5CodecAndE2E(bool runE2e, const std::string& socksHost, uint16_t socksPort,
                           const std::string& targetHost, uint16_t targetPort) {
    std::vector<uint8_t> req;
    std::string err;
    Expect(BuildSocks5ConnectRequest("example.com", 443, Socks5Atyp::Domain, req, err) &&
               req.size() == 4 + 1 + 11 + 2 && req[3] == 0x03 && req[4] == 11 &&
               req[req.size() - 2] == 0x01 && req[req.size() - 1] == 0xBB,
           "socks5::BuildSocks5ConnectRequest DOMAIN");
    Expect(BuildSocks5ConnectRequest("127.0.0.1", 80, Socks5Atyp::Ipv4, req, err) &&
               req.size() == 10 && req[3] == 0x01 && req[4] == 127 && req[7] == 1,
           "socks5::BuildSocks5ConnectRequest IPv4");
    Expect(BuildSocks5ConnectRequest("2001:2::5b", 443, Socks5Atyp::Ipv6, req, err) &&
               req.size() == 22 && req[3] == 0x04 && req[4] == 0x20 && req[5] == 0x01,
           "socks5::BuildSocks5ConnectRequest IPv6");
    Expect(!BuildSocks5ConnectRequest("", 443, Socks5Atyp::Domain, req, err),
           "socks5::BuildSocks5ConnectRequest 空域名拒绝");
    Expect(!BuildSocks5ConnectRequest(std::string(256, 'a'), 443, Socks5Atyp::Domain, req, err),
           "socks5::BuildSocks5ConnectRequest 超长域名拒绝");
    Expect(!BuildSocks5ConnectRequest("example.com", 0, Socks5Atyp::Domain, req, err),
           "socks5::BuildSocks5ConnectRequest 端口0拒绝");
    Expect(!BuildSocks5ConnectRequest("not-an-ip", 443, Socks5Atyp::Ipv4, req, err),
           "socks5::BuildSocks5ConnectRequest 非法 IPv4 拒绝");

    size_t tailLen = 0;
    bool needDlen = false;
    const uint8_t okV4[4] = {0x05, 0x00, 0x00, 0x01};
    Expect(ParseSocks5ReplyHeader(okV4, tailLen, needDlen, err) && tailLen == 6 && !needDlen,
           "socks5::ParseSocks5ReplyHeader IPv4");
    const uint8_t okDom[4] = {0x05, 0x00, 0x00, 0x03};
    Expect(ParseSocks5ReplyHeader(okDom, tailLen, needDlen, err) && needDlen,
           "socks5::ParseSocks5ReplyHeader DOMAIN");
    const uint8_t okV6[4] = {0x05, 0x00, 0x00, 0x04};
    Expect(ParseSocks5ReplyHeader(okV6, tailLen, needDlen, err) && tailLen == 18 && !needDlen,
           "socks5::ParseSocks5ReplyHeader IPv6");
    const uint8_t failRep[4] = {0x05, 0x05, 0x00, 0x01};
    Expect(!ParseSocks5ReplyHeader(failRep, tailLen, needDlen, err),
           "socks5::ParseSocks5ReplyHeader REP 拒绝");

    if (!runE2e) return;

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        Expect(false, "WSAStartup 初始化");
        return;
    }

    double latencyMs = 0.0;
    const bool testOk = TestSocks5Proxy(socksHost, socksPort, latencyMs, err);
    Expect(testOk, "socks5::TestSocks5Proxy 端到端握手 (" + std::to_string(latencyMs) + "ms)" +
                       (err.empty() ? "" : " err=" + err));

    auto echoCheck = [&](const std::string& label, const std::string& host, Socks5Atyp atyp, const std::string& payload) {
        SOCKET s = ConnectViaSocks5Ex(socksHost, socksPort, host, targetPort, atyp, err);
        bool ok = (s != INVALID_SOCKET);
        if (ok) {
            ok = SendAll(s, reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
            std::vector<uint8_t> buf(payload.size());
            ok = ok && RecvExact(s, buf.data(), buf.size());
            ok = ok && std::string(reinterpret_cast<const char*>(buf.data()), buf.size()) == payload;
            closesocket(s);
        }
        Expect(ok, label + (err.empty() ? "" : " err=" + err));
    };

    echoCheck("socks5::ConnectViaSocks5Ex DOMAIN Echo", targetHost, Socks5Atyp::Domain, "hello-domain");
    echoCheck("socks5::ConnectViaSocks5Ex IPv4 Echo", "127.0.0.1", Socks5Atyp::Ipv4, "hello-v4");
    echoCheck("socks5::ConnectViaSocks5Ex IPv6 Echo", "::1", Socks5Atyp::Ipv6, "hello-v6");

    WSACleanup();
}

void TestProxyEngineHelpers() {
    // 校验 4 种过滤表达式组合均能通过 WinDivert 官方编译器语法验证（纯用户态，无需驱动）
    const struct {
        bool v6;
        bool quic;
        const char* label;
    } combos[] = {
        {false, false, "IPv4 + 无QUIC"},
        {false, true,  "IPv4 + QUIC拦截"},
        {true,  false, "双栈 + 无QUIC"},
        {true,  true,  "双栈 + QUIC拦截"},
    };
    for (const auto& c : combos) {
        const std::string f = BuildWinDivertFilter(c.v6, c.quic);
        const char* errStr = nullptr;
        UINT errPos = 0;
        BOOL ok = WinDivertHelperCompileFilter(f.c_str(), WINDIVERT_LAYER_NETWORK,
                                               nullptr, 0, &errStr, &errPos);
        Expect(ok == TRUE, std::string("ProxyEngine::BuildWinDivertFilter 语法合法 [") + c.label + "]");

        const std::string sf = ProcessTracker::BuildSocketLayerFilter(c.v6, c.quic);
        BOOL sok = WinDivertHelperCompileFilter(sf.c_str(), WINDIVERT_LAYER_SOCKET,
                                                nullptr, 0, &errStr, &errPos);
        Expect(sok == TRUE, std::string("ProcessTracker::BuildSocketLayerFilter 语法合法 [") + c.label + "]");
    }

    ProxyEngine engine;
    Expect(!engine.IsRunning(), "ProxyEngine 初始未运行");
    engine.UpdateRules("curl.exe", "google.com", true, true);
    EngineStats st = engine.GetStats();
    Expect(st.proxyCount == 0 && st.directCount == 0 && st.quicDropCount == 0 &&
               st.activeConnections == 0 && st.natV4Count == 0 && st.natV6Count == 0,
           "ProxyEngine::UpdateRules 热更新与 GetStats 初始值");

    // 确认运行进程枚举可用且包含当前测试进程或 explorer/svchost 至少一项
    auto procs = ProcessTracker::ListRunningProcessNames();
    Expect(!procs.empty(), "ProcessTracker::ListRunningProcessNames 非空");

    ProcessTracker tracker;
    Expect(tracker.IsExcluded(0, "verge-mihomo.exe"), "ProcessTracker::IsExcluded 排除 Clash 内核");
    Expect(tracker.IsExcluded(GetCurrentProcessId(), "anything.exe"), "ProcessTracker::IsExcluded 排除自身 PID");
    Expect(!tracker.IsExcluded(999999, "curl.exe"), "ProcessTracker::IsExcluded 不误排普通进程");
}

void TestRequestRecorder() {
    Expect(EscapeCsvField("plain.com") == "plain.com", "request_recorder::EscapeCsvField 普通串");
    Expect(EscapeCsvField("a,b\"c") == "\"a,b\"\"c\"", "request_recorder::EscapeCsvField 逗号与引号转义");
    Expect(CsvHeaderLine().find("域名") != std::string::npos &&
               CsvHeaderLine().find("目标IP") != std::string::npos &&
               CsvHeaderLine().find("端口") != std::string::npos &&
               CsvHeaderLine().find("进程") != std::string::npos,
           "request_recorder::CsvHeaderLine 包含四要素表头");

    RequestRecord rec;
    rec.timestamp = "2026-12-24 14:20:00";
    rec.action = "PROXY";
    rec.processName = "curl.exe";
    rec.pid = 1234;
    rec.domain = "www.google.com";
    rec.targetIp = "2001:2::5b";
    rec.targetPort = 443;
    rec.protocol = "TLS";

    const std::string csvRow = FormatRequestCsvRow(rec);
    Expect(csvRow == "2026-12-24 14:20:00,PROXY,curl.exe,1234,www.google.com,2001:2::5b,443,TLS",
           "request_recorder::FormatRequestCsvRow");
    const std::string logLine = FormatRequestLogLine(rec);
    Expect(logLine.find("[PROXY]") != std::string::npos &&
               logLine.find("curl.exe") != std::string::npos &&
               logLine.find("domain=www.google.com") != std::string::npos &&
               logLine.find("ip=2001:2::5b:443") != std::string::npos,
           "request_recorder::FormatRequestLogLine");

    RequestRecord emptyRec;
    emptyRec.timestamp = "2026-12-24 14:20:01";
    emptyRec.action = "BYPASS";
    emptyRec.targetIp = "1.1.1.1";
    emptyRec.targetPort = 53;
    Expect(FormatRequestCsvRow(emptyRec).find(",-,-,") != std::string::npos ||
               FormatRequestCsvRow(emptyRec).find(",-,1.1.1.1,53,-") != std::string::npos,
           "request_recorder::FormatRequestCsvRow 空字段占位 '-'");

    const std::string ts = FormatCurrentTimestamp();
    Expect(ts.size() == 19 && ts[4] == '-' && ts[10] == ' ' && ts[13] == ':',
           "request_recorder::FormatCurrentTimestamp 格式");

    // RequestRecorder 写入 UTF-8 BOM + 表头 + 追加不重复表头 + 并发安全
    char tempDir[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tempDir);
    const std::string csvPath = std::string(tempDir) + "wfp_poc_unit_requests.csv";
    std::remove(csvPath.c_str());

    std::string err;
    {
        RequestRecorder rr;
        const bool okOpen = rr.Open(csvPath, err);
        Expect(okOpen && rr.IsOpen() && rr.FilePath() == csvPath,
               "RequestRecorder::Open 新文件" + (err.empty() ? "" : " err=" + err));
        Expect(rr.Record(rec) && rr.Count() == 1, "RequestRecorder::Record 首条记录");
        rr.Close();
        Expect(!rr.IsOpen(), "RequestRecorder::Close");
    }
    {
        RequestRecorder rr2;
        const bool okReopen = rr2.Open(csvPath, err);
        Expect(okReopen, "RequestRecorder::Open 追加模式");
        std::vector<std::thread> workers;
        for (int i = 0; i < 4; ++i) {
            workers.emplace_back([&rr2, rec, i]() {
                for (int j = 0; j < 5; ++j) {
                    RequestRecord r = rec;
                    r.pid = static_cast<uint32_t>(i * 100 + j);
                    rr2.Record(r);
                }
            });
        }
        for (auto& th : workers) th.join();
        Expect(rr2.Count() == 20, "RequestRecorder 多线程并发记录计数");
        rr2.Close();
    }

    // 读取校验：开头为 UTF-8 BOM，仅 1 条表头，共 1 + 1 + 20 = 22 行
    std::ifstream ifs(csvPath, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    ifs.close();
    std::remove(csvPath.c_str());
    const bool hasBom = content.size() >= 3 &&
                        static_cast<unsigned char>(content[0]) == 0xEF &&
                        static_cast<unsigned char>(content[1]) == 0xBB &&
                        static_cast<unsigned char>(content[2]) == 0xBF;
    size_t lineCount = 0;
    for (char c : content) {
        if (c == '\n') ++lineCount;
    }
    size_t headerHits = 0;
    const std::string hdr = CsvHeaderLine();
    size_t searchPos = 0;
    while ((searchPos = content.find(hdr, searchPos)) != std::string::npos) {
        ++headerHits;
        searchPos += hdr.size();
    }
    Expect(hasBom && headerHits == 1 && lineCount == 22,
           "RequestRecorder CSV BOM/表头唯一性/总行数校验 (lines=" + std::to_string(lineCount) +
               " headers=" + std::to_string(headerHits) + ")");

    // ObserveTable 观测去重表测试
    ObserveTable obs;
    obs.TrackSyn("k1", 100, "chrome.exe", 10);
    obs.TrackSyn("k2", 200, "ssh.exe", 20);
    obs.TrackSyn("k3", 300, "old.exe", 5);
    Expect(obs.Size() == 3, "ObserveTable::TrackSyn & Size");

    uint32_t pid = 0;
    std::string pname;
    Expect(obs.ConsumeForPayload("k1", pid, pname) && pid == 100 && pname == "chrome.exe",
           "ObserveTable::ConsumeForPayload 首次成功");
    Expect(!obs.ConsumeForPayload("k1", pid, pname),
           "ObserveTable::ConsumeForPayload 重复调用返回 false");
    Expect(!obs.ConsumeOnClose("k1", pid, pname) && obs.Size() == 2,
           "ObserveTable::ConsumeOnClose 已记录连接不重复补记");
    Expect(obs.ConsumeOnClose("k2", pid, pname) && pid == 200 && pname == "ssh.exe",
           "ObserveTable::ConsumeOnClose 未记录连接兜底补记");
    Expect(obs.CleanupExpired(100, 50) == 1 && obs.Size() == 0,
           "ObserveTable::CleanupExpired");
    obs.TrackSyn("k4", 400, "a.exe", 100);
    obs.Clear();
    Expect(obs.Size() == 0, "ObserveTable::Clear");

    // ComputeLogTrimPos 日志整行对齐裁剪纯函数测试
    Expect(ComputeLogTrimPos(L"line1\r\nline2\r\n", 100, 50) == 0,
           "request_recorder::ComputeLogTrimPos 未超限返回 0");
    const std::wstring multiLine = L"aaaa\r\nbbbb\r\ncccc\r\ndddd\r\n";
    const size_t cutAligned = ComputeLogTrimPos(multiLine, 15, 12);
    Expect(cutAligned == 12 && multiLine.substr(cutAligned) == L"cccc\r\ndddd\r\n",
           "request_recorder::ComputeLogTrimPos 超限按整行边界对齐裁剪");
    const std::wstring noNewLine(40, L'x');
    Expect(ComputeLogTrimPos(noNewLine, 20, 10) == 30,
           "request_recorder::ComputeLogTrimPos 无换行符兜底裁剪");
}

}  // namespace

int main(int argc, char* argv[]) {
    SetConsoleOutputCP(CP_UTF8);

    TestSniParser();
    TestProcessRules();
    TestNatTable();
    TestConfig();
    TestRequestRecorder();

    bool runE2e = (argc == 6 && std::string(argv[1]) == "--socks5");
    if (runE2e) {
        TestSocks5CodecAndE2E(true, argv[2],
                              static_cast<uint16_t>(std::atoi(argv[3])),
                              argv[4],
                              static_cast<uint16_t>(std::atoi(argv[5])));
    } else {
        TestSocks5CodecAndE2E(false, "", 0, "", 0);
    }

    TestProxyEngineHelpers();

    std::cout << "\n汇总: PASS=" << g_passed << " FAIL=" << g_failed << "\n";
    return (g_failed == 0) ? 0 : 1;
}

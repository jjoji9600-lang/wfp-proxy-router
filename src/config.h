#pragma once

#include "sni_parser.h"

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>

namespace wfp_poc {

// 应用运行配置（UI 与 CLI 共用）
struct AppConfig {
    std::string proxyHost = "127.0.0.1";
    uint16_t proxyPort = 9988;
    uint16_t listenPort = 34010;
    std::string processesText = "curl.exe";
    std::string domainsText = "google.com\ngithub.com";
    bool enableIpv6 = true;
    bool blockQuic = true;
    bool includePrivate = false;
    bool logAllConnections = true;
    bool verbose = false;
};

// 解析 "host:port" 格式字符串（也支持 IPv6 字面量 "[::1]:9988"）
inline bool ParseHostPort(const std::string& input, std::string& outHost, uint16_t& outPort) {
    outHost.clear();
    outPort = 0;

    std::string s = TrimAscii(input);
    if (s.empty()) {
        return false;
    }

    std::string hostPart;
    std::string portPart;
    if (s.front() == '[') {
        const size_t closeBracket = s.find(']');
        if (closeBracket == std::string::npos || closeBracket + 2 >= s.size() || s[closeBracket + 1] != ':') {
            return false;
        }
        hostPart = s.substr(1, closeBracket - 1);
        portPart = s.substr(closeBracket + 2);
    } else {
        const size_t colon = s.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= s.size()) {
            return false;
        }
        hostPart = TrimAscii(s.substr(0, colon));
        portPart = TrimAscii(s.substr(colon + 1));
    }

    char* endPtr = nullptr;
    unsigned long p = std::strtoul(portPart.c_str(), &endPtr, 10);
    if (endPtr == portPart.c_str() || *endPtr != '\0' || p == 0 || p > 65535) {
        return false;
    }
    if (hostPart.empty()) {
        return false;
    }

    outHost = hostPart;
    outPort = static_cast<uint16_t>(p);
    return true;
}

// 校验配置合法性
inline bool ValidateConfig(const AppConfig& cfg, std::string& errMsg) {
    errMsg.clear();
    if (TrimAscii(cfg.proxyHost).empty()) {
        errMsg = "上游代理地址不能为空。";
        return false;
    }
    if (cfg.proxyPort == 0) {
        errMsg = "上游代理端口必须在 1-65535 之间。";
        return false;
    }
    if (cfg.listenPort == 0) {
        errMsg = "本地监听端口必须在 1-65535 之间。";
        return false;
    }
    if (cfg.listenPort == cfg.proxyPort) {
        errMsg = "本地监听端口不能与上游代理端口相同。";
        return false;
    }
    // 支持 OR 模式：仅填进程 / 仅填域名 / 两者都填 / 全空但开启全量观测
    const bool hasProc = !SplitRuleTokens(cfg.processesText).empty();
    const bool hasDomain = !SplitRuleTokens(cfg.domainsText).empty();
    if (!hasProc && !hasDomain && !cfg.logAllConnections) {
        errMsg = "请至少填写代理进程或代理域名，或开启“记录所有进程请求”进入纯观测模式。";
        return false;
    }
    return true;
}

// JSON 字符串转义
inline std::string EscapeJson(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static const char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

// JSON 字符串反转义（不含外层双引号）
inline bool UnescapeJson(const std::string& escaped, std::string& out) {
    out.clear();
    out.reserve(escaped.size());
    for (size_t i = 0; i < escaped.size(); ++i) {
        char c = escaped[i];
        if (c != '\\') {
            out.push_back(c);
            continue;
        }
        if (i + 1 >= escaped.size()) {
            return false;
        }
        char n = escaped[++i];
        switch (n) {
            case '\"': out.push_back('\"'); break;
            case '\\': out.push_back('\\'); break;
            case '/':  out.push_back('/');  break;
            case 'b':  out.push_back('\b'); break;
            case 'f':  out.push_back('\f'); break;
            case 'n':  out.push_back('\n'); break;
            case 'r':  out.push_back('\r'); break;
            case 't':  out.push_back('\t'); break;
            case 'u': {
                if (i + 4 >= escaped.size()) {
                    return false;
                }
                unsigned int code = 0;
                for (int k = 0; k < 4; ++k) {
                    char h = escaped[i + 1 + k];
                    code <<= 4;
                    if (h >= '0' && h <= '9') code |= static_cast<unsigned int>(h - '0');
                    else if (h >= 'a' && h <= 'f') code |= static_cast<unsigned int>(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') code |= static_cast<unsigned int>(h - 'A' + 10);
                    else return false;
                }
                i += 4;
                if (code <= 0x7F) {
                    out.push_back(static_cast<char>(code));
                } else if (code <= 0x7FF) {
                    out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                    out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                } else {
                    out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                    out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                }
                break;
            }
            default:
                return false;
        }
    }
    return true;
}

// 序列化配置为格式化 JSON 字符串
inline std::string SerializeConfigJson(const AppConfig& cfg) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"proxyHost\": \"" << EscapeJson(cfg.proxyHost) << "\",\n"
        << "  \"proxyPort\": " << cfg.proxyPort << ",\n"
        << "  \"listenPort\": " << cfg.listenPort << ",\n"
        << "  \"processesText\": \"" << EscapeJson(cfg.processesText) << "\",\n"
        << "  \"domainsText\": \"" << EscapeJson(cfg.domainsText) << "\",\n"
        << "  \"enableIpv6\": " << (cfg.enableIpv6 ? "true" : "false") << ",\n"
        << "  \"blockQuic\": " << (cfg.blockQuic ? "true" : "false") << ",\n"
        << "  \"includePrivate\": " << (cfg.includePrivate ? "true" : "false") << ",\n"
        << "  \"logAllConnections\": " << (cfg.logAllConnections ? "true" : "false") << ",\n"
        << "  \"verbose\": " << (cfg.verbose ? "true" : "false") << "\n"
        << "}\n";
    return oss.str();
}

namespace detail {

inline void SkipWs(const std::string& s, size_t& pos) {
    while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
        ++pos;
    }
}

inline bool ParseJsonStringToken(const std::string& s, size_t& pos, std::string& out) {
    SkipWs(s, pos);
    if (pos >= s.size() || s[pos] != '\"') {
        return false;
    }
    ++pos;
    std::string raw;
    while (pos < s.size()) {
        char c = s[pos++];
        if (c == '\\') {
            if (pos >= s.size()) return false;
            raw.push_back(c);
            raw.push_back(s[pos++]);
        } else if (c == '\"') {
            return UnescapeJson(raw, out);
        } else {
            raw.push_back(c);
        }
    }
    return false;
}

inline bool ParseJsonBoolToken(const std::string& s, size_t& pos, bool& out) {
    SkipWs(s, pos);
    if (s.compare(pos, 4, "true") == 0) {
        out = true;
        pos += 4;
        return true;
    }
    if (s.compare(pos, 5, "false") == 0) {
        out = false;
        pos += 5;
        return true;
    }
    return false;
}

inline bool ParseJsonUint16Token(const std::string& s, size_t& pos, uint16_t& out) {
    SkipWs(s, pos);
    size_t start = pos;
    while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
        ++pos;
    }
    if (pos == start) {
        return false;
    }
    unsigned long val = std::strtoul(s.substr(start, pos - start).c_str(), nullptr, 10);
    if (val > 65535) {
        return false;
    }
    out = static_cast<uint16_t>(val);
    return true;
}

inline bool SkipUnknownJsonValue(const std::string& s, size_t& pos) {
    SkipWs(s, pos);
    if (pos >= s.size()) return false;
    if (s[pos] == '\"') {
        std::string tmp;
        return ParseJsonStringToken(s, pos, tmp);
    }
    if (s[pos] == '{' || s[pos] == '[') {
        int depth = 0;
        bool inStr = false;
        while (pos < s.size()) {
            char c = s[pos++];
            if (inStr) {
                if (c == '\\' && pos < s.size()) ++pos;
                else if (c == '\"') inStr = false;
            } else {
                if (c == '\"') inStr = true;
                else if (c == '{' || c == '[') ++depth;
                else if (c == '}' || c == ']') {
                    if (--depth == 0) return true;
                }
            }
        }
        return false;
    }
    while (pos < s.size() && s[pos] != ',' && s[pos] != '}' && !std::isspace(static_cast<unsigned char>(s[pos]))) {
        ++pos;
    }
    return true;
}

}  // namespace detail

// 从 JSON 字符串反序列化配置（缺失字段保持默认值；语法损坏返回 false）
inline bool DeserializeConfigJson(const std::string& json, AppConfig& outCfg, std::string& errMsg) {
    errMsg.clear();
    AppConfig cfg;  // 未出现的字段回退到默认值
    size_t pos = 0;
    detail::SkipWs(json, pos);
    if (pos >= json.size() || json[pos] != '{') {
        errMsg = "配置文件不是有效的 JSON 对象。";
        return false;
    }
    ++pos;

    while (true) {
        detail::SkipWs(json, pos);
        if (pos >= json.size()) {
            errMsg = "JSON 对象未正常闭合。";
            return false;
        }
        if (json[pos] == '}') {
            ++pos;
            break;
        }

        std::string key;
        if (!detail::ParseJsonStringToken(json, pos, key)) {
            errMsg = "JSON 字段名解析失败。";
            return false;
        }
        detail::SkipWs(json, pos);
        if (pos >= json.size() || json[pos] != ':') {
            errMsg = "JSON 缺少冒号分隔符。";
            return false;
        }
        ++pos;

        bool ok = true;
        if (key == "proxyHost") ok = detail::ParseJsonStringToken(json, pos, cfg.proxyHost);
        else if (key == "proxyPort") ok = detail::ParseJsonUint16Token(json, pos, cfg.proxyPort);
        else if (key == "listenPort") ok = detail::ParseJsonUint16Token(json, pos, cfg.listenPort);
        else if (key == "processesText") ok = detail::ParseJsonStringToken(json, pos, cfg.processesText);
        else if (key == "domainsText") ok = detail::ParseJsonStringToken(json, pos, cfg.domainsText);
        else if (key == "enableIpv6") ok = detail::ParseJsonBoolToken(json, pos, cfg.enableIpv6);
        else if (key == "blockQuic") ok = detail::ParseJsonBoolToken(json, pos, cfg.blockQuic);
        else if (key == "includePrivate") ok = detail::ParseJsonBoolToken(json, pos, cfg.includePrivate);
        else if (key == "logAllConnections") ok = detail::ParseJsonBoolToken(json, pos, cfg.logAllConnections);
        else if (key == "verbose") ok = detail::ParseJsonBoolToken(json, pos, cfg.verbose);
        else ok = detail::SkipUnknownJsonValue(json, pos);

        if (!ok) {
            errMsg = "JSON 字段值解析失败: " + key;
            return false;
        }

        detail::SkipWs(json, pos);
        if (pos < json.size() && json[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < json.size() && json[pos] == '}') {
            ++pos;
            break;
        }
        errMsg = "JSON 缺少逗号或右大括号。";
        return false;
    }

    detail::SkipWs(json, pos);
    if (pos != json.size()) {
        errMsg = "JSON 末尾存在多余字符。";
        return false;
    }

    outCfg = cfg;
    return true;
}

// 保存配置到指定 JSON 文件
inline bool SaveConfigFile(const std::string& path, const AppConfig& cfg, std::string& errMsg) {
    errMsg.clear();
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        errMsg = "无法写入配置文件: " + path;
        return false;
    }
    const std::string data = SerializeConfigJson(cfg);
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
    if (!ofs.good()) {
        errMsg = "写入配置文件失败: " + path;
        return false;
    }
    return true;
}

// 从指定 JSON 文件加载配置
inline bool LoadConfigFile(const std::string& path, AppConfig& outCfg, std::string& errMsg) {
    errMsg.clear();
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        errMsg = "无法打开配置文件: " + path;
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return DeserializeConfigJson(oss.str(), outCfg, errMsg);
}

}  // namespace wfp_poc

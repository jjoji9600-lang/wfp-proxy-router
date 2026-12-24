#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <sstream>
#include <string>
#include <vector>

namespace wfp_poc {

// 将字符串转为小写（ASCII 安全）
inline std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

// 去除首尾空白字符
inline std::string TrimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

// 按行和逗号拆分规则文本，并自动剔除 # 之后的注释与空白条目
inline std::vector<std::string> SplitRuleTokens(const std::string& text) {
    std::vector<std::string> tokens;
    std::stringstream lineStream(text);
    std::string line;
    while (std::getline(lineStream, line)) {
        // 支持整行注释与行内 # 注释
        const size_t hashPos = line.find('#');
        if (hashPos != std::string::npos) {
            line = line.substr(0, hashPos);
        }
        std::stringstream itemStream(line);
        std::string item;
        while (std::getline(itemStream, item, ',')) {
            std::string trimmed = TrimAscii(item);
            if (!trimmed.empty()) {
                tokens.push_back(trimmed);
            }
        }
    }
    return tokens;
}

// 严格边界检查解析 TLS ClientHello 中的 SNI (Server Name Indication, extension 0x0000)
// 兼容 TLS 1.0/1.1/1.2/1.3（Record 版本通常为 0x0301~0x0303，Hello 版本 0x0301~0x0304）
inline bool ParseTlsSni(const uint8_t* data, size_t len, std::string& outHost) {
    outHost.clear();
    // TLS Record 头至少 5 字节
    if (!data || len < 5) {
        return false;
    }
    // ContentType: Handshake (0x16)
    if (data[0] != 0x16) {
        return false;
    }
    // Legacy record version: TLS major=3, minor in [0..4]
    if (data[1] != 0x03 || data[2] > 0x04) {
        return false;
    }

    const size_t recordLen = (static_cast<size_t>(data[3]) << 8) | data[4];
    const size_t availEnd = (std::min)(len, static_cast<size_t>(5) + recordLen);
    size_t pos = 5;

    // Handshake 头至少 4 字节: msg_type(1) + length(3)
    if (pos + 4 > availEnd) {
        return false;
    }
    // HandshakeType: ClientHello (0x01)
    if (data[pos] != 0x01) {
        return false;
    }
    const size_t hsLen = (static_cast<size_t>(data[pos + 1]) << 16) |
                         (static_cast<size_t>(data[pos + 2]) << 8) |
                         static_cast<size_t>(data[pos + 3]);
    pos += 4;

    const size_t hsEnd = (std::min)(availEnd, pos + hsLen);

    // ClientHello 固定部分: client_version(2) + random(32)
    if (pos + 34 > hsEnd) {
        return false;
    }
    pos += 34;

    // Session ID
    if (pos + 1 > hsEnd) {
        return false;
    }
    const size_t sessionIdLen = data[pos++];
    if (pos + sessionIdLen > hsEnd) {
        return false;
    }
    pos += sessionIdLen;

    // Cipher Suites
    if (pos + 2 > hsEnd) {
        return false;
    }
    const size_t cipherSuitesLen = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
    pos += 2;
    if (pos + cipherSuitesLen > hsEnd) {
        return false;
    }
    pos += cipherSuitesLen;

    // Compression Methods
    if (pos + 1 > hsEnd) {
        return false;
    }
    const size_t compLen = data[pos++];
    if (pos + compLen > hsEnd) {
        return false;
    }
    pos += compLen;

    // Extensions 总长度
    if (pos + 2 > hsEnd) {
        return false;
    }
    const size_t extTotalLen = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
    pos += 2;
    const size_t extEnd = (std::min)(hsEnd, pos + extTotalLen);

    // 遍历所有扩展，寻找 server_name (0x0000)
    while (pos + 4 <= extEnd) {
        const uint16_t extType = static_cast<uint16_t>((data[pos] << 8) | data[pos + 1]);
        const size_t extLen = (static_cast<size_t>(data[pos + 2]) << 8) | data[pos + 3];
        pos += 4;
        if (pos + extLen > extEnd) {
            return false;
        }

        if (extType == 0x0000) {
            const size_t sniEnd = pos + extLen;
            if (pos + 2 > sniEnd) {
                return false;
            }
            const size_t listLen = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
            pos += 2;
            const size_t listEnd = (std::min)(sniEnd, pos + listLen);

            while (pos + 3 <= listEnd) {
                const uint8_t nameType = data[pos];
                const size_t nameLen = (static_cast<size_t>(data[pos + 1]) << 8) | data[pos + 2];
                pos += 3;
                if (pos + nameLen > listEnd) {
                    return false;
                }
                // host_name 类型为 0x00
                if (nameType == 0x00 && nameLen > 0) {
                    outHost.assign(reinterpret_cast<const char*>(data + pos), nameLen);
                    outHost = ToLowerAscii(TrimAscii(outHost));
                    // 去掉末尾可能存在的根域点号
                    while (!outHost.empty() && outHost.back() == '.') {
                        outHost.pop_back();
                    }
                    return !outHost.empty();
                }
                pos += nameLen;
            }
            return false;
        }

        pos += extLen;
    }

    return false;
}

// 判断首行是否为常见 HTTP 请求方法
inline bool StartsWithHttpMethod(const std::string& line) {
    static const char* kMethods[] = {
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ",
        "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "
    };
    for (const char* m : kMethods) {
        if (line.rfind(m, 0) == 0) {
            return true;
        }
    }
    return false;
}

// 从 HTTP 明文请求首包中提取 Host 请求头（去除端口与空白）
inline bool ParseHttpHost(const uint8_t* data, size_t len, std::string& outHost) {
    outHost.clear();
    if (!data || len < 10) {
        return false;
    }

    // 只检查前 8KB，防止异常大包
    const size_t inspectLen = (std::min)(len, static_cast<size_t>(8192));
    std::string text(reinterpret_cast<const char*>(data), inspectLen);

    size_t lineStart = 0;
    bool firstLine = true;
    while (lineStart < text.size()) {
        size_t lineEnd = text.find('\n', lineStart);
        if (lineEnd == std::string::npos) {
            lineEnd = text.size();
        }
        std::string line = text.substr(lineStart, lineEnd - lineStart);
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        if (firstLine) {
            if (!StartsWithHttpMethod(line)) {
                return false;
            }
            firstLine = false;
        } else {
            // 空行表示请求头结束
            if (line.empty()) {
                break;
            }
            const size_t colon = line.find(':');
            if (colon != std::string::npos) {
                std::string key = ToLowerAscii(TrimAscii(line.substr(0, colon)));
                if (key == "host") {
                    std::string val = TrimAscii(line.substr(colon + 1));
                    if (val.empty()) {
                        return false;
                    }
                    // 处理 IPv6 字面量 "[::1]:8080" 与普通 "example.com:8080"
                    if (val.front() == '[') {
                        const size_t closeBracket = val.find(']');
                        if (closeBracket != std::string::npos) {
                            val = val.substr(0, closeBracket + 1);
                        }
                    } else {
                        const size_t portColon = val.find(':');
                        if (portColon != std::string::npos) {
                            val = val.substr(0, portColon);
                        }
                    }
                    val = ToLowerAscii(TrimAscii(val));
                    while (!val.empty() && val.back() == '.') {
                        val.pop_back();
                    }
                    if (!val.empty()) {
                        outHost = val;
                        return true;
                    }
                    return false;
                }
            }
        }

        lineStart = lineEnd + 1;
    }

    return false;
}

// 综合嗅探首包域名：优先 TLS SNI，其次 HTTP Host
inline bool SniffDomain(const uint8_t* data, size_t len, std::string& outHost, std::string& outProto) {
    outHost.clear();
    outProto.clear();
    if (ParseTlsSni(data, len, outHost)) {
        outProto = "TLS";
        return true;
    }
    if (ParseHttpHost(data, len, outHost)) {
        outProto = "HTTP";
        return true;
    }
    return false;
}

// 域名规则匹配器：支持 "*" 全匹配以及精确/子域名后缀匹配
// 支持逗号分隔、换行分隔及 "#" 注释；例如 "github.com" 匹配 "github.com" 与 "api.github.com"，不误匹配 "badgithub.com"
class DomainMatcher {
public:
    void LoadFromText(const std::string& text) {
        rules_.clear();
        matchAll_ = false;

        for (const auto& token : SplitRuleTokens(text)) {
            std::string r = ToLowerAscii(token);
            if (r == "*") {
                matchAll_ = true;
                continue;
            }
            // 支持用户习惯的 "*.example.com" 或 ".example.com" 写法，归一化为 "example.com"
            if (r.rfind("*.", 0) == 0) {
                r = r.substr(2);
            } else if (!r.empty() && r.front() == '.') {
                r = r.substr(1);
            }
            while (!r.empty() && r.back() == '.') {
                r.pop_back();
            }
            if (!r.empty()) {
                rules_.push_back(r);
            }
        }
    }

    // 兼容旧接口：逗号分隔字符串加载规则
    void LoadFromCsv(const std::string& csv) {
        LoadFromText(csv);
    }

    bool Match(const std::string& host) const {
        if (matchAll_) {
            return true;
        }
        if (host.empty()) {
            return false;
        }
        std::string h = ToLowerAscii(TrimAscii(host));
        while (!h.empty() && h.back() == '.') {
            h.pop_back();
        }
        if (h.empty()) {
            return false;
        }

        for (const auto& rule : rules_) {
            if (h == rule) {
                return true;
            }
            if (h.size() > rule.size() + 1) {
                const size_t prefixLen = h.size() - rule.size();
                if (h[prefixLen - 1] == '.' && h.compare(prefixLen, rule.size(), rule) == 0) {
                    return true;
                }
            }
        }
        return false;
    }

    bool IsMatchAll() const { return matchAll_; }
    const std::vector<std::string>& Rules() const { return rules_; }

private:
    bool matchAll_ = false;
    std::vector<std::string> rules_;
};

}  // namespace wfp_poc

#pragma once

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <unordered_map>

namespace wfp_poc {

// 单条连接请求记录（完整包含时间、动作、进程、PID、域名、目标IP、端口、协议）
struct RequestRecord {
    std::string timestamp;    // YYYY-MM-DD HH:MM:SS
    std::string action;       // PROXY / DIRECT / BYPASS / QUIC-DROP
    std::string processName;  // 例如 curl.exe
    uint32_t pid = 0;
    std::string domain;       // 嗅探到的域名，无则输出 "-"
    std::string targetIp;     // 目标 IPv4 或 IPv6
    uint16_t targetPort = 0;  // 目标端口
    std::string protocol;     // TLS / HTTP / TCP / UDP
};

// RFC 4180 标准 CSV 字段转义
inline std::string EscapeCsvField(const std::string& field) {
    bool needQuote = false;
    for (char c : field) {
        if (c == ',' || c == '\"' || c == '\r' || c == '\n') {
            needQuote = true;
            break;
        }
    }
    if (!needQuote) {
        return field;
    }
    std::string out;
    out.reserve(field.size() + 4);
    out.push_back('\"');
    for (char c : field) {
        if (c == '\"') {
            out.push_back('\"');
        }
        out.push_back(c);
    }
    out.push_back('\"');
    return out;
}

// CSV 表头行（UTF-8）
inline std::string CsvHeaderLine() {
    return "时间,动作,进程,PID,域名,目标IP,端口,协议";
}

// 生成当前本地时间戳（YYYY-MM-DD HH:MM:SS）
inline std::string FormatCurrentTimestamp() {
    const std::time_t now = std::time(nullptr);
    std::tm localTm{};
    localtime_s(&localTm, &now);
    char buf[32] = {0};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
                  localTm.tm_year + 1900, localTm.tm_mon + 1, localTm.tm_mday,
                  localTm.tm_hour, localTm.tm_min, localTm.tm_sec);
    return std::string(buf);
}

// 格式化单条 CSV 行（无换行符）
inline std::string FormatRequestCsvRow(const RequestRecord& rec) {
    const std::string dom = rec.domain.empty() ? "-" : rec.domain;
    const std::string proto = rec.protocol.empty() ? "-" : rec.protocol;
    const std::string proc = rec.processName.empty() ? "-" : rec.processName;
    std::ostringstream oss;
    oss << EscapeCsvField(rec.timestamp) << ','
        << EscapeCsvField(rec.action) << ','
        << EscapeCsvField(proc) << ','
        << rec.pid << ','
        << EscapeCsvField(dom) << ','
        << EscapeCsvField(rec.targetIp) << ','
        << rec.targetPort << ','
        << EscapeCsvField(proto);
    return oss.str();
}

// 格式化单条实时日志行，清晰对齐展示动作、进程、域名、目标IP、端口与协议
inline std::string FormatRequestLogLine(const RequestRecord& rec) {
    const std::string dom = rec.domain.empty() ? "-" : rec.domain;
    const std::string proto = rec.protocol.empty() ? "-" : rec.protocol;
    const std::string proc = rec.processName.empty() ? "-" : rec.processName;
    std::ostringstream oss;
    oss << "[" << rec.action << "] "
        << proc << " (pid=" << rec.pid << ") "
        << "domain=" << dom << " "
        << "ip=" << rec.targetIp << ":" << rec.targetPort << " "
        << "proto=" << proto;
    return oss.str();
}

// 纯函数：计算日志框超过 maxChars 时的整行对齐裁剪偏移（保留末尾约 keepChars 字符）
// 未超限时返回 0；找不到换行符时按目标偏移兜底裁剪，防止单超长行卡死日志框
inline size_t ComputeLogTrimPos(const std::wstring& text, size_t maxChars, size_t keepChars) {
    if (text.size() <= maxChars) {
        return 0;
    }
    const size_t targetCut = (text.size() > keepChars) ? (text.size() - keepChars) : text.size();
    if (targetCut > 0 && text[targetCut - 1] == L'\n') {
        return targetCut;
    }
    const size_t nl = text.find(L'\n', targetCut);
    if (nl != std::wstring::npos && nl + 1 < text.size()) {
        return nl + 1;
    }
    return targetCut;
}

// 线程安全 CSV 请求记录器：新文件自动写 UTF-8 BOM 与表头，已有文件追加不重复写表头
class RequestRecorder {
public:
    RequestRecorder() = default;
    ~RequestRecorder() { Close(); }

    bool Open(const std::string& filePath, std::string& errMsg) {
        std::lock_guard<std::mutex> lock(mutex_);
        errMsg.clear();
        if (ofs_.is_open()) {
            ofs_.close();
        }
        filePath_ = filePath;

        bool needHeader = true;
        {
            std::ifstream check(filePath, std::ios::binary | std::ios::ate);
            if (check.is_open() && check.tellg() > 0) {
                needHeader = false;
            }
        }

        ofs_.open(filePath, std::ios::binary | std::ios::out | std::ios::app);
        if (!ofs_.is_open()) {
            errMsg = "无法打开请求记录文件: " + filePath;
            return false;
        }

        if (needHeader) {
            // 写入 UTF-8 BOM，确保 Excel / 记事本打开中文表头不乱码
            static const char kBom[3] = {'\xEF', '\xBB', '\xBF'};
            ofs_.write(kBom, 3);
            const std::string header = CsvHeaderLine() + "\r\n";
            ofs_.write(header.data(), static_cast<std::streamsize>(header.size()));
            ofs_.flush();
        }
        return true;
    }

    void Close() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (ofs_.is_open()) {
            ofs_.flush();
            ofs_.close();
        }
    }

    // 记录一条请求；即使 CSV 文件未打开也会递增计数（供无文件权限降级时使用）
    bool Record(const RequestRecord& rec) {
        recordedCount_.fetch_add(1);
        std::lock_guard<std::mutex> lock(mutex_);
        if (!ofs_.is_open()) {
            return false;
        }
        const std::string line = FormatRequestCsvRow(rec) + "\r\n";
        ofs_.write(line.data(), static_cast<std::streamsize>(line.size()));
        ofs_.flush();
        return ofs_.good();
    }

    void ResetCount() { recordedCount_.store(0); }
    uint64_t Count() const { return recordedCount_.load(); }
    bool IsOpen() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return ofs_.is_open();
    }
    std::string FilePath() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return filePath_;
    }

private:
    mutable std::mutex mutex_;
    std::ofstream ofs_;
    std::string filePath_;
    std::atomic<uint64_t> recordedCount_{0};
};

// 轻量级非白名单连接观测去重表（确保每条被观察连接最多记录一次）
class ObserveTable {
public:
    void TrackSyn(const std::string& key, uint32_t pid, const std::string& processName, uint64_t nowMs) {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        map_[key] = Entry{pid, processName, false, nowMs};
    }

    // 首个带负载包到达时原子标记 logged=true 并返回 true；若已记录或不存在则返回 false
    bool ConsumeForPayload(const std::string& key, uint32_t& outPid, std::string& outProcessName) {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        auto it = map_.find(key);
        if (it == map_.end() || it->second.logged) {
            return false;
        }
        it->second.logged = true;
        outPid = it->second.pid;
        outProcessName = it->second.processName;
        return true;
    }

    // 连接关闭（FIN/RST）时移除表项；若此前从未记录过 payload，返回 true 以便兜底补记
    bool ConsumeOnClose(const std::string& key, uint32_t& outPid, std::string& outProcessName) {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        auto it = map_.find(key);
        if (it == map_.end()) {
            return false;
        }
        const bool needLog = !it->second.logged;
        if (needLog) {
            outPid = it->second.pid;
            outProcessName = it->second.processName;
        }
        map_.erase(it);
        return needLog;
    }

    size_t CleanupExpired(uint64_t nowMs, uint64_t ttlMs) {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        size_t removed = 0;
        for (auto it = map_.begin(); it != map_.end();) {
            if (nowMs >= it->second.createdMs && (nowMs - it->second.createdMs) > ttlMs) {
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
    struct Entry {
        uint32_t pid = 0;
        std::string processName;
        bool logged = false;
        uint64_t createdMs = 0;
    };

    mutable std::shared_mutex mutex_;
    std::unordered_map<std::string, Entry> map_;
};

}  // namespace wfp_poc

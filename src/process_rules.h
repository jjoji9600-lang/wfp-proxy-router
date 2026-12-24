#pragma once

#include "sni_parser.h"

#include <cstdint>
#include <string>
#include <unordered_set>

namespace wfp_poc {

// 从完整路径中提取小写进程基名（同时兼容 '\' 与 '/'）
inline std::string ExtractBaseName(const std::string& path) {
    const size_t slash = path.find_last_of("\\/");
    std::string file = (slash != std::string::npos) ? path.substr(slash + 1) : path;
    return ToLowerAscii(TrimAscii(file));
}

// 纯逻辑进程白名单与安全排除集合（零系统依赖，便于完整单元测试）
class ProcessRuleSet {
public:
    ProcessRuleSet() {
        // 默认强制排除常见代理客户端与内核，防止死循环与 Clash 冲突
        static const char* kDefaultExcludes[] = {
            "clash.exe",
            "clash-meta.exe",
            "mihomo.exe",
            "verge-mihomo.exe",
            "clash-verge.exe",
            "clash-verge-service.exe",
            "flclash.exe",
            "flclashcore.exe"
        };
        for (const char* name : kDefaultExcludes) {
            excludedNames_.insert(name);
        }
    }

    void SetSelfPid(uint32_t pid) { selfPid_ = pid; }
    uint32_t SelfPid() const { return selfPid_; }

    // 从多行/逗号分隔文本加载目标进程白名单（自动忽略 # 注释与空行，支持填入完整路径）
    void LoadFromText(const std::string& text) {
        targetNames_.clear();
        for (const auto& token : SplitRuleTokens(text)) {
            std::string base = ExtractBaseName(token);
            if (!base.empty()) {
                targetNames_.insert(base);
            }
        }
    }

    // 追加额外排除的进程名
    void AddExcludedProcess(const std::string& nameOrPath) {
        std::string base = ExtractBaseName(nameOrPath);
        if (!base.empty()) {
            excludedNames_.insert(base);
        }
    }

    // 判断是否为被排除进程（自身 PID 或代理内核）
    bool IsExcluded(uint32_t pid, const std::string& baseNameOrPath) const {
        if (pid != 0 && selfPid_ != 0 && pid == selfPid_) {
            return true;
        }
        const std::string base = ExtractBaseName(baseNameOrPath);
        return excludedNames_.count(base) > 0;
    }

    // 判断该进程是否应被本程序引流：PID 非零、未被排除、且命中白名单
    bool ShouldIntercept(uint32_t pid, const std::string& baseNameOrPath) const {
        if (pid == 0) {
            return false;
        }
        if (IsExcluded(pid, baseNameOrPath)) {
            return false;
        }
        const std::string base = ExtractBaseName(baseNameOrPath);
        return targetNames_.count(base) > 0;
    }

    const std::unordered_set<std::string>& TargetNames() const { return targetNames_; }
    const std::unordered_set<std::string>& ExcludedNames() const { return excludedNames_; }

private:
    uint32_t selfPid_ = 0;
    std::unordered_set<std::string> targetNames_;
    std::unordered_set<std::string> excludedNames_;
};

// OR（或关系）路由决策结果：
//   - 命中进程规则：该进程的所有流量走代理（无论是否有域名、域名是什么）
//   - 命中域名规则：任意非排除进程访问该域名走代理
//   - 两者均命中：ProxyByBoth
//   - 均未命中：Direct
enum class RouteDecision {
    Direct = 0,
    ProxyByProcess = 1,
    ProxyByDomain = 2,
    ProxyByBoth = 3
};

// 纯函数：计算「进程 OR 域名」路由决策
inline RouteDecision DecideRoute(bool processMatched,
                                 bool hasDomain,
                                 bool domainMatched,
                                 bool domainMatchAll) {
    const bool byDomain = domainMatchAll || (hasDomain && domainMatched);
    if (processMatched && byDomain) {
        return RouteDecision::ProxyByBoth;
    }
    if (processMatched) {
        return RouteDecision::ProxyByProcess;
    }
    if (byDomain) {
        return RouteDecision::ProxyByDomain;
    }
    return RouteDecision::Direct;
}

inline const char* RouteDecisionAction(RouteDecision d) {
    switch (d) {
        case RouteDecision::ProxyByProcess: return "PROXY:PROC";
        case RouteDecision::ProxyByDomain:  return "PROXY:DOMAIN";
        case RouteDecision::ProxyByBoth:    return "PROXY:BOTH";
        case RouteDecision::Direct:
        default:                            return "DIRECT";
    }
}

inline bool IsProxyDecision(RouteDecision d) {
    return d != RouteDecision::Direct;
}

}  // namespace wfp_poc

# wfp-proxy-router

轻量级 Windows **进程 + 域名** 透明引流工具，适合不想开启 Clash TUN 模式、但又希望按进程和域名将流量精准引流到 Clash / SOCKS5 代理的场景。

基于官方已签名的 **WinDivert 2.2.2**（底层为 WFP Callout 驱动，免开启 Windows 测试签名模式）+ **C++17** 原生 Win32 GUI，零第三方 UI 框架依赖，非目标进程零代理开销。

## 核心特性

- **进程 OR 域名（或关系）灵活分流**：
  - 填写 **代理进程**：该进程的**所有 TCP 流量**无条件走代理（`PROXY:PROC`）；
  - 填写 **代理域名**：**任意非排除进程**访问这些域名都走代理（`PROXY:DOMAIN`，支持 SNI / HTTP `Host` 嗅探与 Clash 远程 DNS 解析）；
  - 两者都命中标记为 `PROXY:BOTH`，均未命中直连（`DIRECT`）；
  - 支持任意一栏留空（仅进程、仅域名、两者或、或全空纯观测模式）。
- **双栈 IPv4 + IPv6 支持**：采用对称反射 NAT，同时覆盖 IPv4 与 IPv6 TCP 连接（保留 Clash Fake-IP 段 `198.18.0.0/15` 与 `2001:2::/48`）。
- **可选 QUIC 回落拦截**：可拦截目标进程的 UDP 443 出站包，促使浏览器/客户端回落 TCP 443 以接受 SNI 域名分流。
- **零冲突安全排除**：强制排除自身 PID 及常见代理内核进程（`clash.exe`, `mihomo.exe`, `verge-mihomo.exe`, `clash-verge.exe`, `flclash.exe` 等）。
- **全量请求记录（UI + CSV）**：默认记录所有进程的出站请求（含白名单 `PROXY` / `DIRECT` / `QUIC-DROP` 以及非白名单被动观测 `BYPASS`，非白名单零阻断零延迟），完整字段包括：`时间,动作,进程,PID,域名,目标IP,端口,协议`，自动写入带 UTF-8 BOM 的 `requests.csv`（Excel 直接打开无乱码）。
- **原生轻量 Win32 界面**：
  - 异步测速上游 SOCKS5 代理；
  - “选择运行进程...”多选过滤弹窗；
  - 一键 **打开记录 CSV** 查看历史请求；
  - 规则支持多行/逗号分隔与 `#` 注释，运行中点击 **保存并热生效** 即可秒级热更新，无需重启驱动；
  - 实时统计状态栏与跨线程安全日志窗口；
  - 非管理员启动引流时支持一键 UAC 提权重启。
- **全方法单元测试**：98 项自动化测试覆盖全部核心模块与边界防御，配合 GitHub Actions 门禁校验。

## 下载使用（Release）

1. 前往 [Releases](https://github.com/jjoji9600-lang/wfp-proxy-router/releases) 下载最新 `wfp-proxy-router-*-win64.zip`。
2. 解压到任意普通目录（如 `C:\Tools\WfpProxy\`）。
3. 双击 `WfpProxyUI.exe`：
   - 填写上游 SOCKS5/Mixed 代理地址（例如 Clash 的 `127.0.0.1:7890` 或 `127.0.0.1:9988`），点击 **测试代理**；
   - 添加目标进程（如 `curl.exe`）与要走代理的域名（如 `google.com`、`github.com`，`*` 表示该进程全部流量）；
   - 点击 **启动引流**（需要管理员权限以加载 `WinDivert64.sys`）。

> 若从带有特殊 ACL 限制的目录启动出现 `WinDivertOpen err=5`，请将解压后的文件移到普通目录（如 `C:\Tools\WfpProxy\`）再运行。

## 命令行（CLI）模式

```powershell
# 直接指定参数
wfp_proxy_poc.exe --process curl.exe --domains google.com,github.com --proxy 127.0.0.1:9988

# 从配置文件启动
wfp_proxy_poc.exe --config config.json
```

常用参数：`--listen-port <port>`、`--no-ipv6`、`--no-block-quic`、`--include-private`、`--verbose`。

## 工程结构

```text
src/
  sni_parser.h       # 字符串工具、注释拆分、TLS SNI / HTTP Host 解析、DomainMatcher
  process_rules.h    # ExtractBaseName、ProcessRuleSet（白名单 + 自身/Clash 强制排除）
  nat_table.h        # IPv4/IPv6 私网判定（保留 Clash Fake-IP）与线程安全 NAT 表
  config.h           # AppConfig、地址校验、零依赖 JSON 序列化与文件读写
  socks5_client.h    # SOCKS5 纯编解码（IPv4/IPv6/Domain）、测速与双栈直连
  process_tracker.h  # WinDivert SOCKET 层嗅探 + 系统 TCP/UDP 表兜底 + 进程枚举
  proxy_engine.h     # 双栈对称反射 NAT、QUIC 拦截与规则热更新引擎
  ui_main.cpp        # 原生 Win32 GUI（Common Controls 6.0 + PerMonitorV2 DPI）
  main.cpp           # 极简 CLI 入口
  app.manifest       # 视觉样式与 DPI 清单
  unit_tests.cpp     # 全模块方法单元测试与 SOCKS5 端到端校验
scripts/
  build.ps1          # 自动探测 MSVC 编译 GUI/CLI/单测（支持 -DownloadWinDivert）
  mock_socks5.py     # 本地模拟 SOCKS5 服务器（不碰 Clash 独立自测）
  verify_live.py     # 真机 IPv4 + IPv6 对接 Clash 对照验证脚本
.github/workflows/
  ci-release.yml     # GitHub Actions 自动编译、单测门禁与 Tag 自动发版
```

## 本地构建与测试

需要 Windows 10/11 + Visual Studio 2022（含 C++ x64 工具链）：

```powershell
# 一键下载官方 WinDivert 2.2.2 并编译全部目标
pwsh -File scripts/build.ps1 -DownloadWinDivert

# 运行单元测试（可配合 scripts/mock_socks5.py 执行 SOCKS5 端到端校验）
.\build\unit_tests.exe
```

## CI/CD 自动发版

仓库已配置 `.github/workflows/ci-release.yml`：
- 推送 `main` 或发起 PR 时自动在 `windows-latest` 上编译全部产物、运行 `unit_tests.exe`（含 `mock_socks5.py` 端到端校验）并上传构建 Artifact；
- 推送 `v*` 标签时自动发布对应版本的 GitHub Release 与 `SHA256SUMS.txt`：

```powershell
git tag v0.2.0
git push origin v0.2.0
```

## 开源协议与致谢

- 本项目源码采用 [MIT License](LICENSE) 开源（Copyright (c) 2026 jjoji9600-lang）。
- 二进制分发包中包含官方签名的 **WinDivert 2.2.2**（`WinDivert.dll`、`WinDivert64.sys`），遵循其上游 [LGPL v3](https://github.com/basil00/WinDivert) 协议。

// 原生 Win32 GUI 界面（零第三方依赖，微软雅黑 + Common Controls 6.0 + PerMonitorV2 DPI）
// 功能：
//   - 配置上游 SOCKS5 代理并异步测试连通性与延迟
//   - 可视化编辑进程白名单（含“选择运行进程”过滤多选弹窗）与域名规则（支持 # 注释）
//   - 开关 IPv6 TCP 重定向、目标进程 UDP 443 (QUIC) 拦截、私网地址与详细调试日志
//   - 运行中支持规则热更新（无需重启驱动）、实时统计状态栏与安全跨线程日志输出
//   - 非管理员点击“启动引流”时支持一键 UAC 提权重启

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>

#include "config.h"
#include "proxy_engine.h"
#include "socks5_client.h"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace wfp_poc;

// 自定义消息：后台线程安全向 UI 投递日志与代理测试结果
constexpr UINT WM_APP_LOG = WM_APP + 1;
constexpr UINT WM_APP_PROXY_TEST = WM_APP + 2;
constexpr UINT_PTR TIMER_STATS = 1;

// 控件 ID
constexpr int IDI_APP_ICON = 101;

enum ControlId : int {
    ID_EDIT_PROXY = 1001,
    ID_BTN_TEST_PROXY = 1002,
    ID_EDIT_LISTEN_PORT = 1003,
    ID_CHK_IPV6 = 1004,
    ID_CHK_BLOCK_QUIC = 1005,
    ID_CHK_INCLUDE_PRIV = 1006,
    ID_CHK_VERBOSE = 1007,
    ID_EDIT_PROCESSES = 1008,
    ID_BTN_PICK_PROC = 1009,
    ID_EDIT_DOMAINS = 1010,
    ID_BTN_START_STOP = 1011,
    ID_BTN_APPLY_SAVE = 1012,
    ID_BTN_CLEAR_LOG = 1013,
    ID_BTN_COPY_LOG = 1014,
    ID_EDIT_LOG = 1015,
    ID_STATUS_BAR = 1016,
    ID_CHK_LOG_ALL = 1017,
    ID_BTN_OPEN_CSV = 1018,
    // 进程选择弹窗控件
    ID_PICK_FILTER = 2001,
    ID_PICK_LIST = 2002,
    ID_PICK_OK = 2003,
    ID_PICK_CANCEL = 2004,
};

struct ProxyTestResult {
    bool ok = false;
    double latencyMs = 0.0;
    std::string message;
};

// 全局 UI 状态
HINSTANCE g_hInst = nullptr;
HWND g_hMain = nullptr;
HFONT g_uiFont = nullptr;
HFONT g_monoFont = nullptr;
ProxyEngine g_engine;
std::string g_configPath;
std::string g_recordCsvPath;
bool g_isAdmin = false;

// 主窗口控件句柄
HWND g_lblProxy = nullptr, g_editProxy = nullptr, g_btnTestProxy = nullptr;
HWND g_lblListen = nullptr, g_editListen = nullptr;
HWND g_grpTop = nullptr, g_grpProc = nullptr, g_grpDom = nullptr, g_grpLog = nullptr;
HWND g_chkIpv6 = nullptr, g_chkQuic = nullptr, g_chkPriv = nullptr, g_chkLogAll = nullptr, g_chkVerbose = nullptr;
HWND g_editProc = nullptr, g_btnPickProc = nullptr;
HWND g_editDom = nullptr;
HWND g_btnStartStop = nullptr, g_btnApply = nullptr, g_btnOpenCsv = nullptr, g_btnClearLog = nullptr, g_btnCopyLog = nullptr;
HWND g_editLog = nullptr, g_statusBar = nullptr;

// UTF-8 <-> UTF-16 转换辅助函数
std::wstring Utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), &out[0], len);
    return out;
}

std::string WideToUtf8(const std::wstring& wide) {
    if (wide.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()),
                                  nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()),
                        &out[0], len, nullptr, nullptr);
    return out;
}

std::string GetWindowTextUtf8(HWND hWnd) {
    int len = GetWindowTextLengthW(hWnd);
    if (len <= 0) return {};
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    int copied = GetWindowTextW(hWnd, &buf[0], len + 1);
    buf.resize(static_cast<size_t>(copied));
    return WideToUtf8(buf);
}

// Win32 Edit 控件换行符统一为 CRLF，配置存储统一为 LF
std::string NormalizeToLf(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c != '\r') out.push_back(c);
    }
    return out;
}

std::string NormalizeToCrlf(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\r') {
            if (i + 1 < s.size() && s[i + 1] == '\n') ++i;
            out += "\r\n";
        } else if (s[i] == '\n') {
            out += "\r\n";
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

// 取得当前可执行文件同目录下的指定文件路径
std::string GetExeSiblingPath(const wchar_t* fileName) {
    wchar_t exePath[MAX_PATH * 2] = {0};
    DWORD n = GetModuleFileNameW(nullptr, exePath, static_cast<DWORD>(sizeof(exePath) / sizeof(exePath[0])));
    std::wstring path(exePath, n);
    size_t slash = path.find_last_of(L"\\/");
    std::wstring dir = (slash != std::wstring::npos) ? path.substr(0, slash) : L".";
    return WideToUtf8(dir + L"\\" + fileName);
}

std::string GetDefaultConfigPath() {
    return GetExeSiblingPath(L"config.json");
}

// 当前时间前缀 [HH:MM:SS]
std::string TimePrefix() {
    std::time_t now = std::time(nullptr);
    std::tm localTm{};
    localtime_s(&localTm, &now);
    char buf[16] = {0};
    std::snprintf(buf, sizeof(buf), "[%02d:%02d:%02d] ",
                  localTm.tm_hour, localTm.tm_min, localTm.tm_sec);
    return std::string(buf);
}

// 安全跨线程追加日志到 UI 日志框
void PostLog(const std::string& msg) {
    if (!g_hMain || !IsWindow(g_hMain)) return;
    auto* copy = new std::string(TimePrefix() + msg);
    if (!PostMessageW(g_hMain, WM_APP_LOG, 0, reinterpret_cast<LPARAM>(copy))) {
        delete copy;
    }
}

void AppendLogLineUi(const std::string& utf8Line) {
    if (!g_editLog || !IsWindow(g_editLog)) return;
    constexpr size_t kMaxLogChars = 64000;
    constexpr size_t kKeepLogChars = 32000;
    const int curLen = GetWindowTextLengthW(g_editLog);
    // 日志超过 64K 字符时按整行边界裁剪至最近 32K，避免半行截断或撑爆控件上限
    if (curLen > static_cast<int>(kMaxLogChars)) {
        std::wstring buf(static_cast<size_t>(curLen) + 1, L'\0');
        const int copied = GetWindowTextW(g_editLog, &buf[0], curLen + 1);
        buf.resize(static_cast<size_t>(copied));
        const size_t cutPos = ComputeLogTrimPos(buf, kMaxLogChars, kKeepLogChars);
        if (cutPos > 0) {
            SendMessageW(g_editLog, EM_SETSEL, 0, static_cast<LPARAM>(cutPos));
            SendMessageW(g_editLog, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(L""));
        }
    }
    std::wstring lineW = Utf8ToWide(utf8Line + "\r\n");
    const int endPos = GetWindowTextLengthW(g_editLog);
    SendMessageW(g_editLog, EM_SETSEL, endPos, endPos);
    SendMessageW(g_editLog, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(lineW.c_str()));
    SendMessageW(g_editLog, EM_SCROLLCARET, 0, 0);
}

// 从界面读取 AppConfig
bool ReadConfigFromUi(AppConfig& cfg, std::string& errMsg) {
    errMsg.clear();
    const std::string proxyText = GetWindowTextUtf8(g_editProxy);
    if (!ParseHostPort(proxyText, cfg.proxyHost, cfg.proxyPort)) {
        errMsg = "上游代理地址格式无效，请输入 ip:port（例如 127.0.0.1:9988）。";
        return false;
    }
    const std::string listenText = TrimAscii(GetWindowTextUtf8(g_editListen));
    char* endPtr = nullptr;
    unsigned long lp = std::strtoul(listenText.c_str(), &endPtr, 10);
    if (listenText.empty() || !endPtr || *endPtr != '\0' || lp == 0 || lp > 65535) {
        errMsg = "本地监听端口无效（范围 1-65535）。";
        return false;
    }
    cfg.listenPort = static_cast<uint16_t>(lp);
    cfg.processesText = NormalizeToLf(GetWindowTextUtf8(g_editProc));
    cfg.domainsText = NormalizeToLf(GetWindowTextUtf8(g_editDom));
    cfg.enableIpv6 = (SendMessageW(g_chkIpv6, BM_GETCHECK, 0, 0) == BST_CHECKED);
    cfg.blockQuic = (SendMessageW(g_chkQuic, BM_GETCHECK, 0, 0) == BST_CHECKED);
    cfg.includePrivate = (SendMessageW(g_chkPriv, BM_GETCHECK, 0, 0) == BST_CHECKED);
    cfg.logAllConnections = (SendMessageW(g_chkLogAll, BM_GETCHECK, 0, 0) == BST_CHECKED);
    cfg.verbose = (SendMessageW(g_chkVerbose, BM_GETCHECK, 0, 0) == BST_CHECKED);
    return ValidateConfig(cfg, errMsg);
}

// 将 AppConfig 填充到界面
void ApplyConfigToUi(const AppConfig& cfg) {
    std::string proxyText = cfg.proxyHost + ":" + std::to_string(cfg.proxyPort);
    SetWindowTextW(g_editProxy, Utf8ToWide(proxyText).c_str());
    SetWindowTextW(g_editListen, Utf8ToWide(std::to_string(cfg.listenPort)).c_str());
    SetWindowTextW(g_editProc, Utf8ToWide(NormalizeToCrlf(cfg.processesText)).c_str());
    SetWindowTextW(g_editDom, Utf8ToWide(NormalizeToCrlf(cfg.domainsText)).c_str());
    SendMessageW(g_chkIpv6, BM_SETCHECK, cfg.enableIpv6 ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(g_chkQuic, BM_SETCHECK, cfg.blockQuic ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(g_chkPriv, BM_SETCHECK, cfg.includePrivate ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(g_chkLogAll, BM_SETCHECK, cfg.logAllConnections ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(g_chkVerbose, BM_SETCHECK, cfg.verbose ? BST_CHECKED : BST_UNCHECKED, 0);
}

void UpdateRunningControlsState() {
    const bool running = g_engine.IsRunning();
    SetWindowTextW(g_btnStartStop, running ? L"停止引流" : L"启动引流");
    // 运行中锁定需重启驱动的端口/过滤层参数，进程与域名等规则支持直接热生效
    EnableWindow(g_editProxy, !running);
    EnableWindow(g_editListen, !running);
    EnableWindow(g_chkIpv6, !running);
    EnableWindow(g_chkQuic, !running);
}

void UpdateStatusBar() {
    if (!g_statusBar || !IsWindow(g_statusBar)) return;
    const EngineStats st = g_engine.GetStats();
    std::ostringstream oss;
    oss << "状态: " << (g_engine.IsRunning() ? "运行中" : "已停止")
        << "  |  权限: " << (g_isAdmin ? "管理员" : "普通用户")
        << "  |  代理: " << st.proxyCount
        << "  |  直连: " << st.directCount
        << "  |  QUIC拦截: " << st.quicDropCount
        << "  |  已记录: " << st.recordedCount
        << "  |  活跃连接: " << st.activeConnections;
    SetWindowTextW(g_statusBar, Utf8ToWide(oss.str()).c_str());
}

// 一键以管理员权限重启自身
bool RelaunchAsAdmin() {
    wchar_t exePath[MAX_PATH * 2] = {0};
    GetModuleFileNameW(nullptr, exePath, static_cast<DWORD>(sizeof(exePath) / sizeof(exePath[0])));
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = exePath;
    sei.nShow = SW_SHOWNORMAL;
    return ShellExecuteExW(&sei) == TRUE;
}

// -------------------------------------------------------------------------
// 模态弹窗：选择当前系统运行中的进程并多选追加到白名单
// -------------------------------------------------------------------------
struct PickerState {
    std::vector<std::string> allNames;
    std::vector<std::string> selected;
    HWND hFilter = nullptr;
    HWND hList = nullptr;
    bool confirmed = false;
};

void RefreshPickerList(PickerState* st) {
    if (!st || !st->hList) return;
    const std::string filter = ToLowerAscii(TrimAscii(GetWindowTextUtf8(st->hFilter)));
    SendMessageW(st->hList, LB_RESETCONTENT, 0, 0);
    for (const auto& name : st->allNames) {
        if (filter.empty() || name.find(filter) != std::string::npos) {
            SendMessageW(st->hList, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Utf8ToWide(name).c_str()));
        }
    }
}

LRESULT CALLBACK PickerWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<PickerState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            st = reinterpret_cast<PickerState*>(cs->lpCreateParams);
            SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));

            HWND lbl = CreateWindowExW(0, L"STATIC", L"输入关键词过滤（支持 Ctrl/Shift 多选）:",
                                       WS_CHILD | WS_VISIBLE, 12, 10, 336, 20, hWnd, nullptr, g_hInst, nullptr);
            SendMessageW(lbl, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);

            st->hFilter = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                          WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                          12, 34, 336, 26, hWnd, reinterpret_cast<HMENU>(ID_PICK_FILTER), g_hInst, nullptr);
            SendMessageW(st->hFilter, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);

            st->hList = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"",
                                        WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_EXTENDEDSEL | LBS_NOTIFY,
                                        12, 68, 336, 270, hWnd, reinterpret_cast<HMENU>(ID_PICK_LIST), g_hInst, nullptr);
            SendMessageW(st->hList, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);

            HWND btnOk = CreateWindowExW(0, L"BUTTON", L"添加选中进程",
                                         WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                                         136, 350, 108, 30, hWnd, reinterpret_cast<HMENU>(ID_PICK_OK), g_hInst, nullptr);
            HWND btnCancel = CreateWindowExW(0, L"BUTTON", L"取消",
                                             WS_CHILD | WS_VISIBLE,
                                             256, 350, 92, 30, hWnd, reinterpret_cast<HMENU>(ID_PICK_CANCEL), g_hInst, nullptr);
            SendMessageW(btnOk, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);
            SendMessageW(btnCancel, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);

            RefreshPickerList(st);
            SetFocus(st->hFilter);
            return 0;
        }
        case WM_COMMAND: {
            const int id = LOWORD(wParam);
            const int code = HIWORD(wParam);
            if (id == ID_PICK_FILTER && code == EN_CHANGE) {
                RefreshPickerList(st);
            } else if (id == ID_PICK_OK || (id == ID_PICK_LIST && code == LBN_DBLCLK)) {
                int selCount = static_cast<int>(SendMessageW(st->hList, LB_GETSELCOUNT, 0, 0));
                if (selCount > 0) {
                    std::vector<int> indices(static_cast<size_t>(selCount));
                    SendMessageW(st->hList, LB_GETSELITEMS, selCount, reinterpret_cast<LPARAM>(indices.data()));
                    for (int idx : indices) {
                        int textLen = static_cast<int>(SendMessageW(st->hList, LB_GETTEXTLEN, idx, 0));
                        if (textLen > 0) {
                            std::wstring buf(static_cast<size_t>(textLen) + 1, L'\0');
                            SendMessageW(st->hList, LB_GETTEXT, idx, reinterpret_cast<LPARAM>(buf.data()));
                            buf.resize(static_cast<size_t>(textLen));
                            st->selected.push_back(WideToUtf8(buf));
                        }
                    }
                }
                st->confirmed = true;
                DestroyWindow(hWnd);
            } else if (id == ID_PICK_CANCEL) {
                DestroyWindow(hWnd);
            }
            return 0;
        }
        case WM_CLOSE:
            DestroyWindow(hWnd);
            return 0;
        default:
            return DefWindowProcW(hWnd, msg, wParam, lParam);
    }
}

void ShowProcessPickerDialog(HWND parent) {
    static bool registered = false;
    const wchar_t* clsName = L"WfpProxyProcPicker";
    if (!registered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = PickerWndProc;
        wc.hInstance = g_hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = clsName;
        RegisterClassExW(&wc);
        registered = true;
    }

    PickerState st;
    st.allNames = ProcessTracker::ListRunningProcessNames();

    RECT pr{};
    GetWindowRect(parent, &pr);
    const int dlgW = 376;
    const int dlgH = 430;
    const int x = pr.left + (pr.right - pr.left - dlgW) / 2;
    const int y = pr.top + (pr.bottom - pr.top - dlgH) / 2;

    EnableWindow(parent, FALSE);
    HWND hDlg = CreateWindowExW(WS_EX_DLGMODALFRAME, clsName, L"选择运行中的进程",
                                WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                                x, y, dlgW, dlgH, parent, nullptr, g_hInst, &st);

    MSG msg{};
    while (IsWindow(hDlg) && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            DestroyWindow(hDlg);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);

    if (st.confirmed && !st.selected.empty()) {
        std::string existing = NormalizeToLf(GetWindowTextUtf8(g_editProc));
        auto existingTokens = SplitRuleTokens(existing);
        for (auto& t : existingTokens) t = ExtractBaseName(t);

        std::string updated = existing;
        int added = 0;
        for (const auto& name : st.selected) {
            std::string lower = ExtractBaseName(name);
            if (std::find(existingTokens.begin(), existingTokens.end(), lower) != existingTokens.end()) {
                continue;
            }
            if (!updated.empty() && updated.back() != '\n') updated.push_back('\n');
            updated += lower;
            existingTokens.push_back(lower);
            ++added;
        }
        if (added > 0) {
            SetWindowTextW(g_editProc, Utf8ToWide(NormalizeToCrlf(updated)).c_str());
            PostLog("[UI] 已追加 " + std::to_string(added) + " 个进程到白名单。");
        }
    }
}

// -------------------------------------------------------------------------
// 主窗口布局（支持缩放自适应）
// -------------------------------------------------------------------------
void LayoutMainControls(int cw, int ch) {
    if (!g_grpTop) return;
    const int pad = 12;
    const int statusH = 24;
    const int innerW = (std::max)(300, cw - pad * 2);

    // 顶部配置组
    const int topH = 92;
    MoveWindow(g_grpTop, pad, pad, innerW, topH, TRUE);
    MoveWindow(g_lblProxy, pad + 14, pad + 26, 128, 22, TRUE);
    MoveWindow(g_editProxy, pad + 144, pad + 23, 170, 26, TRUE);
    MoveWindow(g_btnTestProxy, pad + 324, pad + 22, 86, 28, TRUE);
    MoveWindow(g_lblListen, pad + 428, pad + 26, 100, 22, TRUE);
    MoveWindow(g_editListen, pad + 528, pad + 23, 78, 26, TRUE);

    MoveWindow(g_chkIpv6, pad + 14, pad + 58, 96, 22, TRUE);
    MoveWindow(g_chkQuic, pad + 116, pad + 58, 212, 22, TRUE);
    MoveWindow(g_chkPriv, pad + 334, pad + 58, 120, 22, TRUE);
    MoveWindow(g_chkLogAll, pad + 460, pad + 58, 148, 22, TRUE);
    MoveWindow(g_chkVerbose, pad + 614, pad + 58, 128, 22, TRUE);

    // 中部规则区（左右双栏）与底部日志区按比例分配
    const int btnRowH = 34;
    const int midY = pad + topH + 10;
    const int remainH = (std::max)(260, ch - midY - btnRowH - statusH - pad * 2 - 14);
    const int midH = (std::max)(140, remainH * 48 / 100);
    const int colGap = 12;
    const int leftW = (innerW - colGap) / 2;
    const int rightX = pad + leftW + colGap;
    const int rightW = innerW - leftW - colGap;

    MoveWindow(g_grpProc, pad, midY, leftW, midH, TRUE);
    MoveWindow(g_btnPickProc, pad + leftW - 140, midY + 18, 128, 26, TRUE);
    MoveWindow(g_editProc, pad + 12, midY + 48, leftW - 24, midH - 60, TRUE);

    MoveWindow(g_grpDom, rightX, midY, rightW, midH, TRUE);
    MoveWindow(g_editDom, rightX + 12, midY + 26, rightW - 24, midH - 38, TRUE);

    // 操作按钮行
    const int btnY = midY + midH + 10;
    MoveWindow(g_btnStartStop, pad, btnY, 118, btnRowH, TRUE);
    MoveWindow(g_btnApply, pad + 128, btnY, 128, btnRowH, TRUE);
    MoveWindow(g_btnOpenCsv, pad + 266, btnY, 122, btnRowH, TRUE);
    MoveWindow(g_btnClearLog, pad + innerW - 196, btnY, 92, btnRowH, TRUE);
    MoveWindow(g_btnCopyLog, pad + innerW - 94, btnY, 94, btnRowH, TRUE);

    // 日志区
    const int logY = btnY + btnRowH + 10;
    const int logH = (std::max)(90, ch - logY - statusH - pad);
    MoveWindow(g_grpLog, pad, logY, innerW, logH, TRUE);
    MoveWindow(g_editLog, pad + 10, logY + 22, innerW - 20, logH - 32, TRUE);

    // 状态栏
    SendMessageW(g_statusBar, WM_SIZE, 0, 0);
}

void CreateMainControls(HWND hWnd) {
    auto setUi = [](HWND h) { SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE); };

    g_grpTop = CreateWindowExW(0, L"BUTTON", L"代理与拦截设置", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                               0, 0, 0, 0, hWnd, nullptr, g_hInst, nullptr);
    g_lblProxy = CreateWindowExW(0, L"STATIC", L"上游 SOCKS5 代理:", WS_CHILD | WS_VISIBLE,
                                 0, 0, 0, 0, hWnd, nullptr, g_hInst, nullptr);
    g_editProxy = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                  0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_EDIT_PROXY), g_hInst, nullptr);
    g_btnTestProxy = CreateWindowExW(0, L"BUTTON", L"测试代理", WS_CHILD | WS_VISIBLE,
                                     0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_BTN_TEST_PROXY), g_hInst, nullptr);
    g_lblListen = CreateWindowExW(0, L"STATIC", L"本地监听端口:", WS_CHILD | WS_VISIBLE,
                                  0, 0, 0, 0, hWnd, nullptr, g_hInst, nullptr);
    g_editListen = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_NUMBER,
                                   0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_EDIT_LISTEN_PORT), g_hInst, nullptr);

    g_chkIpv6 = CreateWindowExW(0, L"BUTTON", L"支持 IPv6", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_CHK_IPV6), g_hInst, nullptr);
    g_chkQuic = CreateWindowExW(0, L"BUTTON", L"禁用目标 QUIC (UDP 443)", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_CHK_BLOCK_QUIC), g_hInst, nullptr);
    g_chkPriv = CreateWindowExW(0, L"BUTTON", L"包含私网地址", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_CHK_INCLUDE_PRIV), g_hInst, nullptr);
    g_chkLogAll = CreateWindowExW(0, L"BUTTON", L"记录所有进程请求", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                  0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_CHK_LOG_ALL), g_hInst, nullptr);
    g_chkVerbose = CreateWindowExW(0, L"BUTTON", L"详细调试日志", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                   0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_CHK_VERBOSE), g_hInst, nullptr);

    g_grpProc = CreateWindowExW(0, L"BUTTON", L"代理进程（该进程全部流量走代理，与右侧为“或”关系）",
                                WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                0, 0, 0, 0, hWnd, nullptr, g_hInst, nullptr);
    g_btnPickProc = CreateWindowExW(0, L"BUTTON", L"选择运行进程...", WS_CHILD | WS_VISIBLE,
                                    0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_BTN_PICK_PROC), g_hInst, nullptr);
    g_editProc = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                 WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN,
                                 0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_EDIT_PROCESSES), g_hInst, nullptr);

    g_grpDom = CreateWindowExW(0, L"BUTTON", L"代理域名（任意进程访问均走代理，与左侧为“或”关系）",
                               WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                               0, 0, 0, 0, hWnd, nullptr, g_hInst, nullptr);
    g_editDom = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN,
                                0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_EDIT_DOMAINS), g_hInst, nullptr);

    g_btnStartStop = CreateWindowExW(0, L"BUTTON", L"启动引流", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                                     0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_BTN_START_STOP), g_hInst, nullptr);
    g_btnApply = CreateWindowExW(0, L"BUTTON", L"保存并热生效", WS_CHILD | WS_VISIBLE,
                                 0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_BTN_APPLY_SAVE), g_hInst, nullptr);
    g_btnOpenCsv = CreateWindowExW(0, L"BUTTON", L"打开记录 CSV", WS_CHILD | WS_VISIBLE,
                                   0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_BTN_OPEN_CSV), g_hInst, nullptr);
    g_btnClearLog = CreateWindowExW(0, L"BUTTON", L"清空日志", WS_CHILD | WS_VISIBLE,
                                    0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_BTN_CLEAR_LOG), g_hInst, nullptr);
    g_btnCopyLog = CreateWindowExW(0, L"BUTTON", L"复制日志", WS_CHILD | WS_VISIBLE,
                                   0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_BTN_COPY_LOG), g_hInst, nullptr);

    g_grpLog = CreateWindowExW(0, L"BUTTON", L"实时运行日志", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                               0, 0, 0, 0, hWnd, nullptr, g_hInst, nullptr);
    g_editLog = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
                                0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_EDIT_LOG), g_hInst, nullptr);

    g_statusBar = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                                  0, 0, 0, 0, hWnd, reinterpret_cast<HMENU>(ID_STATUS_BAR), g_hInst, nullptr);

    for (HWND h : {g_grpTop, g_lblProxy, g_editProxy, g_btnTestProxy, g_lblListen, g_editListen,
                   g_chkIpv6, g_chkQuic, g_chkPriv, g_chkLogAll, g_chkVerbose,
                   g_grpProc, g_btnPickProc, g_grpDom,
                   g_btnStartStop, g_btnApply, g_btnOpenCsv, g_btnClearLog, g_btnCopyLog, g_grpLog, g_statusBar}) {
        setUi(h);
    }
    SendMessageW(g_editProc, WM_SETFONT, reinterpret_cast<WPARAM>(g_monoFont), TRUE);
    SendMessageW(g_editDom, WM_SETFONT, reinterpret_cast<WPARAM>(g_monoFont), TRUE);
    SendMessageW(g_editLog, WM_SETFONT, reinterpret_cast<WPARAM>(g_monoFont), TRUE);

    // 显式提高 EDIT 控件文本上限至 256K 字符，彻底解决 Win32 默认 30KB 满额后日志不再刷新的问题
    constexpr WPARAM kEditLimitChars = 262144;
    SendMessageW(g_editProc, EM_SETLIMITTEXT, kEditLimitChars, 0);
    SendMessageW(g_editDom, EM_SETLIMITTEXT, kEditLimitChars, 0);
    SendMessageW(g_editLog, EM_SETLIMITTEXT, kEditLimitChars, 0);
}

void CopyLogToClipboard(HWND hWnd) {
    int len = GetWindowTextLengthW(g_editLog);
    if (len <= 0) return;
    std::wstring text(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(g_editLog, &text[0], len + 1);
    if (!OpenClipboard(hWnd)) return;
    EmptyClipboard();
    const size_t bytes = (text.size()) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem) {
        void* dst = GlobalLock(hMem);
        if (dst) {
            std::memcpy(dst, text.data(), bytes);
            GlobalUnlock(hMem);
            SetClipboardData(CF_UNICODETEXT, hMem);
        }
    }
    CloseClipboard();
    PostLog("[UI] 已复制日志到剪贴板。");
}

LRESULT CALLBACK MainWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            g_hMain = hWnd;
            CreateMainControls(hWnd);

            // 加载 config.json（若不存在则回退默认值）
            AppConfig cfg;
            std::string loadErr;
            if (LoadConfigFile(g_configPath, cfg, loadErr)) {
                PostLog("[UI] 已加载配置文件: " + g_configPath);
            } else {
                PostLog("[UI] 使用默认配置（保存后自动生成 config.json）。");
            }
            ApplyConfigToUi(cfg);
            UpdateRunningControlsState();
            UpdateStatusBar();

            RECT rc{};
            GetClientRect(hWnd, &rc);
            LayoutMainControls(rc.right - rc.left, rc.bottom - rc.top);

            g_engine.SetRecordFilePath(g_recordCsvPath);
            g_engine.SetLogCallback([](const std::string& line) {
                PostLog(line);
            });
            SetTimer(hWnd, TIMER_STATS, 500, nullptr);
            return 0;
        }
        case WM_SIZE:
            LayoutMainControls(LOWORD(lParam), HIWORD(lParam));
            return 0;
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            mmi->ptMinTrackSize.x = 820;
            mmi->ptMinTrackSize.y = 540;
            return 0;
        }
        case WM_TIMER:
            if (wParam == TIMER_STATS) {
                UpdateStatusBar();
            }
            return 0;
        case WM_APP_LOG: {
            auto* str = reinterpret_cast<std::string*>(lParam);
            if (str) {
                AppendLogLineUi(*str);
                delete str;
            }
            return 0;
        }
        case WM_APP_PROXY_TEST: {
            EnableWindow(g_btnTestProxy, TRUE);
            auto* res = reinterpret_cast<ProxyTestResult*>(lParam);
            if (res) {
                if (res->ok) {
                    char buf[128] = {0};
                    std::snprintf(buf, sizeof(buf), "SOCKS5 代理连接成功，握手耗时 %.1f ms。", res->latencyMs);
                    PostLog(std::string("[TEST] ") + buf);
                    MessageBoxW(hWnd, Utf8ToWide(buf).c_str(), L"代理测试成功", MB_OK | MB_ICONINFORMATION);
                } else {
                    PostLog("[TEST] 失败: " + res->message);
                    MessageBoxW(hWnd, Utf8ToWide(res->message).c_str(), L"代理测试失败", MB_OK | MB_ICONWARNING);
                }
                delete res;
            }
            return 0;
        }
        case WM_COMMAND: {
            switch (LOWORD(wParam)) {
                case ID_BTN_TEST_PROXY: {
                    std::string host;
                    uint16_t port = 0;
                    if (!ParseHostPort(GetWindowTextUtf8(g_editProxy), host, port)) {
                        MessageBoxW(hWnd, L"上游代理地址格式无效，请输入 ip:port（如 127.0.0.1:9988）。",
                                    L"提示", MB_OK | MB_ICONWARNING);
                        break;
                    }
                    EnableWindow(g_btnTestProxy, FALSE);
                    PostLog("[TEST] 正在测试 SOCKS5 代理 " + host + ":" + std::to_string(port) + " ...");
                    std::thread([host, port]() {
                        auto* res = new ProxyTestResult();
                        res->ok = TestSocks5Proxy(host, port, res->latencyMs, res->message);
                        if (!PostMessageW(g_hMain, WM_APP_PROXY_TEST, 0, reinterpret_cast<LPARAM>(res))) {
                            delete res;
                        }
                    }).detach();
                    break;
                }
                case ID_BTN_PICK_PROC:
                    ShowProcessPickerDialog(hWnd);
                    break;
                case ID_BTN_APPLY_SAVE: {
                    AppConfig cfg;
                    std::string err;
                    if (!ReadConfigFromUi(cfg, err)) {
                        MessageBoxW(hWnd, Utf8ToWide(err).c_str(), L"配置校验失败", MB_OK | MB_ICONWARNING);
                        break;
                    }
                    if (!SaveConfigFile(g_configPath, cfg, err)) {
                        MessageBoxW(hWnd, Utf8ToWide(err).c_str(), L"保存失败", MB_OK | MB_ICONERROR);
                        break;
                    }
                    if (g_engine.IsRunning()) {
                        g_engine.UpdateRules(cfg.processesText, cfg.domainsText, cfg.includePrivate,
                                             cfg.logAllConnections, cfg.verbose);
                        PostLog("[UI] 已保存配置并热更新规则（进程白名单 / 域名 / 私网 / 全量记录 / 调试日志立即生效）。");
                    } else {
                        PostLog("[UI] 配置已保存到 " + g_configPath);
                    }
                    break;
                }
                case ID_BTN_OPEN_CSV: {
                    std::wstring csvW = Utf8ToWide(g_recordCsvPath);
                    if (GetFileAttributesW(csvW.c_str()) == INVALID_FILE_ATTRIBUTES) {
                        MessageBoxW(hWnd,
                                    Utf8ToWide("尚未生成记录文件：\n" + g_recordCsvPath + "\n\n启动引流后会自动写入所有请求记录。").c_str(),
                                    L"提示", MB_OK | MB_ICONINFORMATION);
                        break;
                    }
                    ShellExecuteW(hWnd, L"open", csvW.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                    break;
                }
                case ID_BTN_START_STOP: {
                    if (g_engine.IsRunning()) {
                        g_engine.Stop();
                        UpdateRunningControlsState();
                        UpdateStatusBar();
                        break;
                    }
                    if (!g_isAdmin) {
                        int ret = MessageBoxW(
                            hWnd,
                            L"加载 WinDivert 驱动需要管理员权限。\n是否立即以管理员身份重新启动本程序？",
                            L"需要管理员权限",
                            MB_YESNO | MB_ICONQUESTION);
                        if (ret == IDYES && RelaunchAsAdmin()) {
                            DestroyWindow(hWnd);
                        }
                        break;
                    }
                    AppConfig cfg;
                    std::string err;
                    if (!ReadConfigFromUi(cfg, err)) {
                        MessageBoxW(hWnd, Utf8ToWide(err).c_str(), L"配置校验失败", MB_OK | MB_ICONWARNING);
                        break;
                    }
                    SaveConfigFile(g_configPath, cfg, err);  // 启动前顺手保存配置
                    if (!g_engine.Start(cfg, err)) {
                        PostLog("[ERR] " + err);
                        MessageBoxW(hWnd, Utf8ToWide(err).c_str(), L"启动失败", MB_OK | MB_ICONERROR);
                    }
                    UpdateRunningControlsState();
                    UpdateStatusBar();
                    break;
                }
                case ID_BTN_CLEAR_LOG:
                    SetWindowTextW(g_editLog, L"");
                    break;
                case ID_BTN_COPY_LOG:
                    CopyLogToClipboard(hWnd);
                    break;
            }
            return 0;
        }
        case WM_CLOSE:
            KillTimer(hWnd, TIMER_STATS);
            if (g_engine.IsRunning()) {
                g_engine.Stop();
            }
            DestroyWindow(hWnd);
            return 0;
        case WM_DESTROY:
            g_hMain = nullptr;
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hWnd, msg, wParam, lParam);
    }
}

}  // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    g_hInst = hInstance;
    g_isAdmin = IsRunningAsAdmin();
    g_configPath = GetDefaultConfigPath();
    g_recordCsvPath = GetExeSiblingPath(L"requests.csv");

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icc);

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        MessageBoxW(nullptr, L"Winsock 初始化失败。", L"错误", MB_OK | MB_ICONERROR);
        return 1;
    }

    g_uiFont = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                           CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
    g_monoFont = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"WfpProxyMainWindow";
    wc.hIcon = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
    wc.hIconSm = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    if (!wc.hIcon) {
        wc.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    }
    RegisterClassExW(&wc);

    std::wstring title = L"WFP 透明引流工具 v0.3.0 (进程 OR 域名分流)";
    if (g_isAdmin) {
        title += L" - [管理员]";
    }

    HWND hWnd = CreateWindowExW(
        0, wc.lpszClassName, title.c_str(),
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 880, 650,
        nullptr, nullptr, hInstance, nullptr);
    if (!hWnd) {
        WSACleanup();
        return 2;
    }

    ShowWindow(hWnd, nCmdShow);
    UpdateWindow(hWnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (g_uiFont) DeleteObject(g_uiFont);
    if (g_monoFont) DeleteObject(g_monoFont);
    WSACleanup();
    return 0;
}

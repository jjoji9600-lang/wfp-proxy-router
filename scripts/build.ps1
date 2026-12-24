param(
    [switch]$DownloadWinDivert
)

$ErrorActionPreference = 'Stop'

# 定位项目目录
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$SrcDir = Join-Path $ProjectRoot 'src'
$BuildDir = Join-Path $ProjectRoot 'build'
$ThirdPartyDir = Join-Path $ProjectRoot 'third_party'
$WinDivertDir = Join-Path $ThirdPartyDir 'WinDivert-2.2.2-A'

# 可选自动下载官方已签名的 WinDivert 2.2.2（便于 GitHub Actions 或全新环境一键构建）
if ($DownloadWinDivert -and -not (Test-Path (Join-Path $WinDivertDir 'x64\WinDivert.lib'))) {
    New-Item -ItemType Directory -Force -Path $ThirdPartyDir | Out-Null
    $ZipPath = Join-Path $ThirdPartyDir 'WinDivert-2.2.2-A.zip'
    $Url = 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip'
    Write-Host "正在下载官方 WinDivert 2.2.2 ..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $Url -OutFile $ZipPath -UseBasicParsing
    Expand-Archive -Path $ZipPath -DestinationPath $ThirdPartyDir -Force
}

if (-not (Test-Path (Join-Path $WinDivertDir 'x64\WinDivert.lib'))) {
    throw "未找到 WinDivert x64 文件：$WinDivertDir。可传入 -DownloadWinDivert 自动下载。"
}

# 使用 vswhere 自动探测 VS2022/VS2019 的 vcvars64.bat（兼容本地 BuildTools 与 GitHub Actions）
$VcVars = $null
$VsWhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path $VsWhere) {
    $InstallPath = & $VsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
    if ($InstallPath) {
        $Candidate = Join-Path $InstallPath 'VC\Auxiliary\Build\vcvars64.bat'
        if (Test-Path $Candidate) {
            $VcVars = $Candidate
        }
    }
}
if (-not $VcVars) {
    foreach ($fallback in @(
        'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat'
    )) {
        if (Test-Path $fallback) {
            $VcVars = $fallback
            break
        }
    }
}
if (-not $VcVars) {
    throw "未找到 MSVC vcvars64.bat，请确认已安装 Visual Studio C++ x64 工具链。"
}

Write-Host "使用 MSVC 环境: $VcVars" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null

# 使用临时批处理导入 MSVC 环境并编译 GUI、CLI 与全方法单元测试
$TempBat = Join-Path $BuildDir '_build_msvc.cmd'
$BatContent = @"
@echo off
call "$VcVars" >nul
if errorlevel 1 exit /b 1

cl /nologo /std:c++17 /O2 /W3 /EHsc /utf-8 /DNOMINMAX ^
   /I"$WinDivertDir\include" /I"$SrcDir" ^
   "$SrcDir\main.cpp" ^
   /Fo"$BuildDir\main.obj" ^
   /Fe"$BuildDir\wfp_proxy_poc.exe" ^
   /link /LIBPATH:"$WinDivertDir\x64" WinDivert.lib ws2_32.lib iphlpapi.lib advapi32.lib
if errorlevel 1 exit /b 1

rc /nologo /I"$SrcDir" /fo "$BuildDir\app.res" "$SrcDir\app.rc"
if errorlevel 1 exit /b 1

cl /nologo /std:c++17 /O2 /W3 /EHsc /utf-8 /DNOMINMAX /DUNICODE /D_UNICODE ^
   /I"$WinDivertDir\include" /I"$SrcDir" ^
   "$SrcDir\ui_main.cpp" ^
   /Fo"$BuildDir\ui_main.obj" ^
   /Fe"$BuildDir\WfpProxyUI.exe" ^
   /link /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /MANIFESTINPUT:"$SrcDir\app.manifest" ^
   "$BuildDir\app.res" ^
   /LIBPATH:"$WinDivertDir\x64" WinDivert.lib ws2_32.lib iphlpapi.lib advapi32.lib user32.lib gdi32.lib comctl32.lib shell32.lib
if errorlevel 1 exit /b 1

cl /nologo /std:c++17 /O2 /W3 /EHsc /utf-8 /DNOMINMAX ^
   /I"$WinDivertDir\include" /I"$SrcDir" ^
   "$SrcDir\unit_tests.cpp" ^
   /Fo"$BuildDir\unit_tests.obj" ^
   /Fe"$BuildDir\unit_tests.exe" ^
   /link /LIBPATH:"$WinDivertDir\x64" WinDivert.lib ws2_32.lib iphlpapi.lib advapi32.lib
if errorlevel 1 exit /b 1
"@

Set-Content -Path $TempBat -Value $BatContent -Encoding Ascii
try {
    cmd /c "`"$TempBat`""
    if ($LASTEXITCODE -ne 0) {
        throw "MSVC 编译失败，退出码: $LASTEXITCODE"
    }
} finally {
    if (Test-Path $TempBat) {
        Remove-Item -Force $TempBat
    }
}

# 拷贝官方已签名的 WinDivert 运行时与驱动文件到 build 目录（若驱动正在运行锁定且大小一致则跳过）
foreach ($fname in @('WinDivert.dll', 'WinDivert64.sys')) {
    $src = Join-Path $WinDivertDir "x64\$fname"
    $dst = Join-Path $BuildDir $fname
    if ((Test-Path $dst) -and ((Get-Item $dst).Length -eq (Get-Item $src).Length)) {
        continue
    }
    try {
        Copy-Item -Force $src $dst
    } catch {
        Write-Warning "无法覆盖 $dst（可能被运行中的驱动锁定），保留现有文件。"
    }
}

Write-Host "`n构建完成，产物列表:" -ForegroundColor Green
Get-ChildItem -LiteralPath $BuildDir -File | Where-Object { $_.Extension -in @('.exe', '.dll', '.sys') } |
    Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize

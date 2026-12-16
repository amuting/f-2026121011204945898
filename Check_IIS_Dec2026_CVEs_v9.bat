@echo off
REM ==========================================================================
REM  Tool    : IIS CVE-2026-142748 (NemesIIS) / CVE-2026-145705 (IIS2Bleed)
REM            / CVE-2026-105519 (all supported Windows branches) checker
REM  Vendor  : CHT Security Co., Ltd.
REM  Version : Rev.9 (2026-12-11)
REM  Usage   : Check_IIS_Dec2026_CVEs_v9.bat            (interactive)
REM            Check_IIS_Dec2026_CVEs_v9.bat /nopause   (mass deployment)
REM  Exit    : 0=all patched 1=missing update 2=no patch data
REM            3=pending reboot 9=error
REM  NOTE    : Save as UTF-8 WITHOUT BOM. Keep this batch section ASCII-only;
REM            put any non-ASCII text below the PS_START marker.
REM ==========================================================================
title Check IIS CVEs (NemesIIS, IIS2Bleed, CVE-2026-105519) - CHT Security Co., Ltd.
set "BAT_FILE=%~f0"
set "CHK_NOPAUSE="
if /i "%~1"=="/nopause" set "CHK_NOPAUSE=1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$global:RC = 9; $c = [System.IO.File]::ReadAllText($env:BAT_FILE, [System.Text.Encoding]::UTF8); $m = '#===PS_' + 'START==='; $i = $c.IndexOf($m); if ($i -ge 0) { Invoke-Expression ($c.Substring($i + $m.Length)) }; exit $global:RC"
set "RC=%ERRORLEVEL%"
echo.
if not defined CHK_NOPAUSE pause
exit /b %RC%

#===PS_START===
# ==========================================================================
#  工具名稱 : IIS 漏洞 (CVE-2026-142748、CVE-2026-145705、CVE-2026-105519) 更新檢測工具
#  製作單位 : CHT Security Co., Ltd. (中華資安國際)
#  版本     : Rev.9 (2026-12-11)
#  結束代碼 : 0=皆已修補  1=有缺少的更新  2=部分項目無對應修補資料
#             3=已安裝待重開機  9=執行錯誤
#  注意     : 批次區段 (PS_START 標記之前) 必須維持純 ASCII，
#             否則 cmd 以 cp950 解讀 UTF-8 時會錯位執行。
#  Rev.8    : 檔案版本改讀 FileMajor/Minor/Build/PrivatePart，
#             避免 FileVersion 字串殘留舊號造成誤報（如 http.sys）。
#  Rev.9    : 新增 CVE-2026-105519 全部分支檢測（含熱修補 KB）。
#             熱修補組建低於同月累積更新；已在每月列車且未達帶外組建者，
#             不以熱修補門檻放行。帶外累積更新含 12/8 更新，故併入 IIS2Bleed 合格 KB。
# ==========================================================================
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8

    Write-Host "==========================================================================" -ForegroundColor Cyan
    Write-Host "  2026-12 IIS 漏洞 (NemesIIS、IIS2Bleed、CVE-2026-105519) 更新狀態檢測工具" -ForegroundColor Cyan
    Write-Host "  Created by CHT Security Co., Ltd. | Build Date: 2026-12-11 (Rev.9)" -ForegroundColor DarkCyan
    Write-Host "==========================================================================" -ForegroundColor Cyan

    # 以 PE 版本數值欄位為準；FileVersion 字串在 CBS 更新後可能殘留舊號。
    function Get-PeFileVersion([System.IO.FileInfo]$File) {
        $vi = $File.VersionInfo
        $verObj = $null
        $verStr = "{0}.{1}.{2}.{3}" -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
        if ([version]::TryParse($verStr, [ref]$verObj) -and ($vi.FileMajorPart -ne 0 -or $vi.FileMinorPart -ne 0 -or $vi.FileBuildPart -ne 0 -or $vi.FilePrivatePart -ne 0)) {
            return [pscustomobject]@{ Ok = $true; Version = $verObj; Text = $verStr; Raw = $vi.FileVersion }
        }
        $raw = $vi.FileVersion
        $fallback = if ($raw) { ($raw -replace '[^0-9.].*$', '').Trim('.') } else { "" }
        if ([version]::TryParse($fallback, [ref]$verObj)) {
            return [pscustomobject]@{ Ok = $true; Version = $verObj; Text = $fallback; Raw = $raw }
        }
        return [pscustomobject]@{ Ok = $false; Version = $null; Text = ""; Raw = $raw }
    }

    # 1. 偵測目前 Windows 作業系統、伺服器/用戶端類型與 .NET Framework 分支
    $osInfo    = Get-CimInstance -ClassName Win32_OperatingSystem
    $cv        = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue
    $ndp       = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" -ErrorAction SilentlyContinue
    $ndp35     = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5" -ErrorAction SilentlyContinue
    $osName    = $osInfo.Caption.Trim()
    $isServer  = ($osInfo.ProductType -ne 1)
    $build     = [int]$osInfo.BuildNumber
    $ubr       = [int]$cv.UBR
    $dispVer   = if ($cv.DisplayVersion) { $cv.DisplayVersion } elseif ($cv.ReleaseId) { $cv.ReleaseId } else { "N/A" }
    $lastBoot  = $osInfo.LastBootUpTime
    $netRel    = if ($ndp.Release) { [int]$ndp.Release } else { 0 }
    $net35On   = ($ndp35.Install -eq 1)
    $netLabel  = if ($netRel -ge 533320) { ".NET Framework 4.8.1" } elseif ($netRel -ge 528040) { ".NET Framework 4.8" } elseif ($netRel -gt 0) { ".NET Framework 4.6.2-4.7.2" } else { "未安裝 .NET 4.x" }

    # 檢查 Windows 系統層級是否有待重新啟動 (Pending Reboot) 旗標
    $rebootPending = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") -or
                     (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")

    Write-Host "`n[1] 系統環境偵測結果：" -ForegroundColor Yellow
    Write-Host "    作業系統名稱 : $osName"
    Write-Host "    版本代號     : $dispVer (Build $build.$ubr)"
    Write-Host "    .NET 版本分支: $netLabel"
    Write-Host "    .NET 3.5     : $(if ($net35On) { '已啟用' } else { '未啟用' })"
    Write-Host "    上次開機時間 : $($lastBoot.ToString('yyyy-MM-dd HH:mm:ss'))"
    if ($rebootPending) { Write-Host "    待重新啟動   : 是 (系統有 RebootPending 旗標)" -ForegroundColor Yellow }

    # 2. 依作業系統與 .NET 分支對應兩項漏洞之修補 KB 與安全基準
    #
    #  $NetGroups : CVE-2026-142748 所需 KB「群組」清單。
    #               每個群組內任一 KB 已安裝即視為該群組通過 (群組內第 1 個為 MSRC 公告之 KB，
    #               其後為可替代之 .NET 累積更新總包 KB)；所有群組都通過才算完成修補。
    #  $Min20     : System.Web.dll (.NET 3.5 / 2.0.50727) 安全版本 (依 MSRC Build numbers)
    #  $Min481    : System.Web.dll (.NET 4.8.1) 安全版本
    #  ※ CVE-2026-145705 (IIS2Bleed) 之 KB / UBR / http.sys 門檻沿用 v5 數值，未經獨立查證。
    $BranchLabel   = ""
    $NetGroups     = [System.Collections.Generic.List[object]]::new()
    $Min20         = ""
    $Min481        = "4.8.9366.0"
    $OsReqKBs      = @()
    $OsDownloadKB  = ""
    $MinUbr        = 0
    $MinHttpVerStr = ""
    # CVE-2026-105519（2026-12-10 帶外）。$OobKB 為標準累積更新，
    # $OobHotKB 為熱修補（組建較低，只適用熱修補列車）。空字串表示 MSRC 未列此分支。
    $OobKB         = ""
    $OobMinUbr     = 0
    $OobBuild      = ""
    $OobHotKB      = ""
    $OobHotMinUbr  = 0
    $OobHotBuild   = ""

    $is26H1 = (-not $isServer) -and ($dispVer -eq '26H1' -or $build -ge 28000)
    $is26H2 = (-not $isServer) -and ($dispVer -eq '26H2' -or $build -eq 26300)

    if ($build -eq 26100 -and $isServer) {
        $BranchLabel   = "Windows Server 2025"
        $NetGroups.Add([string[]]@("KB5137282"))
        $Min20         = "2.0.50727.9192"
        $OsReqKBs      = @("KB5134635", "KB5143580"); $OsDownloadKB  = "KB5134635"
        $MinUbr        = 34029
        $MinHttpVerStr = "10.0.26100.33648"
        $OobKB         = "KB5143580"; $OobMinUbr = 34034; $OobBuild = "26100.34034"
        $OobHotKB      = "KB5143588"; $OobHotMinUbr = 33922; $OobHotBuild = "26100.33922"
    }
    elseif ($is26H1) {
        $BranchLabel   = "Windows 11 (26H1)"
        $NetGroups.Add([string[]]@("KB5137297"))                       # .NET 4.8.1
        if ($net35On) { $NetGroups.Add([string[]]@("KB5138063")) }     # .NET 3.5
        $Min20         = "2.0.50727.9192"
        $OsReqKBs      = @("KB5135564", "KB5143578"); $OsDownloadKB  = "KB5135564"
        $MinUbr        = 3779
        $MinHttpVerStr = "10.0.28000.3500"
        $OobKB         = "KB5143578"; $OobMinUbr = 3782; $OobBuild = "28000.3782"
    }
    elseif (($build -in @(26100, 26200) -or $is26H2) -and -not $isServer) {
        $BranchLabel   = "Windows 11 (24H2 / 25H2 / 26H2)"
        if ($is26H2) {
            $BranchLabel = "Windows 11 (26H2)"
            $NetGroups.Add([string[]]@("KB5137299"))
            $Min481      = "4.8.10011.0"
        } else {
            $NetGroups.Add([string[]]@("KB5137282"))
        }
        $Min20         = "2.0.50727.9192"
        $OsReqKBs      = @("KB5135566", "KB5135659", "KB5143579"); $OsDownloadKB = "KB5135566"
        $MinUbr        = 10248
        $MinHttpVerStr = "10.0.26100.9800"
        # 24H2=26100、25H2=26200、26H2=26300，帶外 UBR 同為 10251；熱修補為 10187。
        $OobKB         = "KB5143579"; $OobMinUbr = 10251; $OobBuild = "$build.10251"
        $OobHotKB      = "KB5143587"; $OobHotMinUbr = 10187; $OobHotBuild = "$build.10187"
    }
    elseif ($build -eq 22631 -and -not $isServer) {
        $BranchLabel   = "Windows 11 (23H2)"
        $NetGroups.Add([string[]]@("KB5137286"))
        $Min20         = "2.0.50727.9192"
        $OsReqKBs      = @(); $OsDownloadKB = ""      # IIS2Bleed 與 CVE-2026-105519：MSRC 皆未列 23H2
    }
    elseif ($build -eq 20348) {
        $BranchLabel   = "Windows Server 2022"
        if ($netRel -ge 533320) {
            $NetGroups.Add([string[]]@("KB5137284", "KB5139776"))
        } else {
            $NetGroups.Add([string[]]@("KB5137287", "KB5139776"))
        }
        $Min20         = "2.0.50727.9192"
        $OsReqKBs      = @("KB5133464", "KB5143584"); $OsDownloadKB  = "KB5133464"
        $MinUbr        = 6016
        $MinHttpVerStr = "10.0.20348.5756"
        $OobKB         = "KB5143584"; $OobMinUbr = 6019; $OobBuild = "20348.6019"
    }
    elseif ($build -eq 17763) {
        $BranchLabel   = "Windows Server 2019 / Windows 10 (1809)"
        if ($netRel -ge 528040) {
            $NetGroups.Add([string[]]@("KB5137289", "KB5139772"))
        } else {
            $NetGroups.Add([string[]]@("KB5137290", "KB5139772"))
        }
        $Min20         = "2.0.50727.9077"
        # KB5143582（2026-12-10 帶外）含 KB5134640，安裝後 HotFix 清單可能只剩較新的編號。
        $OsReqKBs      = @("KB5134640", "KB5143582"); $OsDownloadKB  = "KB5134640"
        $MinUbr        = 9623
        $MinHttpVerStr = "10.0.17763.5830"
        $OobKB         = "KB5143582"
        $OobMinUbr     = 9625
        $OobBuild      = "17763.9625"
    }
    elseif ($build -eq 14393) {
        $BranchLabel   = "Windows Server 2016 / Windows 10 (1607)"
        if ($netRel -ge 528040) {
            $NetGroups.Add([string[]]@("KB5137295"))                   # .NET 4.8
            # 1607 之 .NET 3.5 修補包含於 KB5134786 (MSRC: 3.5 AND 4.6.2-4.7.2)
            if ($net35On) { $NetGroups.Add([string[]]@("KB5134786")) }
        } else {
            $NetGroups.Add([string[]]@("KB5134786"))
        }
        $Min20         = "2.0.50727.8990"
        $OsReqKBs      = @("KB5134786", "KB5143581"); $OsDownloadKB  = "KB5134786"
        $MinUbr        = 0
        $OobKB         = "KB5143581"; $OobMinUbr = 9784; $OobBuild = "14393.9784"
    }
    elseif ($build -in @(19044, 19045)) {
        $BranchLabel   = "Windows 10 (21H2 / 22H2)"
        if ($netRel -ge 533320) { $NetGroups.Add([string[]]@("KB5137285", "KB5139773", "KB5139806")) }
        else                    { $NetGroups.Add([string[]]@("KB5137288", "KB5139773", "KB5139806")) }
        $Min20         = "2.0.50727.9192"
        $OsReqKBs      = @("KB5134642", "KB5143583"); $OsDownloadKB  = "KB5134642"
        $MinUbr        = 7940
        $OobKB         = "KB5143583"; $OobMinUbr = 7943; $OobBuild = "$build.7943"
        # Win10 21H2/22H2 系統檔案版本採共用基底 10.0.19041.x
        $MinHttpVerStr = "10.0.19041.7600"
    }
    else {
        $BranchLabel   = "未列於 MSRC 修補清單之舊版或特殊系統 (Build $build)"
    }

    Write-Host "    對應更新分支 : $BranchLabel"

    $InstalledHotfixes = @(Get-HotFix -ErrorAction SilentlyContinue)

    function Find-HotFix([string]$Id) {
        return ($InstalledHotfixes | Where-Object { $_.HotFixID -eq $Id } | Select-Object -First 1)
    }
    function Format-InstDate($hf) {
        try { if ($hf.InstalledOn) { return ([datetime]$hf.InstalledOn).ToString("yyyy-MM-dd") } } catch { }
        return "日期不明"
    }

    # ==========================================================================
    # [2] 檢測項目 A：CVE-2026-142748 (NemesIIS - ASP.NET / .NET Framework)
    # ==========================================================================
    $NetReqLabel = if ($NetGroups.Count -gt 0) { ($NetGroups | ForEach-Object { $_[0] }) -join ', ' } else { "無對應資料" }
    Write-Host "`n[2] CVE-2026-142748 (NemesIIS) 檢測（應安裝：$NetReqLabel）：" -ForegroundColor Yellow

    $NetMatchedKBs = @()
    $NetMissingKBs = @()
    foreach ($g in $NetGroups) {
        $hit = $null
        foreach ($kb in $g) {
            $h = Find-HotFix $kb
            if ($h) { $hit = $h; break }
        }
        if ($hit) {
            Write-Host "    [已安裝] $($hit.HotFixID) (安裝日期: $(Format-InstDate $hit))" -ForegroundColor Green
            $NetMatchedKBs += $hit.HotFixID
        } else {
            Write-Host "    [未安裝] $($g[0]) (.NET Framework 安全性更新)" -ForegroundColor Red
            $NetMissingKBs += $g[0]
        }
    }

    # System.Web.dll 檔案版本檢查 (64 / 32 位元與 .NET 4.x GAC 實際載入位置)
    $win = $env:windir
    $DllFiles = @()
    foreach ($p in @("$win\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
                     "$win\Microsoft.NET\Framework\v2.0.50727\System.Web.dll",
                     "$win\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
                     "$win\Microsoft.NET\Framework\v4.0.30319\System.Web.dll")) {
        if (Test-Path $p) { $DllFiles += Get-Item $p }
    }
    foreach ($gac in @("$win\Microsoft.NET\assembly\GAC_64\System.Web", "$win\Microsoft.NET\assembly\GAC_32\System.Web")) {
        if (Test-Path $gac) { $DllFiles += @(Get-ChildItem $gac -Recurse -Filter "System.Web.dll" -ErrorAction SilentlyContinue) }
    }

    $DllAllSafe = $true
    foreach ($dll in $DllFiles) {
        $pe = Get-PeFileVersion $dll
        if (-not $pe.Ok) {
            Write-Host "    [略過]   $($dll.FullName) -> 無法判讀版本 ($($pe.Raw))" -ForegroundColor DarkYellow
            continue
        }
        $verObj = $pe.Version
        $verStr = $pe.Text

        $min = $null
        if     ($verObj.Major -eq 2)                                              { $min = $Min20 }
        elseif ($verObj.Major -eq 4 -and $verObj.Minor -eq 8 -and $verObj.Build -ge 9000) { $min = $Min481 }
        elseif ($verObj.Major -eq 4 -and $verObj.Minor -eq 8)                     { $min = "4.8.4813.0" }
        elseif ($verObj.Major -eq 4 -and $verObj.Minor -le 7)                     { $min = "4.7.4152.0" }

        if (-not $min) {
            Write-Host "    [資訊]   $($dll.FullName) -> v$verStr (此分支無對應安全版本資料)" -ForegroundColor DarkYellow
        }
        elseif ($verObj -ge [version]$min) {
            Write-Host "    [安全]   $($dll.FullName) -> v$verStr (>= $min)" -ForegroundColor Green
        }
        else {
            Write-Host "    [過舊]   $($dll.FullName) -> v$verStr (應 >= $min)" -ForegroundColor Red
            $DllAllSafe = $false
        }
    }

    $NemesState = "UNSUPPORTED"
    if ($NetGroups.Count -gt 0) {
        if ($NetMissingKBs.Count -eq 0 -and $DllAllSafe) { $NemesState = "SAFE" }
        elseif ($NetMissingKBs.Count -eq 0)              { $NemesState = "PENDING_REBOOT" }   # KB 已安裝但 DLL 仍為舊版
        else                                             { $NemesState = "UNPATCHED" }
    }

    # ==========================================================================
    # [3] 檢測項目 B：CVE-2026-145705 (IIS2Bleed - Windows HTTP.sys)
    # ==========================================================================
    $OsReqLabel = if ($OsDownloadKB) { $OsDownloadKB } else { "無對應資料" }
    Write-Host "`n[3] CVE-2026-145705 (IIS2Bleed) 檢測（應安裝：$OsReqLabel）：" -ForegroundColor Yellow
    $OsMatchedKBs = @()
    foreach ($kb in $OsReqKBs) {
        $hit = Find-HotFix $kb
        if ($hit) {
            Write-Host "    [已安裝] $kb (安裝日期: $(Format-InstDate $hit))" -ForegroundColor Green
            $OsMatchedKBs += $kb
        }
    }
    if ($OsMatchedKBs.Count -eq 0 -and $OsDownloadKB -ne "") {
        Write-Host "    [未安裝] 尚未偵測到 $OsDownloadKB (Windows OS 每月累積更新)" -ForegroundColor Red
    }

    $HttpSysPath = "$win\System32\drivers\http.sys"
    $HttpSysSafe = $false
    $HttpBinOk   = $false
    $HttpUbrOk   = ($MinUbr -eq 0 -or $ubr -ge $MinUbr)
    if (Test-Path $HttpSysPath) {
        $httpPe     = Get-PeFileVersion (Get-Item $HttpSysPath)
        $httpVerStr = $httpPe.Text
        $httpVerObj = $httpPe.Version
        $httpParsed = [bool]$httpPe.Ok

        if ($OsDownloadKB -eq "") {
            Write-Host "    [資訊]   $HttpSysPath -> v$httpVerStr (此分支無對應 KB 資料)" -ForegroundColor DarkYellow
        } else {
            $targetInfo = if ($MinHttpVerStr -ne "") { "目標: >= v$MinHttpVerStr" } else { "OS Build $build.$ubr" }
            $HttpBinOk  = ($MinHttpVerStr -eq "" -or ($httpParsed -and $httpVerObj -ge [version]$MinHttpVerStr))

            if ($OsMatchedKBs.Count -gt 0 -and $HttpUbrOk -and $HttpBinOk -and -not $rebootPending) {
                $HttpSysSafe = $true
                Write-Host "    [安全]   $HttpSysPath -> v$httpVerStr ($targetInfo)" -ForegroundColor Green
            } else {
                $hint = $targetInfo
                if ($httpParsed -and $httpPe.Raw -and ($httpPe.Raw -notlike "$httpVerStr*")) {
                    $hint = "$targetInfo; FileVersion字串=$($httpPe.Raw)"
                }
                Write-Host "    [待更新] $HttpSysPath -> v$httpVerStr ($hint)" -ForegroundColor Red
            }
        }
    }

    # 檢查 HTTP/2 暫時緩解設定狀態
    $httpParam = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters" -ErrorAction SilentlyContinue
    if ($httpParam -and $httpParam.EnableHttp2Tls -eq 0 -and $httpParam.EnableHttp2Cleartext -eq 0) {
        Write-Host "    [緩解]   本機 HTTP.sys 已透過登錄檔停用 HTTP/2 協定" -ForegroundColor Cyan
    }

    $Iis2BleedState = "UNSUPPORTED"
    if ($OsDownloadKB -ne "") {
        if ($OsMatchedKBs.Count -gt 0 -and $HttpSysSafe) {
            $Iis2BleedState = "SAFE"
        }
        elseif ($OsMatchedKBs.Count -gt 0 -and ($rebootPending -or -not $HttpBinOk -or -not $HttpUbrOk)) {
            # KB 已登錄但二進位/UBR 未達標，或系統有待重開機旗標
            $Iis2BleedState = "PENDING_REBOOT"
        }
        else {
            $Iis2BleedState = "UNPATCHED"
        }
    }

    # ==========================================================================
    # [4] 檢測項目 C：CVE-2026-105519（2026-12-10 帶外，各分支 KB 見上方對照）
    #     標準累積更新以 OS Build >= $OobBuild 為準。
    #     熱修補組建較低，而且只存在於熱修補列車；已裝每月累積、但還沒到帶外組建時，
    #     即使 UBR 大於熱修補門檻，仍然算未修補。
    # ==========================================================================
    $OobState  = "UNSUPPORTED"
    $OobFullOk = $false
    $OobHotOk  = $false
    if ($OobKB -ne "") {
        $hotHint = if ($OobHotKB -ne "") { "；熱修補：$OobHotKB >= $OobHotBuild" } else { "" }
        Write-Host "`n[4] CVE-2026-105519 檢測（應安裝：$OobKB，OS Build >= $OobBuild$hotHint）：" -ForegroundColor Yellow
        $oobHit   = Find-HotFix $OobKB
        $oobHotHit = $null
        if ($OobHotKB -ne "") { $oobHotHit = Find-HotFix $OobHotKB }
        $OobFullOk = ($ubr -ge $OobMinUbr)
        # 每月累積列車的中間組建（例如 26300.10248，帶外為 10251）不可用熱修補門檻放行。
        $onMonthlyBelowOob = ($OobHotMinUbr -gt 0 -and $MinUbr -gt $OobHotMinUbr -and $ubr -ge $MinUbr -and $ubr -lt $OobMinUbr)
        $OobHotOk = ($oobHotHit -and $ubr -ge $OobHotMinUbr -and -not $onMonthlyBelowOob)

        if ($oobHit) {
            Write-Host "    [已安裝] $OobKB (安裝日期: $(Format-InstDate $oobHit))" -ForegroundColor Green
        } elseif ($OobFullOk) {
            Write-Host "    [資訊]   未列出 $OobKB，但 OS Build 已達 $OobBuild，視為已含此修補" -ForegroundColor DarkYellow
        } else {
            Write-Host "    [未安裝] 尚未偵測到 $OobKB (CVE-2026-105519 帶外安全性更新)" -ForegroundColor Red
        }
        if ($OobHotKB -ne "") {
            if ($oobHotHit) {
                Write-Host "    [已安裝] $OobHotKB (熱修補，安裝日期: $(Format-InstDate $oobHotHit))" -ForegroundColor Green
                if ($onMonthlyBelowOob) {
                    Write-Host "    [資訊]   目前組建 $build.$ubr 在每月累積列車上，熱修補門檻 $OobHotBuild 不能代替 $OobBuild" -ForegroundColor DarkYellow
                }
            } else {
                Write-Host "    [選項]   未安裝 $OobHotKB（僅熱修補環境需要）" -ForegroundColor DarkGray
            }
        }
        if ($OobFullOk) {
            Write-Host "    [達標]   OS Build $build.$ubr (>= $OobBuild)" -ForegroundColor Green
        } elseif ($OobHotOk) {
            Write-Host "    [達標]   OS Build $build.$ubr（熱修補門檻 >= $OobHotBuild）" -ForegroundColor Green
        } else {
            Write-Host "    [未達標] OS Build $build.$ubr (應 >= $OobBuild)" -ForegroundColor Red
        }

        # 人在每月累積列車上時，熱修補 KB 無法把組建補到帶外門檻，不能當成待重開機。
        $hotPending = ($oobHotHit -and -not $onMonthlyBelowOob)
        if (($OobFullOk -or $OobHotOk) -and -not $rebootPending) {
            $OobState = "SAFE"
        }
        elseif ($oobHit -or $hotPending -or $OobFullOk -or $OobHotOk) {
            $OobState = "PENDING_REBOOT"
            Write-Host "    [待生效] 請重新啟動後再檢測" -ForegroundColor Yellow
        }
        else {
            $OobState = "UNPATCHED"
        }
    } else {
        Write-Host "`n[4] CVE-2026-105519 檢測：" -ForegroundColor Yellow
        Write-Host "    [無資料] 此作業系統版本未列於 CVE-2026-105519 的 MSRC 修補清單" -ForegroundColor DarkYellow
    }

    # ==========================================================================
    # [5] 總結判定與未安裝 KB 下載連結輸出
    # ==========================================================================
    $States = @($NemesState, $Iis2BleedState, $OobState)
    Write-Host "`n==========================================================================" -ForegroundColor Cyan
    if ($States -contains "UNPATCHED") {
        Write-Host "  [檢測結果：仍有尚未安裝之安全性更新！]" -ForegroundColor Red
        $global:RC = 1
    }
    elseif ($States -contains "PENDING_REBOOT") {
        Write-Host "  [檢測結果：更新已安裝，但尚未重新啟動生效！]" -ForegroundColor Yellow
        $global:RC = 3
    }
    elseif ($States -contains "UNSUPPORTED") {
        Write-Host "  [檢測結果：部分項目無對應修補資料，請人工確認]" -ForegroundColor DarkYellow
        $global:RC = 2
    }
    else {
        Write-Host "  [檢測結果：三項漏洞皆已完成修補！]" -ForegroundColor Green
        $global:RC = 0
    }
    Write-Host ""

    # 項目 1：NemesIIS
    switch ($NemesState) {
        "SAFE"           { Write-Host "  1. CVE-2026-142748 (NemesIIS)  : 已修補 ($($NetMatchedKBs -join ', '))" -ForegroundColor Green }
        "PENDING_REBOOT" { Write-Host "  1. CVE-2026-142748 (NemesIIS)  : KB 已安裝，但 System.Web.dll 仍為舊版，請重新啟動" -ForegroundColor Yellow }
        "UNPATCHED" {
            Write-Host "  1. CVE-2026-142748 (NemesIIS)  : 缺少 .NET Framework 修補" -ForegroundColor White
            foreach ($kb in $NetMissingKBs) {
                Write-Host "     * 所需編號 : $kb" -ForegroundColor Yellow
                Write-Host "       下載網址 : https://www.catalog.update.microsoft.com/Search.aspx?q=$kb" -ForegroundColor Cyan
            }
        }
        default { Write-Host "  1. CVE-2026-142748 (NemesIIS)  : 此作業系統版本不在 MSRC 修補清單，請至 MSRC 公告人工確認" -ForegroundColor DarkYellow }
    }

    # 項目 2：IIS2Bleed
    switch ($Iis2BleedState) {
        "SAFE"           { Write-Host "  2. CVE-2026-145705 (IIS2Bleed) : 已修補 ($($OsMatchedKBs -join ', '))" -ForegroundColor Green }
        "PENDING_REBOOT" {
            if ($rebootPending) {
                Write-Host "  2. CVE-2026-145705 (IIS2Bleed) : KB 已安裝，系統待重新啟動" -ForegroundColor Yellow
            } elseif (-not $HttpBinOk) {
                Write-Host "  2. CVE-2026-145705 (IIS2Bleed) : KB 已安裝，但 http.sys 版本尚未達標，請重新啟動後再檢測" -ForegroundColor Yellow
            } else {
                Write-Host "  2. CVE-2026-145705 (IIS2Bleed) : KB 已安裝，但 OS Build (UBR) 尚未達標，請重新啟動後再檢測" -ForegroundColor Yellow
            }
        }
        "UNPATCHED" {
            Write-Host "  2. CVE-2026-145705 (IIS2Bleed) : 缺少 Windows OS 累積更新" -ForegroundColor White
            Write-Host "     * 所需編號 : $OsDownloadKB" -ForegroundColor Yellow
            Write-Host "       下載網址 : https://www.catalog.update.microsoft.com/Search.aspx?q=$OsDownloadKB" -ForegroundColor Cyan
        }
        default { Write-Host "  2. CVE-2026-145705 (IIS2Bleed) : 此作業系統版本無對應修補資料，請人工確認" -ForegroundColor DarkYellow }
    }

    # 項目 3：CVE-2026-105519
    switch ($OobState) {
        "SAFE" {
            $oobHow = if ($OobFullOk) { "OS Build $build.$ubr" } else { "$OobHotKB，OS Build $build.$ubr" }
            Write-Host "  3. CVE-2026-105519             : 已修補 ($oobHow)" -ForegroundColor Green
        }
        "PENDING_REBOOT" {
            if ($OobFullOk -or $OobHotOk) {
                Write-Host "  3. CVE-2026-105519             : 組建已達標，系統待重新啟動" -ForegroundColor Yellow
            } else {
                Write-Host "  3. CVE-2026-105519             : 更新已登錄，請重新啟動使 OS Build 達到 $OobBuild" -ForegroundColor Yellow
            }
        }
        "UNPATCHED" {
            Write-Host "  3. CVE-2026-105519             : 缺少帶外安全性更新" -ForegroundColor White
            Write-Host "     * 所需編號 : $OobKB" -ForegroundColor Yellow
            Write-Host "       下載網址 : https://www.catalog.update.microsoft.com/Search.aspx?q=$OobKB" -ForegroundColor Cyan
            Write-Host "       說明     : 安裝後 OS Build 須達 $OobBuild" -ForegroundColor Cyan
            if ($OobHotKB -ne "") {
                Write-Host "     * 熱修補   : $OobHotKB（僅熱修補環境，OS Build $OobHotBuild）" -ForegroundColor Yellow
                Write-Host "       下載網址 : https://www.catalog.update.microsoft.com/Search.aspx?q=$OobHotKB" -ForegroundColor Cyan
            }
        }
        default { Write-Host "  3. CVE-2026-105519             : 此作業系統版本未列於 MSRC 修補清單，請人工確認" -ForegroundColor DarkYellow }
    }

    if ($States -contains "UNPATCHED" -or $States -contains "PENDING_REBOOT") {
        Write-Host "`n  ※ 提醒：安裝完成後務必「重新啟動電腦」，修補才會正式生效。" -ForegroundColor Gray
    }
    Write-Host "==========================================================================" -ForegroundColor Cyan
    Write-Host "  Provided by CHT Security Co., Ltd. | Created: 2026-12-11 (Rev.9)" -ForegroundColor DarkGray
}
catch {
    Write-Host "`n[執行錯誤] $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "           發生位置: PS_START 區段後第 $($_.InvocationInfo.ScriptLineNumber - 1) 行" -ForegroundColor DarkRed
    $global:RC = 9
}

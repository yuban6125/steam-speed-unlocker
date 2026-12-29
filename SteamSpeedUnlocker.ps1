<#
.SYNOPSIS
    Steam Speed Unlocker v2.4 - Steam 下载限速诊断、解除与一键无损回滚工具 (PowerShell 5.1+)
.DESCRIPTION
    常见影响 Steam 下载速度的原因：
      1. hosts 残留旧加速器/改流工具写下的失效 Steam CDN 回环劫持 (如 127.0.0.249 黑洞)。
      2. 系统代理/VPN (Clash / v2rayN / iKuuuVPN 等) 未绕过 Steam 下载 CDN，流量被代理节点限速。
      3. Steam 下载区域 (CellIDServerOverride) 锁定在海外慢速节点 (如东京/欧美)。
      4. Steam 客户端内误开下载限速 (DownloadThrottleKbps / 流式传输限速)。
      5. Windows TCP 自动调谐禁用、RSS/RSC 关闭、Psched 保留带宽或 NetQosPolicy 限速。
      6. 第三方网卡限流软件 (Killer / cFosSpeed / GameFirst / SmartByte) 或 VPN TUN 全局模式。
      7. 硬件/物理边界：硬盘解压瓶颈、弱 Wi-Fi、路由器/校园网/宽带套餐上限。

    安全说明：纯本地配置诊断与修复脚本，无联网下载、无后台常驻、无开机自启、不读取账号密码。
    解锁时自动对候选节点测速并匹配延迟最低的高速节点；所有改动均先完整备份至同级 backups 目录，随时可按 [4] 或 -Mode Rollback 无损还原。
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Diagnose', 'Unlock', 'WatchProxy', 'Rollback')]
    [string]$Mode = 'Menu',
    # -1 = 自动测速匹配最快下载节点；0 = Steam自动；也可手动指定如 47/48/208
    [int]$CellID = -1,
    [string]$SteamPath = '',
    [switch]$NoRestartSteam,
    [ValidateRange(1, 3600)]
    [int]$WatchIntervalSec = 3
)

$ErrorActionPreference = 'Stop'

$ScriptVersion = '2.4'
$ScriptRoot    = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$BackupRoot    = Join-Path $ScriptRoot 'backups'
$HostsFile     = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$InetRegKey    = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$PschedRegKey  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Psched'
$script:PublicDnsAvailable = $null
$script:SteamLogRedirectCache = @{}

# 仅绕过 Steam 专属游戏内容分发 CDN（含国内 CDN 下载分片时的 HTTP 302 落地域名），保留 store.steampowered.com 与 steamcommunity.com 继续走代理
$SteamCdnBypassList = @(
    '*.steamcontent.com',
    '*.content.steamchina.com',
    '*.cs.steampowered.com',
    '*.steam.clngaa.com',
    '*.eccdnx.com',
    '*.bscstorage.net',
    '*.pphimalayanrt.com',
    '*.tnkjmec.com',
    '*.val.smogfly.com',
    '*.hzywinf.com',
    '*.xiaokuai.com',
    '*.pinyuncloud.com',
    '*.sycontroller.com',
    'cdn.mileweb.cs.steampowered.com.8686c.com',
    'steampipe.akamaized.net',
    'steampipe-kr.akamaized.net',
    'steampipe-partner.akamaized.net',
    'f3b7q2p3.ssl.hwcdn.net',
    '*.steam-dns.top.comcast.net',
    'steam.eca.qtlglb.com',
    'steam.naeu.qtlglb.com',
    'steam.ru.qtlglb.com'
)

$SteamCdnHostsDomainPattern = '(?i)(^|\.)(steamcontent\.com|content\.steamchina\.com|cs\.steampowered\.com|steam\.clngaa\.com|eccdnx\.com|bscstorage\.net|pphimalayanrt\.com|tnkjmec\.com|val\.smogfly\.com|hzywinf\.com|xiaokuai\.com|pinyuncloud\.com|sycontroller\.com|cdn\.mileweb\.cs\.steampowered\.com\.8686c\.com|steampipe[^.\s]*\.akamaized\.net|f3b7q2p3\.ssl\.hwcdn\.net|steam-dns\.top\.comcast\.net|steam\.[^.\s]+\.qtlglb\.com|steam\.cdn\.(on\.net|orcon\.net\.nz|slingshot\.co\.nz|webra\.ru))$'
$SteamCdnHostsMarkerPattern = '(?i)#SteamCDN_Redir'

$CellIdCandidates = @(
    @{ CellID = 47;  Name = '中国-上海 (st.dl.eccdnx.com)';   Host = 'st.dl.eccdnx.com';             Port = 80  },
    @{ CellID = 48;  Name = '中国-北京 (dl.steam.clngaa.com)'; Host = 'dl.steam.clngaa.com';          Port = 80  },
    @{ CellID = 208; Name = '中国-华南 (xz.pphimalayanrt.com)'; Host = 'xz.pphimalayanrt.com';        Port = 80  },
    @{ CellID = 62;  Name = '中国-香港 (hkg1.steamcontent)';   Host = 'cache1-hkg1.steamcontent.com'; Port = 443 },
    @{ CellID = 45;  Name = '新加坡 (sgp1.steamcontent)';      Host = 'cache1-sgp1.steamcontent.com'; Port = 443 },
    @{ CellID = 32;  Name = '日本-东京 (tyo3.steamcontent)';   Host = 'cache1-tyo3.steamcontent.com'; Port = 443 }
)

function Get-CellIdName([int]$Id) {
    if ($Id -eq 0) { return 'Auto (Steam 自动选择)' }
    foreach ($c in $CellIdCandidates) { if ($c.CellID -eq $Id) { return $c.Name } }
    return "CellID $Id"
}

# ============================================================
# 基础工具函数
# ============================================================
function Write-Section([string]$Title) {
    Write-Host "`n$('=' * 68)" -ForegroundColor DarkCyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ('=' * 68) -ForegroundColor DarkCyan
}
function Write-Pass([string]$Msg) {
    Write-Host "[PASS] $Msg " -ForegroundColor Green -NoNewline
    Write-Host '[√]' -ForegroundColor Green
}
function Write-Ok([string]$Msg)   { Write-Host "[OK]   $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
function Write-Err([string]$Msg)  { Write-Host "[ERR]  $Msg" -ForegroundColor Red }
function Write-Info([string]$Msg) { Write-Host "[INFO] $Msg" -ForegroundColor Gray }

function Test-IsAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-SafeInput([string]$Prompt) {
    try {
        $v = Read-Host $Prompt
        if ($null -eq $v) { return $null }
        return $v.Trim()
    } catch {
        return $null
    }
}

function Clear-FileProtection([string]$Path) {
    if (-not [System.IO.File]::Exists($Path)) { return }
    $mask = [int]([System.IO.FileAttributes]::ReadOnly -bor [System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::System)
    $cur  = [int][System.IO.File]::GetAttributes($Path)
    $next = $cur -band (-bnot $mask)
    if ($next -eq 0) { $next = [int][System.IO.FileAttributes]::Normal }
    if ($next -ne $cur) { [System.IO.File]::SetAttributes($Path, [System.IO.FileAttributes]$next) }
}

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    Write-TextWithEncoding -Path $Path -Content $Content -Encoding $enc
}

function Write-TextWithEncoding([string]$Path, [string]$Content, [System.Text.Encoding]$Encoding) {
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            [System.IO.File]::WriteAllText($Path, $Content, $Encoding)
            return
        } catch {
            if ($attempt -eq 3) { throw }
            Start-Sleep -Milliseconds 300
        }
    }
}

function Read-TextPreserveEncoding([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $enc = New-Object System.Text.UTF8Encoding($true)
        return [PSCustomObject]@{ Text = $enc.GetString($bytes, 3, $bytes.Length - 3); Encoding = $enc }
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        $enc = New-Object System.Text.UnicodeEncoding($false, $true)
        return [PSCustomObject]@{ Text = $enc.GetString($bytes, 2, $bytes.Length - 2); Encoding = $enc }
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        $enc = New-Object System.Text.UnicodeEncoding($true, $true)
        return [PSCustomObject]@{ Text = $enc.GetString($bytes, 2, $bytes.Length - 2); Encoding = $enc }
    }
    try {
        $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
        $txt = $strictUtf8.GetString($bytes)
        return [PSCustomObject]@{ Text = $txt; Encoding = (New-Object System.Text.UTF8Encoding($false)) }
    } catch {
        # 非 UTF-8（如中文 Windows 记事本保存的 GBK/ANSI hosts），保留原编码避免中文注释乱码
        $ansi = [System.Text.Encoding]::Default
        return [PSCustomObject]@{ Text = $ansi.GetString($bytes); Encoding = $ansi }
    }
}

function New-UniqueBackupTimestamp {
    $base = Get-Date -Format 'yyyyMMdd_HHmmss'
    if (-not [System.IO.Directory]::Exists((Join-Path $BackupRoot $base))) { return $base }
    $idx = 1
    while ([System.IO.Directory]::Exists((Join-Path $BackupRoot ("{0}_{1}" -f $base, $idx)))) { $idx++ }
    return ("{0}_{1}" -f $base, $idx)
}

function Invoke-FlushDns {
    try { Clear-DnsClientCache -ErrorAction Stop }
    catch { try { & ipconfig.exe /flushdns | Out-Null } catch {} }
}

function Invoke-NetshTcpGlobal([string]$SettingArg, [string]$SuccessMsg) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $out = ''
    $code = 1
    try {
        $out = (& netsh int tcp set global $SettingArg 2>&1 | Out-String).Trim()
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -eq 0) {
        if ($SuccessMsg) { Write-Ok $SuccessMsg }
        return $true
    }
    Write-Warn ("执行 netsh int tcp set global {0} 失败 (退出码 {1}): {2}" -f $SettingArg, $code, $out)
    return $false
}

function Remove-HijackedHostsFromLine([string]$Line) {
    if ([string]::IsNullOrWhiteSpace($Line) -or $Line -match '^\s*#') {
        return [PSCustomObject]@{ HasHijack = $false; KeepLine = $true; NewLine = $Line; RemovedCount = 0; Ip = $null }
    }
    $hashIdx = $Line.IndexOf('#')
    $body    = if ($hashIdx -ge 0) { $Line.Substring(0, $hashIdx) } else { $Line }
    $comment = if ($hashIdx -ge 0) { $Line.Substring($hashIdx) } else { '' }

    $tokens = @($body.Trim() -split '\s+' | Where-Object { $_ -ne '' })
    if ($tokens.Count -lt 2) {
        return [PSCustomObject]@{ HasHijack = $false; KeepLine = $true; NewLine = $Line; RemovedCount = 0; Ip = $null }
    }
    $ip = $tokens[0]
    if ($ip -notmatch '^(127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|::)$') {
        return [PSCustomObject]@{ HasHijack = $false; KeepLine = $true; NewLine = $Line; RemovedCount = 0; Ip = $null }
    }

    # 兼容旧改流脚本带专用注释标记 #SteamCDN_Redir 的回环记录
    if ($comment -match $SteamCdnHostsMarkerPattern) {
        return [PSCustomObject]@{ HasHijack = $true; KeepLine = $false; NewLine = $null; RemovedCount = 1; Ip = $ip }
    }

    $keptHosts = New-Object System.Collections.Generic.List[string]
    $removedHosts = 0
    for ($i = 1; $i -lt $tokens.Count; $i++) {
        if ($tokens[$i] -match $SteamCdnHostsDomainPattern) {
            $removedHosts++
        } else {
            [void]$keptHosts.Add($tokens[$i])
        }
    }
    if ($removedHosts -eq 0) {
        return [PSCustomObject]@{ HasHijack = $false; KeepLine = $true; NewLine = $Line; RemovedCount = 0; Ip = $null }
    }
    if ($keptHosts.Count -eq 0) {
        return [PSCustomObject]@{ HasHijack = $true; KeepLine = $false; NewLine = $null; RemovedCount = $removedHosts; Ip = $ip }
    }
    # 同行混写了其他正常映射（如 127.0.0.1 localhost dl.steam.clngaa.com），仅剔除被劫持的 Steam CDN 域名
    $rebuilt = $ip + "`t" + ($keptHosts -join ' ')
    if ($comment) { $rebuilt += ' ' + $comment.TrimStart() }
    return [PSCustomObject]@{ HasHijack = $true; KeepLine = $true; NewLine = $rebuilt; RemovedCount = $removedHosts; Ip = $ip }
}

function Test-IsHijackedHostsLine([string]$Line) {
    return (Remove-HijackedHostsFromLine $Line).HasHijack
}

function Test-IsValidSteamDir([string]$Dir) {
    if (-not $Dir -or -not [System.IO.Directory]::Exists($Dir)) { return $false }
    return ([System.IO.File]::Exists((Join-Path $Dir 'steam.exe')) -or
            [System.IO.File]::Exists((Join-Path $Dir 'config\config.vdf')))
}

function Resolve-SteamInstallPath {
    if ($SteamPath) {
        if ([System.IO.Directory]::Exists($SteamPath)) {
            $p = (Resolve-Path -LiteralPath $SteamPath).Path
            if (-not (Test-IsValidSteamDir $p)) {
                Write-Warn "指定的 SteamPath ($p) 中未找到 steam.exe 或 config\config.vdf，请确认路径正确。"
            }
            return $p
        }
        Write-Warn "指定的 SteamPath 不存在: $SteamPath，将尝试自动探测。"
    }
    foreach ($r in @(
        @{ Path = 'HKCU:\Software\Valve\Steam'; Name = 'SteamPath' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam'; Name = 'InstallPath' },
        @{ Path = 'HKLM:\SOFTWARE\Valve\Steam'; Name = 'InstallPath' }
    )) {
        $v = (Get-ItemProperty -LiteralPath $r.Path -ErrorAction SilentlyContinue).($r.Name)
        if ($v -and (Test-IsValidSteamDir $v)) { return (Resolve-Path -LiteralPath $v).Path }
    }
    foreach ($d in @('C', 'D', 'E', 'F', 'G')) {
        foreach ($sub in @('Program Files (x86)\Steam', 'Program Files\Steam', 'Steam', 'Games\Steam')) {
            $dir = "${d}:\${sub}"
            if (Test-IsValidSteamDir $dir) { return $dir }
        }
    }
    return $null
}

function Notify-WinInetProxyChanged {
    if (-not ([System.Management.Automation.PSTypeName]'SteamUnlocker.WinInet').Type) {
        Add-Type -Namespace 'SteamUnlocker' -Name 'WinInet' -MemberDefinition @'
            [DllImport("wininet.dll", SetLastError = true)]
            public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
'@
    }
    # 39 = INTERNET_OPTION_SETTINGS_CHANGED, 37 = INTERNET_OPTION_REFRESH
    [void][SteamUnlocker.WinInet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
    [void][SteamUnlocker.WinInet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
}

function Test-HostMatchesProxyPattern([string]$HostName, [string]$Pattern) {
    if ([string]::IsNullOrWhiteSpace($HostName) -or [string]::IsNullOrWhiteSpace($Pattern)) { return $false }
    if ($Pattern -ieq '<local>') { return ($HostName -notmatch '\.') }
    $rx = '^' + [regex]::Escape($Pattern.Trim()).Replace('\*', '.*') + '$'
    return ($HostName.Trim() -imatch $rx)
}

function Get-SteamLogRedirectInfo([string]$SteamDir) {
    $domains = New-Object System.Collections.Generic.List[string]
    $rawIps  = New-Object System.Collections.Generic.List[string]
    if (-not $SteamDir) { return [PSCustomObject]@{ Domains = @(); RawIps = @() } }
    $seenDom = @{}
    $seenIp  = @{}
    $rx = [regex]"allowing redirects to 'https?://([a-zA-Z0-9.-]+)(?::\d+)?/"
    foreach ($name in @('content_log.txt', 'content_log.previous.txt')) {
        $lp = Join-Path $SteamDir ("logs\$name")
        if (-not [System.IO.File]::Exists($lp)) { continue }
        $fileDomains = $null
        $fileIps     = $null
        try {
            $fi  = New-Object System.IO.FileInfo($lp)
            $sig = "$($fi.LastWriteTimeUtc.Ticks):$($fi.Length)"
            if ($script:SteamLogRedirectCache.ContainsKey($lp) -and $script:SteamLogRedirectCache[$lp].Sig -eq $sig) {
                $fileDomains = $script:SteamLogRedirectCache[$lp].Domains
                $fileIps     = $script:SteamLogRedirectCache[$lp].RawIps
            } else {
                $fd = New-Object System.Collections.Generic.List[string]
                $fiList = New-Object System.Collections.Generic.List[string]
                $fSeenDom = @{}
                $fSeenIp  = @{}
                $fs = New-Object System.IO.FileStream($lp, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
                try {
                    while ($null -ne ($line = $sr.ReadLine())) {
                        if ($line.IndexOf('allowing redirects to', [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                        $m = $rx.Match($line)
                        if (-not $m.Success) { continue }
                        $h = $m.Groups[1].Value.Trim().ToLowerInvariant()
                        if (-not $h -or $h -notmatch '\.') { continue }
                        if ($h -match '^\d+\.\d+\.\d+\.\d+$') {
                            if (-not $fSeenIp.ContainsKey($h)) {
                                $fSeenIp[$h] = $true
                                [void]$fiList.Add($h)
                            }
                            continue
                        }
                        # 严格保护商店、社区与账号接口不被绕过，避免影响访问商店/登录
                        if ($h -match '(^|\.)steamcommunity\.com$' -or ($h -match '(^|\.)steampowered\.com$' -and $h -notmatch '(^|\.)cs\.steampowered\.com$')) { continue }
                        if (-not $fSeenDom.ContainsKey($h)) {
                            $fSeenDom[$h] = $true
                            [void]$fd.Add($h)
                        }
                    }
                } finally {
                    $sr.Dispose()
                    $fs.Dispose()
                }
                $fileDomains = @($fd)
                $fileIps     = @($fiList)
                $script:SteamLogRedirectCache[$lp] = @{ Sig = $sig; Domains = $fileDomains; RawIps = $fileIps }
            }
            foreach ($d in @($fileDomains)) {
                if (-not $seenDom.ContainsKey($d)) { $seenDom[$d] = $true; [void]$domains.Add($d) }
            }
            foreach ($ip in @($fileIps)) {
                if (-not $seenIp.ContainsKey($ip)) { $seenIp[$ip] = $true; [void]$rawIps.Add($ip) }
            }
        } catch {}
    }
    return [PSCustomObject]@{ Domains = @($domains); RawIps = @($rawIps) }
}

function Get-SteamLogRedirectHosts([string]$SteamDir) {
    return @((Get-SteamLogRedirectInfo $SteamDir).Domains)
}

function Test-SystemProxySteamBypass([string[]]$ProbeHosts) {
    $leaked = New-Object System.Collections.Generic.List[string]
    try {
        $sysProxy = [System.Net.WebRequest]::GetSystemWebProxy()
        foreach ($ph in (@($ProbeHosts) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)) {
            $isLeaked = $false
            foreach ($scheme in @('http', 'https')) {
                try {
                    $uri = [uri]("${scheme}://${ph}/")
                    if (-not $sysProxy.IsBypassed($uri)) { $isLeaked = $true; break }
                } catch {}
            }
            if ($isLeaked) { [void]$leaked.Add($ph) }
        }
    } catch {}
    return @($leaked)
}

function Get-ThrottleNetQosPolicies {
    $items = New-Object System.Collections.ArrayList
    $seenNames = @{}
    # NetQos 本地持久化存储为默认存储 (localhost)，临时/运行时生效存储为 ActiveStore（需管理员权限）
    foreach ($store in @('localhost', 'ActiveStore')) {
        try {
            $policies = if ($store -eq 'localhost') {
                @(Get-NetQosPolicy -ErrorAction Stop)
            } else {
                @(Get-NetQosPolicy -PolicyStore $store -ErrorAction Stop)
            }
            foreach ($q in $policies) {
                if ($null -eq $q -or $null -eq $q.ThrottleRateAction) { continue }
                $rate = [uint64]$q.ThrottleRateAction
                if ($rate -le 0) { continue }
                $key = [string]$q.Name
                if ($seenNames.ContainsKey($key)) { continue }
                $seenNames[$key] = $true
                [void]$items.Add([PSCustomObject]@{
                    Policy  = $q
                    Store   = $store
                    RateBps = $rate
                })
            }
        } catch {}
    }
    return @($items.ToArray())
}

function Get-MergedProxyOverride([string]$Current, [string[]]$ExtraDomains = @()) {
    $list = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    $hasLocal = $false
    if (-not [string]::IsNullOrWhiteSpace($Current)) {
        foreach ($item in ($Current -split ';')) {
            $t = $item.Trim()
            if ($t -eq '') { continue }
            if ($t -ieq '<local>') { $hasLocal = $true; continue }
            if (-not $seen.ContainsKey($t.ToLowerInvariant())) {
                [void]$list.Add($t)
                $seen[$t.ToLowerInvariant()] = $true
            }
        }
    }
    $added = @()
    foreach ($d in $SteamCdnBypassList) {
        if (-not $seen.ContainsKey($d.ToLowerInvariant())) {
            [void]$list.Add($d)
            $seen[$d.ToLowerInvariant()] = $true
            $added += $d
        }
    }
    # 追加从本机 Steam 日志动态发现、且尚未被静态/现有通配符覆盖的 302 分片落地域名
    foreach ($extra in @($ExtraDomains)) {
        if ([string]::IsNullOrWhiteSpace($extra)) { continue }
        $eh = $extra.Trim().ToLowerInvariant()
        $covered = $false
        foreach ($existing in $list) {
            if (Test-HostMatchesProxyPattern -HostName $eh -Pattern $existing) { $covered = $true; break }
        }
        if (-not $covered -and (-not $seen.ContainsKey($eh))) {
            [void]$list.Add($eh)
            $seen[$eh] = $true
            $added += $eh
        }
    }
    # 按微软 WinINet 规范保持 <local> 始终位于末尾，不影响局域网/内网直连
    if ($hasLocal) { [void]$list.Add('<local>') }
    $merged = ($list -join ';')
    return [PSCustomObject]@{
        Merged          = $merged
        Added           = $added
        ExceedsWinInet  = ($merged.Length -gt 2000)
    }
}

function Stop-SteamGracefully([string]$SteamDir) {
    if (-not (Get-Process -Name 'steam' -ErrorAction SilentlyContinue)) { return $false }
    Write-Info '检测到 Steam 正在运行，正在发送安全退出信号...'
    $exe = Join-Path $SteamDir 'steam.exe'
    if ([System.IO.File]::Exists($exe)) { Start-Process -FilePath $exe -ArgumentList '-shutdown' }
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Process -Name 'steam' -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
    }
    if (Get-Process -Name 'steam' -ErrorAction SilentlyContinue) {
        Write-Warn 'Steam 未在 20 秒内退出，正在结束残余进程以防配置回写...'
        Get-Process -Name 'steam', 'steamwebhelper' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }
    Write-Ok 'Steam 已安全退出'
    return $true
}

function Start-SteamNormalUser([string]$SteamDir) {
    $exe = Join-Path $SteamDir 'steam.exe'
    if (-not [System.IO.File]::Exists($exe)) { return $false }
    # 通过 explorer.exe 以当前普通用户权限启动 Steam，避免继承管理员权限导致语音热键/OBS/拖拽受 UIPI 隔离
    Start-Process -FilePath 'explorer.exe' -ArgumentList ('"' + $exe + '"')
    return $true
}

function Test-TcpPortLatency([string]$IP, [int]$Port = 80, [int]$TimeoutMs = 1500) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $client = New-Object System.Net.Sockets.TcpClient
    $ar = $null
    try {
        $ar = $client.BeginConnect($IP, $Port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false) -and $client.Connected) {
            $client.EndConnect($ar); $sw.Stop()
            return [PSCustomObject]@{ Reachable = $true; LatencyMs = $sw.ElapsedMilliseconds }
        }
        return [PSCustomObject]@{ Reachable = $false; LatencyMs = -1 }
    } catch {
        return [PSCustomObject]@{ Reachable = $false; LatencyMs = -1 }
    } finally {
        if ($null -ne $ar -and $null -ne $ar.AsyncWaitHandle) {
            try { $ar.AsyncWaitHandle.Close() } catch {}
        }
        try { $client.Close() } catch {}
    }
}

function Resolve-RealCdnIp([string]$Domain) {
    # 排除回环、私网、链路本地、Clash/Mihomo TUN Fake-IP (198.18.0.0/15) 与 CGNAT (100.64.0.0/10)
    $nonPublicPattern = '^(127\.|0\.0\.0\.0|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[0-1])\.|198\.1[89]\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)'
    $fakeIpPattern    = '^198\.1[89]\.'
    # 1) 优先用系统运营商 DNS + -NoHostsFile -DnsOnly（绕过 hosts 劫持同时命中本地运营商最近边缘节点）
    try {
        $sysA = @(Resolve-DnsName -Name $Domain -Type A -NoHostsFile -DnsOnly -QuickTimeout -ErrorAction Stop |
                  Where-Object { $_.QueryType -eq 'A' -and $_.IPAddress })
        foreach ($rec in $sysA) {
            if ($rec.IPAddress -match $fakeIpPattern) { $script:FakeIpDetected = $true }
        }
        $pubSys = $sysA | Where-Object { $_.IPAddress -notmatch $nonPublicPattern } | Select-Object -First 1
        if ($pubSys) { return $pubSys.IPAddress }
    } catch {}
    # 2) 回退公共 DNS 223.5.5.5；若外网 53 端口被屏蔽则熔断避免 6 节点串行卡顿
    if ($script:PublicDnsAvailable -ne $false) {
        try {
            $pubA = @(Resolve-DnsName -Name $Domain -Server '223.5.5.5' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop |
                      Where-Object { $_.QueryType -eq 'A' -and $_.IPAddress })
            foreach ($rec in $pubA) {
                if ($rec.IPAddress -match $fakeIpPattern) { $script:FakeIpDetected = $true }
            }
            $dns = $pubA | Where-Object { $_.IPAddress -notmatch $nonPublicPattern } | Select-Object -First 1
            if ($dns) {
                $script:PublicDnsAvailable = $true
                return $dns.IPAddress
            }
        } catch {
            if ($null -eq $script:PublicDnsAvailable) { $script:PublicDnsAvailable = $false }
        }
    }
    try {
        $ipObj = [System.Net.Dns]::GetHostAddresses($Domain) |
                 Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $_.IPAddressToString -notmatch $nonPublicPattern } |
                 Select-Object -First 1
        if ($ipObj) { return $ipObj.IPAddressToString }
    } catch {}
    return $null
}

function Select-FastestSteamCellID {
    Write-Section '自动测速匹配最快 Steam 下载节点 (每节点 3 次 TCP 握手取均值)'
    Write-Info '说明：国内候选 CDN 多为就近边缘调度节点，测速结果代表到你本地边缘节点的真实连通延迟。'
    $script:FakeIpDetected = $false
    $results = @()
    foreach ($c in $CellIdCandidates) {
        $ip = Resolve-RealCdnIp $c.Host
        if (-not $ip) {
            Write-Warn ("{0,-36} DNS 解析失败或返回了非公网/Fake-IP" -f $c.Name)
            continue
        }
        $samples = @()
        for ($i = 0; $i -lt 3; $i++) {
            $p = Test-TcpPortLatency -IP $ip -Port $c.Port -TimeoutMs 1200
            if ($p.Reachable) { $samples += $p.LatencyMs }
        }
        if ($samples.Count -gt 0) {
            $avg = [math]::Round(($samples | Measure-Object -Average).Average, 1)
            Write-Ok ("{0,-36} -> {1,-16} 平均延迟 {2,5} ms (CellID {3})" -f $c.Name, $ip, $avg, $c.CellID)
            $results += [PSCustomObject]@{
                CellID = $c.CellID
                Name   = $c.Name
                IP     = $ip
                AvgMs  = $avg
            }
        } else {
            Write-Warn ("{0,-36} -> {1,-16} 不可达 (CellID {2})" -f $c.Name, $ip, $c.CellID)
        }
    }

    if ($script:FakeIpDetected) {
        Write-Warn '检测到 DNS 返回了 TUN Fake-IP (198.18.0.0/15)，已自动过滤以防测出假 0ms 延迟；建议在代理软件内关闭 TUN 或对 Steam CDN 直连。'
    }
    if ($results.Count -eq 0) {
        Write-Warn '所有候选节点测速均未响应，将回退为 Steam 自动选择 (CellID 0)'
        return 0
    }
    $best = $results | Sort-Object -Property AvgMs | Select-Object -First 1
    Write-Host ('-' * 68) -ForegroundColor DarkGray
    Write-Ok ("自动匹配最快节点: {0} -> CellID {1} ({2} ms)" -f $best.Name, $best.CellID, $best.AvgMs)
    return $best.CellID
}

# ============================================================
# 1. 只读全链路诊断模式
# ============================================================
function Invoke-Diagnose([string]$SteamDir) {
    $errCount  = 0
    $warnCount = 0
    $sessionProxyHits = 0

    $fastestCellId = Select-FastestSteamCellID

    Write-Section '1. Steam 客户端配置与日志诊断'
    if (-not $SteamDir) {
        Write-Err '未检测到 Steam 安装路径，请使用 -SteamPath 参数指定。'
        $errCount++
    } else {
        Write-Info "Steam 路径: $SteamDir"
        $cfgPath = Join-Path $SteamDir 'config\config.vdf'
        if ([System.IO.File]::Exists($cfgPath)) {
            $raw = [System.IO.File]::ReadAllText($cfgPath, [System.Text.Encoding]::UTF8)
            if ($raw -match '"DownloadThrottleKbps"\s+"(\d+)"' -and [long]$Matches[1] -gt 0) {
                Write-Err "Steam 客户端设置了限速 DownloadThrottleKbps = $($Matches[1])"
                $errCount++
            } else {
                Write-Pass 'Steam 客户端未设置 DownloadThrottleKbps 限速'
            }
            if ($raw -match '"ThrottleDownloadsWhileStreaming"\s+"(\d+)"' -and [long]$Matches[1] -gt 0) {
                Write-Warn 'Steam 开启了流式传输时限制下载 (ThrottleDownloadsWhileStreaming = 1)'
                $warnCount++
            } else {
                Write-Pass 'Steam 未开启流式传输限速'
            }
            if ($raw -match '"CellIDServerOverride"\s+"(\d+)"') {
                $curCid = $Matches[1]
                if ($curCid -eq '0') {
                    Write-Pass '当前下载区域为自动模式 (CellIDServerOverride = 0)'
                } elseif ($curCid -in @('47', '48', '137', '138', '165', '208') -or $curCid -eq [string]$fastestCellId) {
                    Write-Pass "当前下载区域已设为高速区 (CellID = $curCid)"
                } else {
                    Write-Warn "当前下载区域 CellIDServerOverride = $curCid (非最优节点，实测最快为 CellID $fastestCellId)"
                    $warnCount++
                }
            } elseif ($raw -match '"CurrentCellID"\s+"(\d+)"') {
                $curAutoCid = $Matches[1]
                if ($curAutoCid -in @('47', '48', '137', '138', '165', '208') -or $curAutoCid -eq [string]$fastestCellId) {
                    Write-Pass "当前下载区域为自动模式 (CurrentCellID = $curAutoCid)"
                } else {
                    Write-Warn "当前下载区域为自动模式，但已落到非最优/海外节点 (CurrentCellID = $curAutoCid，实测最快为 CellID $fastestCellId)"
                    $warnCount++
                }
            }
        }
        $logPath = Join-Path $SteamDir 'logs\content_log.txt'
        if ([System.IO.File]::Exists($logPath)) {
            $tail = @(Get-Content -LiteralPath $logPath -Tail 500 -ErrorAction SilentlyContinue)
            # 仅分析最近一次 Steam 启动 (最后一条 "Client version:") 之后的日志，避免历史旧记录造成误报
            $lastStartIdx = -1
            for ($i = $tail.Count - 1; $i -ge 0; $i--) {
                if ($tail[$i] -match 'Client version:') { $lastStartIdx = $i; break }
            }
            $sessionLog = if ($lastStartIdx -ge 0) { $tail[$lastStartIdx..($tail.Count - 1)] } else { $tail }

            # 精确互斥区分：本地/局域网代理连接 (外网目标IP / 本地或私网代理端口，排除 Steam 局域网本地传输与 Lancache) vs hosts 回环黑洞
            $proxyHits = @($sessionLog | Select-String -Pattern '\((?!127\.|0\.0\.0\.0|\[::1?\]|192\.168\.|10\.|172\.(?:1[6-9]|2\d|3[0-1])\.|169\.254\.)[^/\s\)]+:\d+\s*/\s*(127\.0\.0\.1|\[::1\]|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[0-1])\.\d+\.\d+):\d+').Count
            $sessionProxyHits = $proxyHits
            $deadHits  = @($sessionLog | Select-String -Pattern '\((127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1?\]):(80|443)\s*/\s*(127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1?\]):(80|443)').Count
            if ($proxyHits -gt 0) {
                Write-Err "本次 Steam 启动后有 $proxyHits 条下载连接被迫经过本地/局域网代理"
                $errCount++
            } else {
                Write-Pass '本次 Steam 启动后无下载连接走本地代理'
            }
            if ($deadHits -gt 0) {
                Write-Err "本次 Steam 启动后有 $deadHits 条连接被打入本机回环黑洞 (127.x / 0.0.0.0 / ::1)"
                $errCount++
            } else {
                Write-Pass '本次 Steam 启动后无连接落入回环黑洞'
            }

            $peakMbps = 0.0
            foreach ($m in ($sessionLog | Select-String -Pattern 'Current download rate:\s+([0-9\.]+)\s+Mbps')) {
                $r = [double]$m.Matches[0].Groups[1].Value
                if ($r -gt $peakMbps) { $peakMbps = $r }
            }
            if ($peakMbps -gt 0) {
                Write-Pass ("本次 Steam 会话实测最高下载速率: {0:N2} Mbps (约 {1:N2} MB/s)" -f $peakMbps, ($peakMbps / 8.0))
            } else {
                Write-Info '本次 Steam 启动后暂无下载速率记录 (开始下载任意游戏后可再次诊断查看)'
            }
        }
    }

    Write-Section '2. Hosts 劫持诊断'
    if ([System.IO.File]::Exists($HostsFile)) {
        $hostsDoc = Read-TextPreserveEncoding $HostsFile
        $hostsLines = $hostsDoc.Text -split '\r?\n'
        $hijacked = @($hostsLines | Where-Object { Test-IsHijackedHostsLine $_ })
        if ($hijacked.Count -gt 0) {
            Write-Err ("发现 {0} 条 Steam CDN 回环劫持记录 (例如: {1})" -f $hijacked.Count, $hijacked[0].Trim())
            $errCount++
            $firstInfo = Remove-HijackedHostsFromLine $hijacked[0]
            if ($firstInfo.Ip -match '^127\.\d+\.\d+\.\d+$') {
                $p = Test-TcpPortLatency -IP $firstInfo.Ip -Port 80 -TimeoutMs 500
                if (-not $p.Reachable) { Write-Err "目标回环 $($firstInfo.Ip):80 无监听进程，命中节点已成黑洞 (0 B/s)" }
            }
        } else {
            Write-Pass 'hosts 文件干净，无 Steam CDN 失效劫持记录'
        }
    }

    Write-Section '3. 系统代理与绕过规则诊断'
    $inet = Get-ItemProperty -LiteralPath $InetRegKey -ErrorAction SilentlyContinue
    $proxyEnabled = ($null -ne $inet -and $inet.ProxyEnable -eq 1 -and -not [string]::IsNullOrWhiteSpace([string]$inet.ProxyServer))
    $pacUrl       = if ($null -ne $inet -and $null -ne $inet.PSObject.Properties['AutoConfigURL']) { [string]$inet.AutoConfigURL } else { '' }
    $hasPac       = -not [string]::IsNullOrWhiteSpace($pacUrl)

    if ($proxyEnabled -or $hasPac) {
        $redirInfo  = Get-SteamLogRedirectInfo $SteamDir
        $redirHosts = @($redirInfo.Domains)
        $redirIps   = @($redirInfo.RawIps)
        if ($redirHosts.Count -gt 0) {
            Write-Info ("从 Steam 日志发现 {0} 个 302 分片落地域名: {1}" -f $redirHosts.Count, ($redirHosts -join ', '))
        }
        $probeHosts = @('st.dl.eccdnx.com', 'dl.steam.clngaa.com', 'dl1.steam.clngaa.com', 'gstore.val.smogfly.com', 'xz.pphimalayanrt.com', 'static-gslb-st.sycontroller.com') + $redirHosts | Select-Object -Unique

        if ($hasPac) {
            Write-Warn "检测到系统配置了 PAC 自动代理脚本 (AutoConfigURL = $pacUrl)；WinINet 下 PAC 优先于 ProxyOverride"
            $warnCount++
        }
        if ($proxyEnabled) {
            $chk = Get-MergedProxyOverride $inet.ProxyOverride $redirHosts
            if ($chk.Added.Count -gt 0) {
                Write-Err "系统代理已开启 ($($inet.ProxyServer))，且 ProxyOverride 缺少 $($chk.Added.Count) 个 Steam 下载 CDN / 302 分片绕过项"
                $errCount++
            } else {
                Write-Pass "系统代理 ($($inet.ProxyServer)) 已完整配置全部 Steam 下载 CDN 与 302 分片绕过规则"
            }
            if ($chk.ExceedsWinInet) {
                Write-Warn "ProxyOverride 拼接后长度超过 2000 字符 ($($chk.Merged.Length))，可能触发 WinINet 截断，建议清理代理软件中冗余的绕过域名"
                $warnCount++
            }
        }
        # 使用 Windows 系统代理接口同时校验 HTTP 与 HTTPS 对核心 CDN 及日志 302 落地域名的真实绕过结果
        $leaked = Test-SystemProxySteamBypass $probeHosts
        if ($leaked.Count -gt 0) {
            if ($hasPac) {
                Write-Err ("Windows PAC/系统代理仍会拦截以下 Steam 分片域名 ({0} 个): {1}；请在代理软件内切回系统代理模式或在 PAC 规则中放行 Steam CDN" -f $leaked.Count, ($leaked -join ', '))
            } else {
                Write-Err ("Windows 系统代理仍会拦截以下 Steam 分片域名 ({0} 个): {1}" -f $leaked.Count, ($leaked -join ', '))
            }
            $errCount++
        } else {
            Write-Pass 'Windows 系统代理 (HTTP/HTTPS) 实测已全部放行核心 CDN 及 302 分片落地域名'
        }
        if ($redirIps.Count -gt 0) {
            $ipSample = ($redirIps | Select-Object -First 3) -join ', '
            if ($sessionProxyHits -gt 0) {
                Write-Warn "Steam 日志出现国内节点裸 IP 302 跳转 (如 $ipSample)，裸 IP 无法通过域名 ProxyOverride 绕过；建议在代理软件内开启国内 IP 直连 (GEOIP,CN,DIRECT) 或改选上海/北京节点"
                $warnCount++
            } else {
                Write-Info "提示：历史日志曾出现国内节点裸 IP 302 跳转 ($ipSample)；若后续切到华南节点出现限速，可在代理内配置国内 IP 直连"
            }
        }
    } else {
        Write-Pass '系统代理与 PAC 均未开启 (纯直连模式)'
    }

    Write-Section '4. Windows 网络栈、QoS、TUN 与限流服务诊断'
    try {
        $at = (Get-NetTCPSetting -SettingName Internet -ErrorAction Stop).AutoTuningLevelLocal.ToString()
        if ($at -eq 'Disabled') {
            Write-Err "TCP 接收窗口自动调谐被禁用: $at"
            $errCount++
        } elseif ($at -in @('Restricted', 'HighlyRestricted')) {
            Write-Warn "TCP 接收窗口自动调谐受限 ($at)，高带宽下载可能无法跑满，执行 [1] 可恢复为 normal"
            $warnCount++
        } else {
            Write-Pass "TCP 接收窗口自动调谐正常: $at"
        }
    } catch {}
    try {
        $off = Get-NetOffloadGlobalSetting -ErrorAction Stop
        if ($off.ReceiveSideScaling.ToString() -eq 'Disabled' -or $off.ReceiveSegmentCoalescing.ToString() -eq 'Disabled') {
            Write-Warn "TCP 网卡卸载未全开: RSS=$($off.ReceiveSideScaling), RSC=$($off.ReceiveSegmentCoalescing)"
            $warnCount++
        } else {
            Write-Pass "TCP 网卡卸载正常: RSS=$($off.ReceiveSideScaling), RSC=$($off.ReceiveSegmentCoalescing)"
        }
    } catch {}
    # 区分作用于 Steam 的 QoS（[1] 可自动清理，报 ERR）与全局未限定程序名的 QoS（需手动核查，报 WARN）
    $steamQos = @()
    $globalQos = @()
    foreach ($item in (Get-ThrottleNetQosPolicies)) {
        $q = $item.Policy
        if ($q.AppPathNameMatchCondition -match 'steam' -or $q.Name -match 'steam') {
            $steamQos += $item
        } elseif ([string]::IsNullOrEmpty($q.AppPathNameMatchCondition)) {
            $globalQos += $item
        }
    }
    if ($steamQos.Count -gt 0) {
        foreach ($item in $steamQos) {
            Write-Err "发现针对 Steam 的 QoS 限速策略 ($($item.Store)): $($item.Policy.Name) -> $($item.RateBps) bps"
            $errCount++
        }
    } elseif ($globalQos.Count -eq 0) {
        Write-Pass '无影响 Steam 的 Windows NetQosPolicy 限速策略'
    }
    foreach ($item in $globalQos) {
        Write-Warn "发现全局 QoS 限速策略 ($($item.Store)，未限定程序名，[1] 不会自动删除): $($item.Policy.Name) -> $($item.RateBps) bps，请确认是否为公司/个人主动配置"
        $warnCount++
    }
    $psched = (Get-ItemProperty -LiteralPath $PschedRegKey -ErrorAction SilentlyContinue).NonBestEffortLimit
    if ($null -ne $psched -and [int]$psched -gt 0) {
        Write-Warn "Psched NonBestEffortLimit = $psched%"
        $warnCount++
    } else {
        Write-Pass 'Psched 保留带宽限制正常 (0%)'
    }

    # 同时检查 /0 与 /1 全局路由，精准识别 Clash / Mihomo / OpenVPN 等半段路由 TUN 全局接管
    $globalRouteIfs = @()
    try {
        $globalRouteIfs = @(Get-NetRoute -ErrorAction Stop |
            Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1') } |
            Select-Object -ExpandProperty InterfaceIndex -Unique)
    } catch {}
    $upNics = @()
    try { $upNics = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' }) } catch {}
    foreach ($nic in $upNics) {
        if ($nic.InterfaceDescription -match 'Wintun|TAP|WireGuard|Clash|Mihomo|sing-box|VPN' -or $nic.Name -match 'tun|vgate|clash|wg|utun') {
            if ($globalRouteIfs -contains $nic.ifIndex) {
                Write-Warn "检测到 TUN 虚拟网卡正在接管全局路由: $($nic.Name) ($($nic.InterfaceDescription))。建议在 VPN 内切回系统代理模式或将 Steam CDN 设为直连"
                $warnCount++
            } else {
                Write-Pass "虚拟网卡 $($nic.Name) 未接管全局路由，Steam 直连不受干扰"
            }
        } elseif ($nic.InterfaceDescription -notmatch 'Loopback|Virtual|Tunnel') {
            Write-Info "活动物理网卡: $($nic.Name) ($($nic.InterfaceDescription)) 协商速率 = $($nic.LinkSpeed)"
        }
    }
    $boosters = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
        $_.Status -eq 'Running' -and ($_.Name -match 'Killer|cFos|GameFirst|SmartByte|Rivet|DragonCenter|NetBoost' -or $_.DisplayName -match 'Killer|cFosSpeed|GameFirst|SmartByte|Network Boost')
    })
    if ($boosters.Count -gt 0) {
        foreach ($svc in $boosters) {
            Write-Warn "检测到第三方网络限流服务: $($svc.Name) ($($svc.DisplayName))，建议在对应驱动面板关闭限流"
            $warnCount++
        }
    } else {
        Write-Pass '未检测到第三方网卡限流服务'
    }

    Write-Host ''
    if ($errCount -eq 0 -and $warnCount -eq 0) {
        Write-Host ('=' * 68) -ForegroundColor Green
        Write-Host '  [ √ 全部检测通过 ] 未发现任何 Steam 限速问题，已处于满带宽状态！ [√]' -ForegroundColor Green
        Write-Host ('=' * 68) -ForegroundColor Green
    } elseif ($errCount -eq 0) {
        Write-Host ('=' * 68) -ForegroundColor Yellow
        Write-Host ("  [ ! 核心检测通过 ] 无致命限速项，有 {0} 条建议项请留意上方 [WARN]" -f $warnCount) -ForegroundColor Yellow
        Write-Host ('=' * 68) -ForegroundColor Yellow
    } else {
        Write-Host ('=' * 68) -ForegroundColor Red
        Write-Host ("  [ X 检测到限速故障 ] 共发现 {0} 项限速错误、{1} 项警告，请返回菜单选 [1] 一键修复" -f $errCount, $warnCount) -ForegroundColor Red
        Write-Host ('=' * 68) -ForegroundColor Red
    }
}

# ============================================================
# 2. 一键解锁模式（完整备份 6 项系统/客户端状态）
# ============================================================
function Invoke-Unlock([string]$SteamDir, [int]$TargetCellID = $CellID) {
    if (-not (Test-IsAdmin)) {
        Write-Err 'Unlock 模式需要管理员权限。请双击 Run-SteamSpeedUnlocker.bat 或用管理员 PowerShell 运行。'
        if ($Mode -ne 'Menu') { exit 1 }
        return
    }

    $ts = New-UniqueBackupTimestamp
    $backupDir = Join-Path $BackupRoot $ts
    [void][System.IO.Directory]::CreateDirectory($backupDir)

    $pschedExisted = Test-Path -LiteralPath $PschedRegKey
    $pschedOldVal  = if ($pschedExisted) { (Get-ItemProperty -LiteralPath $PschedRegKey -ErrorAction SilentlyContinue).NonBestEffortLimit } else { $null }
    $tcpOldAT = $null; $tcpOldRss = $null; $tcpOldRsc = $null
    try { $tcpOldAT = (Get-NetTCPSetting -SettingName Internet -ErrorAction Stop).AutoTuningLevelLocal.ToString().ToLowerInvariant() } catch {}
    try {
        $off = Get-NetOffloadGlobalSetting -ErrorAction Stop
        $tcpOldRss = $off.ReceiveSideScaling.ToString().ToLowerInvariant()
        $tcpOldRsc = $off.ReceiveSegmentCoalescing.ToString().ToLowerInvariant()
    } catch {}

    $hostsExists   = [System.IO.File]::Exists($HostsFile)
    $hostsRawAttr  = if ($hostsExists) { [int][System.IO.File]::GetAttributes($HostsFile) } else { $null }
    $inetInit      = Get-ItemProperty -LiteralPath $InetRegKey -ErrorAction SilentlyContinue
    $manifest = [ordered]@{
        Timestamp             = $ts
        SteamPath             = $SteamDir
        HostsBackedUp         = $false
        HostsWasReadOnly      = [bool]($hostsExists -and ($hostsRawAttr -band [int][System.IO.FileAttributes]::ReadOnly))
        HostsRawAttributes    = $hostsRawAttr
        ConfigBackedUp        = $false
        ProxyOverrideModified = $false
        ProxyOverrideExisted  = [bool]($null -ne $inetInit -and $null -ne $inetInit.PSObject.Properties['ProxyOverride'])
        ProxyOverride         = if ($null -ne $inetInit) { $inetInit.ProxyOverride } else { $null }
        ProxyEnable           = if ($null -ne $inetInit) { $inetInit.ProxyEnable } else { $null }
        PschedKeyExisted      = $pschedExisted
        PschedOldValue        = $pschedOldVal
        TcpOldAutoTune        = $tcpOldAT
        TcpOldRss             = $tcpOldRss
        TcpOldRsc             = $tcpOldRsc
        RemovedQosPolicies    = @()
    }

    # try/finally 确保即使中途发生异常中断，备份清单也必然落盘以便 [4] 一键回滚
    $wasRunning = $false
    try {
        # 步骤 1: 备份并清理 hosts 失效 Steam CDN 劫持
        Write-Section '步骤 1/5: 备份并清理 hosts 失效 Steam CDN 劫持规则'
        if ($hostsExists) {
            $hostsBakPath = Join-Path $backupDir 'hosts.bak'
            [System.IO.File]::Copy($HostsFile, $hostsBakPath, $true)
            Clear-FileProtection $hostsBakPath
            $manifest.HostsBackedUp = $true
            $hostsDoc = Read-TextPreserveEncoding $HostsFile
            $kept = New-Object System.Collections.Generic.List[string]
            $removedEntries = 0
            $modifiedLines = 0
            foreach ($line in ($hostsDoc.Text -split '\r?\n')) {
                $r = Remove-HijackedHostsFromLine $line
                if ($r.HasHijack) {
                    $removedEntries += $r.RemovedCount
                    $modifiedLines++
                    if ($r.KeepLine) { [void]$kept.Add($r.NewLine) }
                } else {
                    [void]$kept.Add($line)
                }
            }
            if ($removedEntries -gt 0) {
                # 去掉 split 产生的尾部多余空行后保留标准结尾换行
                while ($kept.Count -gt 0 -and $kept[$kept.Count - 1] -eq '') { $kept.RemoveAt($kept.Count - 1) }
                $newContent = if ($kept.Count -gt 0) { ($kept -join "`r`n") + "`r`n" } else { '' }
                Clear-FileProtection $HostsFile
                Write-TextWithEncoding -Path $HostsFile -Content $newContent -Encoding $hostsDoc.Encoding
                Write-Ok "已清理 $modifiedLines 行中的 $removedEntries 条失效 Steam CDN 劫持记录 (保留原文件编码与同行其他正常映射)"
            } else {
                Write-Ok 'hosts 文件已干净，无需清理'
            }
        } else {
            Write-Warn "未找到 hosts 文件 ($HostsFile)，跳过清理"
        }
        Invoke-FlushDns
        Write-Ok '已刷新 DNS 缓存'

        # 步骤 2: 仅当系统代理已开启时配置 ProxyOverride 绕过 Steam 专属下载 CDN 与 302 分片落地域名
        Write-Section '步骤 2/5: 检查系统代理并绕过 Steam 专属下载 CDN (含 302 分片域)'
        $initProxyEnabled = ($null -ne $inetInit -and $inetInit.ProxyEnable -eq 1 -and -not [string]::IsNullOrWhiteSpace([string]$inetInit.ProxyServer))
        $initPacUrl       = if ($null -ne $inetInit -and $null -ne $inetInit.PSObject.Properties['AutoConfigURL']) { [string]$inetInit.AutoConfigURL } else { '' }
        $initHasPac       = -not [string]::IsNullOrWhiteSpace($initPacUrl)
        if ($initHasPac) {
            Write-Warn "检测到系统配置了 PAC 自动代理脚本 ($initPacUrl)；WinINet 下 PAC 优先于 ProxyOverride，若下载仍走代理请在代理软件中切回系统代理模式或在 PAC 规则中放行 Steam CDN。"
        }
        if ($initProxyEnabled) {
            $redirHosts = Get-SteamLogRedirectHosts $SteamDir
            $merge = Get-MergedProxyOverride $inetInit.ProxyOverride $redirHosts
            if ($merge.Added.Count -gt 0) {
                if ($merge.ExceedsWinInet) {
                    Write-Warn "合并后的 ProxyOverride 长度达 $($merge.Merged.Length) 字符（超过 2000 字符），WinINet 可能截断末尾规则，建议精简原代理绕过列表。"
                }
                # 若此前已存在未修改过代理的初始快照，把本次改动前的原始 ProxyOverride 回填进去，确保 [4] 回滚 100% 还原
                Sync-InitialProxySnapshotIfUnrecorded $inetInit
                Set-ItemProperty -LiteralPath $InetRegKey -Name 'ProxyOverride' -Value $merge.Merged
                Notify-WinInetProxyChanged
                $manifest.ProxyOverrideModified = $true
                Write-Ok "已追加 $($merge.Added.Count) 个 Steam 下载 CDN / 302 分片绕过规则 (商店与社区仍走代理)"
            } else {
                Write-Ok 'ProxyOverride 已包含全部 Steam 下载 CDN 与 302 分片绕过项'
            }
            # 写入后立即通过 Windows 系统代理接口实测，防止因 ProxyOverride 超长截断或 PAC 覆盖导致静默失效
            $probeHosts = @('st.dl.eccdnx.com', 'dl.steam.clngaa.com', 'dl1.steam.clngaa.com', 'gstore.val.smogfly.com', 'xz.pphimalayanrt.com', 'static-gslb-st.sycontroller.com') + $redirHosts | Select-Object -Unique
            $stillLeaked = Test-SystemProxySteamBypass $probeHosts
            if ($stillLeaked.Count -gt 0) {
                Write-Warn ("写入后实测仍有 {0} 个 Steam 分片域名被系统代理/PAC 拦截 ({1})，请检查 ProxyOverride 长度是否超 2000 字符或 PAC 规则。" -f $stillLeaked.Count, ($stillLeaked -join ', '))
            }
        } elseif (-not $initHasPac) {
            Write-Ok '系统代理未开启 (纯直连模式)，无需改动 ProxyOverride'
        }

        # 步骤 3: 自动测速匹配最快节点并优化 config.vdf
        if ($TargetCellID -lt 0) {
            $TargetCellID = Select-FastestSteamCellID
        }
        Write-Section '步骤 3/5: 优化 Steam config.vdf (清限速 + 写入最快下载节点)'
        if ($SteamDir) {
            $wasRunning = Stop-SteamGracefully $SteamDir
            $cfgPath = Join-Path $SteamDir 'config\config.vdf'
            if ([System.IO.File]::Exists($cfgPath)) {
                $cfgBakPath = Join-Path $backupDir 'config.vdf.bak'
                [System.IO.File]::Copy($cfgPath, $cfgBakPath, $true)
                Clear-FileProtection $cfgBakPath
                $manifest.ConfigBackedUp = $true
                $cfg = [System.IO.File]::ReadAllText($cfgPath, [System.Text.Encoding]::UTF8)
                $changed = $false
                $regionWritten = $false
                foreach ($k in @('DownloadThrottleKbps', 'ThrottleDownloadsWhileStreaming')) {
                    if ($cfg -match "`"$k`"\s+`"([^`"]*)`"" -and $Matches[1] -ne '' -and $Matches[1] -ne '0') {
                        $cfg = [regex]::Replace($cfg, "(`"$k`"\s+)`"[^`"]*`"", '${1}"0"')
                        $changed = $true
                    }
                }
                if ($TargetCellID -eq 0) {
                    if ($cfg -match '"CellIDServerOverride"\s+"[^"]*"') {
                        $cfg = [regex]::Replace($cfg, '[\t ]*"CellIDServerOverride"\s+"[^"]*"(?:\r?\n)?', '')
                        $changed = $true; $regionWritten = $true
                        Write-Ok '已切换为自动选择下载区域'
                    }
                } else {
                    if ($cfg -match '"CellIDServerOverride"\s+"([^"]*)"') {
                        if ($Matches[1] -ne [string]$TargetCellID) {
                            $cfg = [regex]::Replace($cfg, '("CellIDServerOverride"\s+)"[^"]*"', "`${1}`"$TargetCellID`"")
                            $changed = $true
                        }
                        $regionWritten = $true
                    } elseif ($cfg -match '([\t ]*)("CurrentCellID"\s+"[^"]*")') {
                        $rxCell = [regex]'([\t ]*)("CurrentCellID"\s+"[^"]*")'
                        $cfg = $rxCell.Replace($cfg, {
                            param($m)
                            $m.Groups[1].Value + '"CellIDServerOverride"' + "`t`t`"$TargetCellID`"`r`n" + $m.Groups[1].Value + $m.Groups[2].Value
                        }, 1)
                        $changed = $true; $regionWritten = $true
                    }
                    if ($cfg -match '"CurrentCellID"\s+"([^"]*)"') {
                        if ($Matches[1] -ne [string]$TargetCellID) {
                            $cfg = [regex]::Replace($cfg, '("CurrentCellID"\s+)"[^"]*"', "`${1}`"$TargetCellID`"")
                            $changed = $true
                        }
                        $regionWritten = $true
                    }
                    if ($regionWritten) {
                        Write-Ok ("已设置下载区域: {0} -> {1}" -f $TargetCellID, (Get-CellIdName $TargetCellID))
                    } else {
                        Write-Info '当前 Steam 尚未初始化下载区域配置，首次登录后将自动生效。'
                    }
                }
                if ($changed) {
                    Clear-FileProtection $cfgPath
                    Write-Utf8NoBom $cfgPath $cfg
                    Write-Ok '已写入优化后的 config.vdf'
                } else {
                    Write-Ok 'config.vdf 限速与节点配置已处于最优状态，无需重写'
                }
            }
        } else {
            Write-Warn '未检测到 Steam 目录，跳过 config.vdf 修改'
        }

        # 步骤 4: 解除 Windows TCP/Psched/QoS 限速
        Write-Section '步骤 4/5: 解除 Windows TCP 栈与 QoS 带宽限制'
        $okAT  = Invoke-NetshTcpGlobal 'autotuninglevel=normal' $null
        $okRss = Invoke-NetshTcpGlobal 'rss=enabled' $null
        $okRsc = Invoke-NetshTcpGlobal 'rsc=enabled' $null
        if ($okAT -and $okRss -and $okRsc) {
            Write-Ok 'TCP Auto-Tuning = normal, RSS = enabled, RSC = enabled'
        }

        if (-not (Test-Path -LiteralPath $PschedRegKey)) { New-Item -Path $PschedRegKey -Force | Out-Null }
        Set-ItemProperty -LiteralPath $PschedRegKey -Name 'NonBestEffortLimit' -Type DWord -Value 0
        Write-Ok 'Psched 保留带宽限制已置为 0%'

        $steamQos = @(Get-ThrottleNetQosPolicies | Where-Object {
            $_.Policy.AppPathNameMatchCondition -match 'steam' -or $_.Policy.Name -match 'steam'
        })
        foreach ($item in $steamQos) {
            $q = $item.Policy
            try {
                $rmParams = @{ Name = $q.Name; Confirm = $false; ErrorAction = 'Stop' }
                if ($item.Store -eq 'ActiveStore') {
                    $rmParams['PolicyStore'] = 'ActiveStore'
                }
                Remove-NetQosPolicy @rmParams
                $qRec = [ordered]@{
                    Name                            = [string]$q.Name
                    ThrottleRateActionBitsPerSecond = $item.RateBps
                    PolicyStore                     = $item.Store
                }
                if (-not [string]::IsNullOrWhiteSpace([string]$q.AppPathNameMatchCondition)) {
                    $qRec['AppPathNameMatchCondition'] = [string]$q.AppPathNameMatchCondition
                }
                if ($null -ne $q.NetworkProfile -and "$($q.NetworkProfile)" -ne '') {
                    $qRec['NetworkProfile'] = [string]$q.NetworkProfile
                }
                if ($null -ne $q.DSCPAction -and [int]$q.DSCPAction -ge 0) {
                    $qRec['DSCPAction'] = [int]$q.DSCPAction
                }
                if ($null -ne $q.PriorityValue8021Action -and [int]$q.PriorityValue8021Action -ge 0) {
                    $qRec['PriorityValue8021Action'] = [int]$q.PriorityValue8021Action
                }
                if ($null -ne $q.MinBandwidthWeightAction -and [int]$q.MinBandwidthWeightAction -gt 0) {
                    $qRec['MinBandwidthWeightAction'] = [int]$q.MinBandwidthWeightAction
                }
                if ($null -ne $q.IPProtocolMatchCondition -and "$($q.IPProtocolMatchCondition)" -in @('TCP', 'UDP', 'Both')) {
                    $qRec['IPProtocolMatchCondition'] = [string]$q.IPProtocolMatchCondition
                }
                foreach ($strProp in @('IPDstPrefixMatchCondition', 'IPSrcPrefixMatchCondition', 'URIMatchCondition')) {
                    $sv = $q.$strProp
                    if (-not [string]::IsNullOrWhiteSpace([string]$sv)) { $qRec[$strProp] = [string]$sv }
                }
                if ($qRec.Contains('URIMatchCondition') -and $q.URIRecursiveMatchCondition -eq $true) {
                    $qRec['URIRecursiveMatchCondition'] = $true
                }
                if ($null -ne $q.IPPortMatchCondition -and [uint16]$q.IPPortMatchCondition -gt 0) {
                    $qRec['IPPortMatchCondition'] = [uint16]$q.IPPortMatchCondition
                } else {
                    foreach ($portProp in @(
                        'IPDstPortStartMatchCondition', 'IPDstPortEndMatchCondition',
                        'IPSrcPortStartMatchCondition', 'IPSrcPortEndMatchCondition'
                    )) {
                        $pv = $q.$portProp
                        if ($null -ne $pv -and [uint16]$pv -gt 0) { $qRec[$portProp] = [uint16]$pv }
                    }
                }
                if ($null -ne $q.NetDirectPortMatchCondition -and [uint16]$q.NetDirectPortMatchCondition -gt 0) {
                    $qRec['NetDirectPortMatchCondition'] = [uint16]$q.NetDirectPortMatchCondition
                }
                if ($null -ne $q.Precedence -and [uint32]$q.Precedence -gt 0) {
                    $qRec['Precedence'] = [uint32]$q.Precedence
                }
                $manifest.RemovedQosPolicies += $qRec
                Write-Ok "已移除 Steam QoS 限速策略 ($($item.Store)): $($q.Name)"
            } catch {
                Write-Warn ("无法移除 Steam QoS 策略 $($q.Name) (可能受组策略/GPO 管理): $($_.Exception.Message)")
            }
        }
    } finally {
        # 若此前只跑过 [3] 生成了最小代理快照，则把最初的代理原值合并进本次全量快照并升级 initial.txt
        $initFile = Join-Path $BackupRoot 'initial.txt'
        $existingInitDir = Resolve-BackupDirFromPointer $initFile
        $upgradeInitial = (-not $existingInitDir)
        if ($existingInitDir) {
            try {
                $oldM = [System.IO.File]::ReadAllText((Join-Path $existingInitDir 'manifest.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                $isProxyOnly = ($null -ne $oldM.PSObject.Properties['IsProxyOnlyBackup'] -and [bool]$oldM.IsProxyOnlyBackup)
                if ($isProxyOnly) {
                    $manifest.ProxyOverrideModified = $true
                    if ($null -ne $oldM.PSObject.Properties['ProxyOverrideExisted']) { $manifest.ProxyOverrideExisted = [bool]$oldM.ProxyOverrideExisted }
                    $manifest.ProxyOverride = $oldM.ProxyOverride
                    $manifest.ProxyEnable   = $oldM.ProxyEnable
                    $upgradeInitial = $true
                }
            } catch {}
        }
        Write-Utf8NoBom (Join-Path $backupDir 'manifest.json') ($manifest | ConvertTo-Json -Depth 4)
        # 仅保存相对时间戳名，确保移动或重命名整个脚本文件夹后依然能找到备份
        Write-Utf8NoBom (Join-Path $BackupRoot 'latest.txt') $ts
        if ($upgradeInitial) { Write-Utf8NoBom $initFile $ts }
    }

    # 步骤 5: 以普通用户权限重启 Steam
    Write-Section '步骤 5/5: 重启 Steam 使优化生效'
    if ($SteamDir -and (-not $NoRestartSteam)) {
        if (Start-SteamNormalUser $SteamDir) {
            Write-Ok 'Steam 已以普通用户权限重新启动，可直接开始下载测试满速。'
        }
    } elseif ($wasRunning) {
        Write-Info '已指定 -NoRestartSteam，请手动启动 Steam。'
    }
    Write-Info '建议返回主菜单运行 [2] 诊断验收修复情况；如需还原请运行 [4] 或 -Mode Rollback。'
}

# ============================================================
# 3. ProxyOverride 防覆盖守护模式
# ============================================================
function Resolve-BackupDirFromPointer([string]$PointerFile, [switch]$AllowFallbackScan) {
    if ([System.IO.File]::Exists($PointerFile)) {
        $raw = $null
        try { $raw = [System.IO.File]::ReadAllText($PointerFile, [System.Text.Encoding]::UTF8) } catch {}
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            $val = $raw.Trim()
            # 1) 兼容绝对路径（未移动文件夹），使用 .NET IO 避免 [1] 通配符陷阱
            if ([System.IO.Directory]::Exists($val) -and [System.IO.File]::Exists((Join-Path $val 'manifest.json'))) { return $val }
            # 2) 兼容相对时间戳名或移动文件夹后的绝对路径（取末级目录名拼接当前 BackupRoot）
            $leaf = Split-Path -Leaf $val
            if ($leaf) {
                $rel = Join-Path $BackupRoot $leaf
                if ([System.IO.Directory]::Exists($rel) -and [System.IO.File]::Exists((Join-Path $rel 'manifest.json'))) { return $rel }
            }
        }
    }
    # 3) 仅在显式开启兜底扫描时，扫描 backups 下最早包含有效未回滚 manifest.json 的备份目录
    if ($AllowFallbackScan -and [System.IO.Directory]::Exists($BackupRoot)) {
        $dirs = Get-ChildItem -LiteralPath $BackupRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name
        foreach ($d in $dirs) {
            $mp = Join-Path $d.FullName 'manifest.json'
            if (-not [System.IO.File]::Exists($mp)) { continue }
            try {
                $dm = [System.IO.File]::ReadAllText($mp, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                if ($null -ne $dm -and $null -ne $dm.PSObject.Properties['RolledBack'] -and [bool]$dm.RolledBack) { continue }
            } catch {}
            return $d.FullName
        }
    }
    return $null
}

function Sync-InitialProxySnapshotIfUnrecorded($InetProps) {
    # 解决“首次 [1] 时未开代理，后续开代理再执行 [1] 或 [3] 后，[4] 回滚遗漏还原 ProxyOverride”的状态机缺口
    if ($null -eq $InetProps) { return $false }
    $initDir = Resolve-BackupDirFromPointer (Join-Path $BackupRoot 'initial.txt')
    if (-not $initDir) { return $false }
    $manifestPath = Join-Path $initDir 'manifest.json'
    try {
        $m = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($null -eq $m) { return $false }
        $alreadyModified = ($null -ne $m.PSObject.Properties['ProxyOverrideModified'] -and [bool]$m.ProxyOverrideModified)
        if ($alreadyModified) { return $true }
        $existed = [bool]($null -ne $InetProps.PSObject.Properties['ProxyOverride'])
        $m | Add-Member -NotePropertyName 'ProxyOverrideModified' -NotePropertyValue $true -Force
        $m | Add-Member -NotePropertyName 'ProxyOverrideExisted'  -NotePropertyValue $existed -Force
        $m | Add-Member -NotePropertyName 'ProxyOverride'         -NotePropertyValue $InetProps.ProxyOverride -Force
        $m | Add-Member -NotePropertyName 'ProxyEnable'           -NotePropertyValue $InetProps.ProxyEnable -Force
        Write-Utf8NoBom $manifestPath ($m | ConvertTo-Json -Depth 4)
        return $true
    } catch {
        return $false
    }
}

function Ensure-ProxyInitialBackup($InetProps) {
    if ($null -eq $InetProps) { return }
    $initFile = Join-Path $BackupRoot 'initial.txt'
    $initDir = Resolve-BackupDirFromPointer $initFile
    if ($initDir) {
        [void](Sync-InitialProxySnapshotIfUnrecorded $InetProps)
        return
    }
    $ts = New-UniqueBackupTimestamp
    $backupDir = Join-Path $BackupRoot $ts
    [void][System.IO.Directory]::CreateDirectory($backupDir)
    $manifest = [ordered]@{
        Timestamp             = $ts
        IsProxyOnlyBackup     = $true
        SteamPath             = $null
        HostsBackedUp         = $false
        ConfigBackedUp        = $false
        ProxyOverrideModified = $true
        ProxyOverrideExisted  = [bool]($null -ne $InetProps.PSObject.Properties['ProxyOverride'])
        ProxyOverride         = $InetProps.ProxyOverride
        ProxyEnable           = $InetProps.ProxyEnable
    }
    Write-Utf8NoBom (Join-Path $backupDir 'manifest.json') ($manifest | ConvertTo-Json -Depth 4)
    Write-Utf8NoBom (Join-Path $BackupRoot 'latest.txt') $ts
    Write-Utf8NoBom $initFile $ts
    Write-Info "已自动创建初始代理备份 ($ts)，随时可按 [4] 无损还原。"
}

function Invoke-WatchProxy([string]$SteamDir = '') {
    Write-Section "ProxyOverride 防覆盖守护模式 (每 ${WatchIntervalSec} 秒巡检)"
    Write-Info '作用：如果你同时开着梯子/VPN，且每次开关或切换节点后 Steam 下载又变慢，开启本项可自动补回 Steam 下载绕过规则。'
    Write-Warn '提示：开启后窗口会保持运行，按 Q 键或 Ctrl+C 可随时停止；如不清楚此项内容，请勿执行。'
    if ($Mode -eq 'Menu') {
        $confirm = Read-SafeInput '确认启动代理绕过守护吗？输入 Y 确认，直接回车取消返回菜单'
        if ($confirm -notin @('Y', 'y')) {
            Write-Info '已取消，返回主菜单。'
            return
        }
    }
    Write-Ok "守护已启动（每 ${WatchIntervalSec} 秒巡检一次）。按 Q 键可随时优雅停止并返回主菜单..."

    $rewriteTimes = New-Object System.Collections.Generic.List[datetime]
    $running = $true
    while ($running) {
        try {
            $inet = Get-ItemProperty -LiteralPath $InetRegKey -ErrorAction SilentlyContinue
            if ($null -ne $inet -and $inet.ProxyEnable -eq 1 -and -not [string]::IsNullOrWhiteSpace([string]$inet.ProxyServer)) {
                $redirHosts = Get-SteamLogRedirectHosts $SteamDir
                $res = Get-MergedProxyOverride $inet.ProxyOverride $redirHosts
                if ($res.Added.Count -gt 0) {
                    $now = Get-Date
                    # 防抢写熔断：清理 60 秒前的计数，若 60 秒内连续冲突 >= 5 次则自动停机避免干扰其他软件
                    for ($i = $rewriteTimes.Count - 1; $i -ge 0; $i--) {
                        if (($now - $rewriteTimes[$i]).TotalSeconds -gt 60) { $rewriteTimes.RemoveAt($i) }
                    }
                    if ($rewriteTimes.Count -ge 5) {
                        Write-Warn '检测到代理软件在持续强锁并覆写 ProxyOverride (60 秒内已连续冲突 5 次)。'
                        Write-Warn '为避免频繁刷新代理影响浏览器及其他联网软件，守护已自动熔断停止。'
                        Write-Info '建议改在代理软件内置分流规则中将 Steam CDN 域名设为直连 (DIRECT)。'
                        return
                    }
                    Ensure-ProxyInitialBackup $inet
                    if ($res.ExceedsWinInet) {
                        Write-Warn "ProxyOverride 合并长度达 $($res.Merged.Length) 字符 (>2000)，可能触发 WinINet 截断。"
                    }
                    Set-ItemProperty -LiteralPath $InetRegKey -Name 'ProxyOverride' -Value $res.Merged
                    Notify-WinInetProxyChanged
                    [void]$rewriteTimes.Add($now)
                    Write-Ok ("[{0}] 检测到代理覆写，已补回 {1} 条 Steam CDN 绕过规则。" -f $now.ToString('HH:mm:ss'), $res.Added.Count)
                }
            }
        } catch {
            Write-Warn "巡检异常: $($_.Exception.Message)"
        }

        # 分段短休眠以便按 Q / Esc 立即优雅退出返回主菜单
        $until = (Get-Date).AddSeconds($WatchIntervalSec)
        while ((Get-Date) -lt $until) {
            try {
                if (-not [Console]::IsInputRedirected -and [Console]::KeyAvailable) {
                    $k = [Console]::ReadKey($true)
                    if ($k.Key -eq [ConsoleKey]::Q -or $k.Key -eq [ConsoleKey]::Escape) {
                        Write-Info '已收到停止指令，退出代理绕过守护。'
                        $running = $false
                        break
                    }
                }
            } catch {}
            Start-Sleep -Milliseconds 200
        }
    }
}

# ============================================================
# 4. 一键无损回滚模式
# ============================================================
function Invoke-Rollback {
    if (-not (Test-IsAdmin)) {
        Write-Err 'Rollback 模式需要管理员权限。'
        if ($Mode -ne 'Menu') { exit 1 }
        return
    }
    $backupDir = Resolve-BackupDirFromPointer (Join-Path $BackupRoot 'initial.txt')
    if (-not $backupDir) { $backupDir = Resolve-BackupDirFromPointer (Join-Path $BackupRoot 'latest.txt') }
    if (-not $backupDir) { $backupDir = Resolve-BackupDirFromPointer (Join-Path $BackupRoot 'initial.txt') -AllowFallbackScan }
    if (-not $backupDir) {
        $hasRolledBackHistory = $false
        if ([System.IO.Directory]::Exists($BackupRoot)) {
            $hasRolledBackHistory = @(Get-ChildItem -LiteralPath $BackupRoot -Directory -ErrorAction SilentlyContinue |
                Where-Object { [System.IO.File]::Exists((Join-Path $_.FullName 'manifest.json')) }).Count -gt 0
        }
        if ($hasRolledBackHistory) {
            Write-Ok '当前已处于回滚后的原始状态（无待还原的解锁修改），无需重复回滚。'
            return
        }
        Write-Err '未找到任何有效备份记录，尚未执行过解锁修改或 backups 目录缺失。'
        if ($Mode -ne 'Menu') { exit 1 }
        return
    }
    $manifestPath = Join-Path $backupDir 'manifest.json'
    try {
        $m = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($null -eq $m) { throw 'manifest.json 内容为空' }
    } catch {
        Write-Err ("备份清单已损坏，无法自动解析 ({0}): {1}" -f $manifestPath, $_.Exception.Message)
        Write-Info "你仍可在 $backupDir 目录中找到原始 hosts.bak / config.vdf.bak 手动覆盖恢复。"
        if ($Mode -ne 'Menu') { exit 1 }
        return
    }
    Write-Section "准备无损回滚至原始备份: $($m.Timestamp)"

    $willRestoreProxy  = if ($null -ne $m.PSObject.Properties['ProxyOverrideModified']) { [bool]$m.ProxyOverrideModified } else { $true }
    $willRestoreTcp    = ($null -ne $m.PSObject.Properties['TcpOldAutoTune'] -and $m.TcpOldAutoTune) -or
                         ($null -ne $m.PSObject.Properties['TcpOldRss'] -and $m.TcpOldRss) -or
                         ($null -ne $m.PSObject.Properties['TcpOldRsc'] -and $m.TcpOldRsc)
    $willRestorePsched = ($null -ne $m.PSObject.Properties['PschedKeyExisted'])
    $willRestoreQos    = ($null -ne $m.PSObject.Properties['RemovedQosPolicies'] -and @($m.RemovedQosPolicies).Count -gt 0)

    if ($Mode -eq 'Menu') {
        $items = @()
        if ($m.HostsBackedUp)     { $items += 'hosts 文件 (含原文件属性)' }
        if ($m.ConfigBackedUp)    { $items += 'Steam config.vdf (会先安全退出 Steam)' }
        if ($willRestoreProxy)    { $items += '系统代理 ProxyOverride 绕过列表' }
        if ($willRestoreTcp)      { $items += 'Windows TCP 参数 (Auto-Tuning / RSS / RSC)' }
        if ($willRestorePsched)   { $items += 'Psched 保留带宽策略' }
        if ($willRestoreQos)      { $items += '已移除的 Steam QoS 策略' }
        Write-Info ("备份目录: $backupDir")
        Write-Info ("将还原项: " + ($items -join '、'))
        $confirm = Read-SafeInput '确认无损回滚到该初始备份吗？输入 Y 确认，直接回车取消返回菜单'
        if ($confirm -notin @('Y', 'y')) {
            Write-Info '已取消回滚，返回主菜单。'
            return
        }
    }

    $rollbackWarnings = 0

    if ($m.HostsBackedUp) {
        $hostsBak = Join-Path $backupDir 'hosts.bak'
        if ([System.IO.File]::Exists($hostsBak)) {
            Clear-FileProtection $HostsFile
            [System.IO.File]::Copy($hostsBak, $HostsFile, $true)
            if ($null -ne $m.PSObject.Properties['HostsRawAttributes'] -and $null -ne $m.HostsRawAttributes) {
                try { [System.IO.File]::SetAttributes($HostsFile, [System.IO.FileAttributes]([int]$m.HostsRawAttributes)) } catch {}
            } elseif ($null -ne $m.PSObject.Properties['HostsWasReadOnly'] -and $m.HostsWasReadOnly) {
                try { [System.IO.File]::SetAttributes($HostsFile, ([System.IO.File]::GetAttributes($HostsFile) -bor [System.IO.FileAttributes]::ReadOnly)) } catch {}
            }
            Invoke-FlushDns
            Write-Ok '已恢复原 hosts 文件并刷新 DNS 缓存'
        } else {
            Write-Warn "未找到 $hostsBak (可能被误删)，已跳过 hosts 恢复"
            $rollbackWarnings++
        }
    }

    if ($willRestoreProxy) {
        $existedPropMissingAndNull = ($null -eq $m.PSObject.Properties['ProxyOverrideExisted'] -and $null -eq $m.ProxyOverride)
        $explicitlyNotExisted      = ($null -ne $m.PSObject.Properties['ProxyOverrideExisted'] -and (-not $m.ProxyOverrideExisted))
        if ($explicitlyNotExisted -or $existedPropMissingAndNull) {
            Remove-ItemProperty -LiteralPath $InetRegKey -Name 'ProxyOverride' -ErrorAction SilentlyContinue
            Notify-WinInetProxyChanged
            Write-Ok '已删除原本不存在的 ProxyOverride 项'
        } elseif ($null -ne $m.ProxyOverride) {
            Set-ItemProperty -LiteralPath $InetRegKey -Name 'ProxyOverride' -Value $m.ProxyOverride
            Notify-WinInetProxyChanged
            Write-Ok '已恢复原 ProxyOverride 绕过列表'
        }
    }

    if ($null -ne $m.PSObject.Properties['TcpOldAutoTune'] -and $m.TcpOldAutoTune) {
        if (-not (Invoke-NetshTcpGlobal "autotuninglevel=$($m.TcpOldAutoTune)" "已还原 TCP autotuninglevel = $($m.TcpOldAutoTune)")) { $rollbackWarnings++ }
    }
    if ($null -ne $m.PSObject.Properties['TcpOldRss'] -and $m.TcpOldRss) {
        if (-not (Invoke-NetshTcpGlobal "rss=$($m.TcpOldRss)" "已还原 TCP rss = $($m.TcpOldRss)")) { $rollbackWarnings++ }
    }
    if ($null -ne $m.PSObject.Properties['TcpOldRsc'] -and $m.TcpOldRsc) {
        if (-not (Invoke-NetshTcpGlobal "rsc=$($m.TcpOldRsc)" "已还原 TCP rsc = $($m.TcpOldRsc)")) { $rollbackWarnings++ }
    }

    if ($willRestoreQos) {
        foreach ($q in @($m.RemovedQosPolicies)) {
            $rateVal = if ($null -ne $q.PSObject.Properties['ThrottleRateActionBitsPerSecond'] -and $null -ne $q.ThrottleRateActionBitsPerSecond) {
                [uint64]$q.ThrottleRateActionBitsPerSecond
            } elseif ($null -ne $q.PSObject.Properties['ThrottleRateAction'] -and $null -ne $q.ThrottleRateAction) {
                [uint64]$q.ThrottleRateAction
            } else {
                [uint64]0
            }
            $qp = @{ Name = [string]$q.Name; ThrottleRateActionBitsPerSecond = $rateVal }
            foreach ($propName in @(
                'AppPathNameMatchCondition', 'NetworkProfile', 'PolicyStore',
                'DSCPAction', 'PriorityValue8021Action', 'MinBandwidthWeightAction',
                'IPProtocolMatchCondition',
                'IPDstPrefixMatchCondition', 'IPSrcPrefixMatchCondition',
                'IPPortMatchCondition', 'NetDirectPortMatchCondition',
                'IPDstPortStartMatchCondition', 'IPDstPortEndMatchCondition',
                'IPSrcPortStartMatchCondition', 'IPSrcPortEndMatchCondition',
                'URIMatchCondition', 'URIRecursiveMatchCondition', 'Precedence'
            )) {
                if ($null -eq $q.PSObject.Properties[$propName] -or $null -eq $q.$propName -or "$($q.$propName)" -eq '') { continue }
                if ($propName -eq 'PolicyStore' -and "$($q.$propName)" -ne 'ActiveStore') { continue }
                if ($propName -eq 'IPProtocolMatchCondition' -and "$($q.$propName)" -notin @('TCP', 'UDP', 'Both')) { continue }
                if ($propName -in @('DSCPAction', 'PriorityValue8021Action') -and [int]$q.$propName -lt 0) { continue }
                $qp[$propName] = $q.$propName
            }
            try {
                New-NetQosPolicy @qp -ErrorAction Stop | Out-Null
                Write-Ok "已重建原 QoS 策略: $($q.Name)"
            } catch {
                Write-Warn ("重建 QoS 策略 $($q.Name) 失败: $($_.Exception.Message)")
                $rollbackWarnings++
            }
        }
    }

    if ($willRestorePsched) {
        if (-not $m.PschedKeyExisted) {
            if (Test-Path -LiteralPath $PschedRegKey) { Remove-Item -LiteralPath $PschedRegKey -Recurse -Force -ErrorAction SilentlyContinue }
            Write-Ok '已移除新增的 Psched 策略项'
        } elseif ($null -eq $m.PschedOldValue) {
            Remove-ItemProperty -LiteralPath $PschedRegKey -Name 'NonBestEffortLimit' -ErrorAction SilentlyContinue
            Write-Ok '已还原 Psched\NonBestEffortLimit 为默认未配置状态'
        } else {
            Set-ItemProperty -LiteralPath $PschedRegKey -Name 'NonBestEffortLimit' -Type DWord -Value ([int]$m.PschedOldValue)
            Write-Ok "已还原 Psched\NonBestEffortLimit = $($m.PschedOldValue)"
        }
    }

    if ($m.ConfigBackedUp -and $m.SteamPath) {
        $cfgBak = Join-Path $backupDir 'config.vdf.bak'
        $cfgDst = Join-Path $m.SteamPath 'config\config.vdf'
        $cfgDir = Split-Path -Parent $cfgDst
        if ([System.IO.File]::Exists($cfgBak) -and [System.IO.Directory]::Exists($cfgDir)) {
            $wasRunning = Stop-SteamGracefully $m.SteamPath
            Clear-FileProtection $cfgDst
            [System.IO.File]::Copy($cfgBak, $cfgDst, $true)
            Write-Ok '已恢复原 Steam config.vdf'
            if ($wasRunning -and (-not $NoRestartSteam)) {
                if (Start-SteamNormalUser $m.SteamPath) { Write-Ok '已以普通用户权限重新启动 Steam' }
            } elseif ($wasRunning) {
                Write-Info '已指定 -NoRestartSteam，请手动启动 Steam。'
            }
        } else {
            Write-Warn "未找到 $cfgBak 或目标目录 $cfgDir 不存在，已跳过 config.vdf 恢复"
            $rollbackWarnings++
        }
    }
    if ($rollbackWarnings -eq 0) {
        # 标记本轮历史备份均已回滚并清理活动指针，避免重复回滚误命中间快照或未来 [1] -> [4] 误还原陈旧快照
        try {
            $rolledAt = Get-Date -Format 'yyyyMMdd_HHmmss'
            if ([System.IO.Directory]::Exists($BackupRoot)) {
                foreach ($bd in @(Get-ChildItem -LiteralPath $BackupRoot -Directory -ErrorAction SilentlyContinue)) {
                    $mp = Join-Path $bd.FullName 'manifest.json'
                    if (-not [System.IO.File]::Exists($mp)) { continue }
                    try {
                        $dm = [System.IO.File]::ReadAllText($mp, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                        if ($null -eq $dm) { continue }
                        if ($null -ne $dm.PSObject.Properties['RolledBack'] -and [bool]$dm.RolledBack) { continue }
                        $dm | Add-Member -NotePropertyName 'RolledBack'   -NotePropertyValue $true -Force
                        $dm | Add-Member -NotePropertyName 'RolledBackAt' -NotePropertyValue $rolledAt -Force
                        Write-Utf8NoBom $mp ($dm | ConvertTo-Json -Depth 4)
                    } catch {}
                }
            }
            foreach ($ptr in @('initial.txt', 'latest.txt')) {
                $pf = Join-Path $BackupRoot $ptr
                if ([System.IO.File]::Exists($pf)) { Remove-Item -LiteralPath $pf -Force -ErrorAction SilentlyContinue }
            }
        } catch {}
        Write-Ok '全部配置已 100% 回滚至初始状态。'
    } else {
        Write-Warn "回滚已完成，但存在 $rollbackWarnings 项警告，请查看上方 [WARN] 详情。"
    }
}

# ============================================================
# 5. 说明与交互菜单
# ============================================================
function Show-SpeedBottleneckGuide {
    Write-Host '[常见导致 Steam 下载限速的原因]' -ForegroundColor Yellow
    @(
        '  1. [可自动修复] hosts 残留失效 Steam CDN 劫持记录 (旧加速器/改流工具留下的 127.0.0.x 黑洞，导致 0 B/s)',
        '  2. [可自动修复] VPN/系统代理接管了 Steam 下载流量 (常精准锁 2.5 MB/s；若开 TUN 模式需切回系统代理或直连分流)',
        '  3. [可自动修复] Steam 下载区域锁定在海外慢速节点 (如东京/欧美，本工具会自动测速并切换至最快节点)',
        '  4. [可自动修复] Steam 客户端内误开下载限速 (DownloadThrottleKbps / 流式传输限速)',
        '  5. [可自动修复] Windows TCP 自动调谐被禁用 / RSS / RSC / Psched / NetQosPolicy 限速',
        '  6. [诊断自动提醒] 第三方网卡限流服务 (Killer / cFosSpeed / GameFirst / SmartByte)，需在对应面板关闭',
        '  7. [物理/硬件边界] 机械硬盘解压锯齿掉速、弱 Wi-Fi 协商速率低、路由器/校园网/宽带套餐硬上限'
    ) | ForEach-Object { Write-Host $_ -ForegroundColor Gray }
}

function Invoke-InteractiveMenu([string]$SteamDir) {
    while ($true) {
        Clear-Host
        $perm = if (Test-IsAdmin) { '管理员权限 (已提权)' } else { '普通权限 (仅可诊断/守护)' }
        Write-Host '====================================================================' -ForegroundColor DarkCyan
        Write-Host "  Steam Speed Unlocker v$ScriptVersion - Steam 下载限速诊断与满带宽恢复工具" -ForegroundColor Cyan
        Write-Host "  当前权限: $perm" -ForegroundColor Gray
        Write-Host '====================================================================' -ForegroundColor DarkCyan
        Write-Host ''
        Show-SpeedBottleneckGuide
        Write-Host ''
        Write-Host ('-' * 68) -ForegroundColor DarkGray
        Write-Host '  [1] 一键解除限速并自动匹配最快节点 (推荐)' -ForegroundColor Green
        Write-Host '  [2] 全链路诊断 (只读，不修改文件；运行完 1 后建议运行此项验收修复情况)' -ForegroundColor Cyan
        Write-Host '  [3] 启动代理绕过守护 (防 VPN 重连覆写规则；如不清楚此项内容请勿执行)' -ForegroundColor Yellow
        Write-Host '  [4] 一键无损回滚恢复到最初状态' -ForegroundColor Magenta
        Write-Host '  [0] 退出' -ForegroundColor Gray
        Write-Host ''
        $choice = Read-SafeInput '请输入选项编号 [0-4]'
        if ($null -eq $choice) { return }
        try {
            switch ($choice) {
                '1' { Invoke-Unlock $SteamDir -1; [void](Read-SafeInput "`n按回车返回主菜单") }
                '2' { Invoke-Diagnose $SteamDir;  [void](Read-SafeInput "`n按回车返回主菜单") }
                '3' { Invoke-WatchProxy $SteamDir; [void](Read-SafeInput "`n按回车返回主菜单") }
                '4' { Invoke-Rollback;            [void](Read-SafeInput "`n按回车返回主菜单") }
                '0' { return }
                default { Write-Warn '无效选项，请重新输入。'; Start-Sleep -Seconds 1 }
            }
        } catch {
            Write-Err ("执行过程中发生异常: {0}" -f $_.Exception.Message)
            if ($choice -in @('1', '4')) {
                Write-Info '可能因安全软件锁定 hosts、磁盘只读或权限不足引起；已安全拦截，按回车返回主菜单。'
            } else {
                Write-Info '已安全拦截异常，按回车返回主菜单。'
            }
            [void](Read-SafeInput "`n按回车返回主菜单")
        }
    }
}

# ============================================================
# 主入口
# ============================================================
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$resolvedSteam = Resolve-SteamInstallPath
switch ($Mode) {
    'Menu'       { Invoke-InteractiveMenu $resolvedSteam }
    'Diagnose'   { Invoke-Diagnose $resolvedSteam }
    'Unlock'     { Invoke-Unlock $resolvedSteam $CellID }
    'WatchProxy' { Invoke-WatchProxy $resolvedSteam }
    'Rollback'   { Invoke-Rollback }
}

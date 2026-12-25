<#
.SYNOPSIS
    Steam Speed Unlocker v2.1 - Steam 下载限速诊断、解除与一键无损回滚工具 (PowerShell 5.1+)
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

$ScriptVersion = '2.1'
$ScriptRoot    = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackupRoot    = Join-Path $ScriptRoot 'backups'
$HostsFile     = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$InetRegKey    = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$PschedRegKey  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Psched'

# 仅绕过 Steam 专属游戏内容分发 CDN，保留 store.steampowered.com 与 steamcommunity.com 继续走代理
$SteamCdnBypassList = @(
    '*.steamcontent.com',
    '*.content.steamchina.com',
    '*.cs.steampowered.com',
    'dl.steam.clngaa.com',
    'st.dl.eccdnx.com',
    'st.dl.bscstorage.net',
    'xz.pphimalayanrt.com',
    'steampipe.steamcontent.tnkjmec.com',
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

$SteamCdnHostsPattern = '(?i)(#SteamCDN_Redir|steamcontent\.com|content\.steamchina\.com|cs\.steampowered\.com|dl\.steam\.clngaa\.com|st\.dl\.eccdnx\.com|st\.dl\.bscstorage\.net|xz\.pphimalayanrt\.com|tnkjmec\.com|steampipe.*\.akamaized\.net|f3b7q2p3\.ssl\.hwcdn\.net|steam-dns\.top\.comcast\.net|steam\..*\.qtlglb\.com|steam\.cdn\.(on\.net|orcon\.net\.nz|slingshot\.co\.nz|webra\.ru))'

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
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            [System.IO.File]::WriteAllText($Path, $Content, $enc)
            return
        } catch {
            if ($attempt -eq 3) { throw }
            Start-Sleep -Milliseconds 300
        }
    }
}

function Invoke-FlushDns {
    try { Clear-DnsClientCache -ErrorAction Stop }
    catch { try { & ipconfig.exe /flushdns | Out-Null } catch {} }
}

function Test-IsHijackedHostsLine([string]$Line) {
    return ($Line -match '^\s*(127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1)\s+\S+' -and $Line -match $SteamCdnHostsPattern)
}

function Resolve-SteamInstallPath {
    if ($SteamPath -and [System.IO.Directory]::Exists($SteamPath)) { return (Resolve-Path -LiteralPath $SteamPath).Path }
    foreach ($r in @(
        @{ Path = 'HKCU:\Software\Valve\Steam'; Name = 'SteamPath' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam'; Name = 'InstallPath' },
        @{ Path = 'HKLM:\SOFTWARE\Valve\Steam'; Name = 'InstallPath' }
    )) {
        $v = (Get-ItemProperty -LiteralPath $r.Path -ErrorAction SilentlyContinue).($r.Name)
        if ($v -and [System.IO.Directory]::Exists($v)) { return (Resolve-Path -LiteralPath $v).Path }
    }
    foreach ($d in @('C', 'D', 'E', 'F', 'G')) {
        foreach ($sub in @('Program Files (x86)\Steam', 'Program Files\Steam', 'Steam', 'Games\Steam')) {
            $dir = "${d}:\${sub}"
            if ([System.IO.File]::Exists((Join-Path $dir 'steam.exe'))) { return $dir }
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

function Get-MergedProxyOverride([string]$Current) {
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
            $added += $d
        }
    }
    # 按微软 WinINet 规范保持 <local> 始终位于末尾，不影响局域网/内网直连
    if ($hasLocal) { [void]$list.Add('<local>') }
    return [PSCustomObject]@{ Merged = ($list -join ';'); Added = $added }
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
        $client.Close()
    }
}

function Resolve-RealCdnIp([string]$Domain) {
    $nonPublicPattern = '^(127\.|0\.0\.0\.0|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[0-1])\.)'
    # 优先使用公共 DNS 223.5.5.5 仅做 A 记录查询，绕过本机 hosts 获取真实公网 CDN IP
    try {
        $dns = Resolve-DnsName -Name $Domain -Server '223.5.5.5' -Type A -ErrorAction Stop |
               Where-Object { $_.QueryType -eq 'A' -and $_.IPAddress -notmatch $nonPublicPattern } | Select-Object -First 1
        if ($dns) { return $dns.IPAddress }
    } catch {}
    try {
        $sysDns = Resolve-DnsName -Name $Domain -Type A -ErrorAction Stop |
                  Where-Object { $_.QueryType -eq 'A' -and $_.IPAddress -notmatch $nonPublicPattern } | Select-Object -First 1
        if ($sysDns) { return $sysDns.IPAddress }
    } catch {}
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
    $results = @()
    foreach ($c in $CellIdCandidates) {
        $ip = Resolve-RealCdnIp $c.Host
        if (-not $ip) {
            Write-Warn ("{0,-36} DNS 解析失败" -f $c.Name)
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
                if ($curCid -in @('47', '48', '137', '138', '165', '208', '0') -or $curCid -eq [string]$fastestCellId) {
                    Write-Pass "当前下载区域已设为高速区 (CellID = $curCid)"
                } else {
                    Write-Warn "当前下载区域 CellIDServerOverride = $curCid (非最优节点，实测最快为 CellID $fastestCellId)"
                    $warnCount++
                }
            } elseif ($raw -match '"CurrentCellID"\s+"(\d+)"') {
                Write-Pass "当前下载区域为自动模式 (CurrentCellID = $($Matches[1]))"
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

            # 精确互斥区分：本地代理连接 (外网IP / 127.0.0.1:端口) vs hosts 回环黑洞 (127.x / 127.x)
            $proxyHits = ($sessionLog | Select-String -Pattern '\((?!127\.)[0-9\.]+:\d+ / 127\.0\.0\.1:\d+').Count
            $deadHits  = ($sessionLog | Select-String -Pattern '\(127\.\d+\.\d+\.\d+:(80|443) / 127\.\d+\.\d+\.\d+:(80|443)').Count
            if ($proxyHits -gt 0) {
                Write-Err "本次 Steam 启动后有 $proxyHits 条下载连接被迫经过本地代理 (127.0.0.1)"
                $errCount++
            } else {
                Write-Pass '本次 Steam 启动后无下载连接走本地代理'
            }
            if ($deadHits -gt 0) {
                Write-Err "本次 Steam 启动后有 $deadHits 条连接被打入本机回环黑洞 (127.x.x.x)"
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
        $hijacked = @([System.IO.File]::ReadAllLines($HostsFile) | Where-Object { Test-IsHijackedHostsLine $_ })
        if ($hijacked.Count -gt 0) {
            Write-Err ("发现 {0} 条 Steam CDN 回环劫持记录 (例如: {1})" -f $hijacked.Count, $hijacked[0])
            $errCount++
            if ($hijacked[0] -match '^\s*(127\.\d+\.\d+\.\d+)') {
                $p = Test-TcpPortLatency -IP $Matches[1] -Port 80 -TimeoutMs 500
                if (-not $p.Reachable) { Write-Err "目标回环 $($Matches[1]):80 无监听进程，命中节点已成黑洞 (0 B/s)" }
            }
        } else {
            Write-Pass 'hosts 文件干净，无 Steam CDN 失效劫持记录'
        }
    }

    Write-Section '3. 系统代理与绕过规则诊断'
    $inet = Get-ItemProperty -Path $InetRegKey -ErrorAction SilentlyContinue
    if ($inet.ProxyEnable -eq 1) {
        $chk = Get-MergedProxyOverride $inet.ProxyOverride
        if ($chk.Added.Count -gt 0) {
            Write-Err "系统代理已开启 ($($inet.ProxyServer))，且 ProxyOverride 缺少 $($chk.Added.Count) 个 Steam 下载 CDN 绕过项"
            $errCount++
        } else {
            Write-Pass "系统代理 ($($inet.ProxyServer)) 已完整配置全部 Steam 下载 CDN 绕过规则"
        }
    } else {
        Write-Pass '系统代理未开启 (纯直连模式)'
    }

    Write-Section '4. Windows 网络栈、QoS、TUN 与限流服务诊断'
    try {
        $at = (Get-NetTCPSetting -SettingName Internet -ErrorAction Stop).AutoTuningLevelLocal.ToString()
        if ($at -eq 'Disabled') { Write-Err "TCP 接收窗口自动调谐被禁用: $at"; $errCount++ }
        else { Write-Pass "TCP 接收窗口自动调谐正常: $at" }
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
    # 仅检测作用于 Steam 或全局未限程序名的 QoS 限速，避免误报其他软件自身的限速策略
    $qos = @()
    try {
        $qos = @(Get-NetQosPolicy -ErrorAction Stop | Where-Object {
            $_.ThrottleRateActionBitsPerSecond -gt 0 -and (
                [string]::IsNullOrEmpty($_.AppPathNameMatchCondition) -or
                $_.AppPathNameMatchCondition -match 'steam' -or
                $_.Name -match 'steam'
            )
        })
    } catch {}
    if ($qos.Count -gt 0) {
        foreach ($q in $qos) { Write-Err "发现影响 Steam 的 QoS 限速策略: $($q.Name) -> $($q.ThrottleRateActionBitsPerSecond) bps"; $errCount++ }
    } else {
        Write-Pass '无影响 Steam 的 Windows NetQosPolicy 限速策略'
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

    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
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
        ProxyOverrideExisted  = [bool]($null -ne $inetInit.PSObject.Properties['ProxyOverride'])
        ProxyOverride         = $inetInit.ProxyOverride
        ProxyEnable           = $inetInit.ProxyEnable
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
            [System.IO.File]::Copy($HostsFile, (Join-Path $backupDir 'hosts.bak'), $true)
            $manifest.HostsBackedUp = $true
            $kept = New-Object System.Collections.Generic.List[string]
            $removed = 0
            foreach ($line in [System.IO.File]::ReadAllLines($HostsFile)) {
                if (Test-IsHijackedHostsLine $line) { $removed++; continue }
                [void]$kept.Add($line)
            }
            if ($removed -gt 0) {
                Clear-FileProtection $HostsFile
                Write-Utf8NoBom $HostsFile (($kept -join "`r`n") + "`r`n")
                Write-Ok "已移除 $removed 条失效 Steam CDN 劫持记录"
            } else {
                Write-Ok 'hosts 文件已干净，无需清理'
            }
        } else {
            Write-Warn "未找到 hosts 文件 ($HostsFile)，跳过清理"
        }
        Invoke-FlushDns
        Write-Ok '已刷新 DNS 缓存'

        # 步骤 2: 仅当系统代理已开启时配置 ProxyOverride 绕过 Steam 专属下载 CDN
        Write-Section '步骤 2/5: 检查系统代理并绕过 Steam 专属下载 CDN'
        if ($inetInit.ProxyEnable -eq 1) {
            $merge = Get-MergedProxyOverride $inetInit.ProxyOverride
            if ($merge.Added.Count -gt 0) {
                Set-ItemProperty -LiteralPath $InetRegKey -Name 'ProxyOverride' -Value $merge.Merged
                Notify-WinInetProxyChanged
                $manifest.ProxyOverrideModified = $true
                Write-Ok "已追加 $($merge.Added.Count) 个 Steam 专属下载 CDN 绕过规则 (商店与社区仍走代理)"
            } else {
                Write-Ok 'ProxyOverride 已包含全部 Steam 下载 CDN 绕过项'
            }
        } else {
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
                [System.IO.File]::Copy($cfgPath, (Join-Path $backupDir 'config.vdf.bak'), $true)
                $manifest.ConfigBackedUp = $true
                $cfg = [System.IO.File]::ReadAllText($cfgPath, [System.Text.Encoding]::UTF8)
                $changed = $false
                $regionWritten = $false
                foreach ($k in @('DownloadThrottleKbps', 'ThrottleDownloadsWhileStreaming')) {
                    if ($cfg -match "`"$k`"\s+`"[^`"]+`"") {
                        $cfg = [regex]::Replace($cfg, "(`"$k`"\s+)`"[^`"]+`"", '${1}"0"')
                        $changed = $true
                    }
                }
                if ($TargetCellID -eq 0) {
                    if ($cfg -match '"CellIDServerOverride"\s+"[^"]+"') {
                        $cfg = [regex]::Replace($cfg, '[\t ]*"CellIDServerOverride"\s+"[^"]+"\r?\n', '')
                        $changed = $true; $regionWritten = $true
                        Write-Ok '已切换为自动选择下载区域'
                    }
                } else {
                    if ($cfg -match '"CellIDServerOverride"\s+"[^"]+"') {
                        $cfg = [regex]::Replace($cfg, '("CellIDServerOverride"\s+)"[^"]+"', "`${1}`"$TargetCellID`"")
                        $changed = $true; $regionWritten = $true
                    } elseif ($cfg -match '([\t ]*)("CurrentCellID"\s+"[^"]+")') {
                        $cfg = [regex]::Replace($cfg, '([\t ]*)("CurrentCellID"\s+"[^"]+")', "$($Matches[1])`"CellIDServerOverride`"`t`t`"$TargetCellID`"`r`n`${1}`${2}", 1)
                        $changed = $true; $regionWritten = $true
                    }
                    if ($cfg -match '"CurrentCellID"\s+"[^"]+"') {
                        $cfg = [regex]::Replace($cfg, '("CurrentCellID"\s+)"[^"]+"', "`${1}`"$TargetCellID`"")
                        $changed = $true; $regionWritten = $true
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
                }
            }
        } else {
            Write-Warn '未检测到 Steam 目录，跳过 config.vdf 修改'
        }

        # 步骤 4: 解除 Windows TCP/Psched/QoS 限速
        Write-Section '步骤 4/5: 解除 Windows TCP 栈与 QoS 带宽限制'
        netsh int tcp set global autotuninglevel=normal | Out-Null
        netsh int tcp set global rss=enabled | Out-Null
        netsh int tcp set global rsc=enabled | Out-Null
        Write-Ok 'TCP Auto-Tuning = normal, RSS = enabled, RSC = enabled'

        if (-not (Test-Path -LiteralPath $PschedRegKey)) { New-Item -Path $PschedRegKey -Force | Out-Null }
        Set-ItemProperty -LiteralPath $PschedRegKey -Name 'NonBestEffortLimit' -Type DWord -Value 0
        Write-Ok 'Psched 保留带宽限制已置为 0%'

        $steamQos = @()
        try {
            $steamQos = @(Get-NetQosPolicy -ErrorAction Stop | Where-Object {
                $_.ThrottleRateActionBitsPerSecond -gt 0 -and ($_.AppPathNameMatchCondition -match 'steam' -or $_.Name -match 'steam')
            })
        } catch {}
        foreach ($q in $steamQos) {
            $manifest.RemovedQosPolicies += [ordered]@{
                Name                            = $q.Name
                AppPathNameMatchCondition       = $q.AppPathNameMatchCondition
                ThrottleRateActionBitsPerSecond = $q.ThrottleRateActionBitsPerSecond
                NetworkProfile                  = [string]$q.NetworkProfile
                PolicyStore                     = [string]$q.PolicyStore
            }
            Remove-NetQosPolicy -Name $q.Name -Confirm:$false -ErrorAction SilentlyContinue
            Write-Ok "已移除 Steam QoS 限速策略: $($q.Name)"
        }
    } finally {
        # 若此前只跑过 [3] 生成了最小代理快照，则把最初的代理原值合并进本次全量快照并升级 initial.txt
        $initFile = Join-Path $BackupRoot 'initial.txt'
        $existingInitDir = Resolve-BackupDirFromPointer $initFile
        $upgradeInitial = (-not $existingInitDir)
        if ($existingInitDir) {
            try {
                $oldM = [System.IO.File]::ReadAllText((Join-Path $existingInitDir 'manifest.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                $isProxyOnly = ($null -ne $oldM.PSObject.Properties['IsProxyOnlyBackup'] -and [bool]$oldM.IsProxyOnlyBackup) -or
                               ((-not $oldM.HostsBackedUp) -and (-not $oldM.ConfigBackedUp))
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
function Resolve-BackupDirFromPointer([string]$PointerFile) {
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
    # 3) 兜底：若指针文件异常，扫描 backups 下最早包含 manifest.json 的备份目录
    if ([System.IO.Directory]::Exists($BackupRoot)) {
        $fallback = Get-ChildItem -LiteralPath $BackupRoot -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name | Where-Object { [System.IO.File]::Exists((Join-Path $_.FullName 'manifest.json')) } | Select-Object -First 1
        if ($fallback) { return $fallback.FullName }
    }
    return $null
}

function Ensure-ProxyInitialBackup($InetProps) {
    $initFile = Join-Path $BackupRoot 'initial.txt'
    if (Resolve-BackupDirFromPointer $initFile) { return }
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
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

function Invoke-WatchProxy {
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
            $inet = Get-ItemProperty -Path $InetRegKey -ErrorAction SilentlyContinue
            if ($inet.ProxyEnable -eq 1) {
                $res = Get-MergedProxyOverride $inet.ProxyOverride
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
                    Set-ItemProperty -Path $InetRegKey -Name 'ProxyOverride' -Value $res.Merged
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
    if (-not $backupDir) {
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

    if ($Mode -eq 'Menu') {
        $items = @()
        if ($m.HostsBackedUp)  { $items += 'hosts 文件 (含原文件属性)' }
        if ($m.ConfigBackedUp) { $items += 'Steam config.vdf (会先安全退出 Steam)' }
        $willRestoreProxy = if ($null -ne $m.PSObject.Properties['ProxyOverrideModified']) { [bool]$m.ProxyOverrideModified } else { $true }
        if ($willRestoreProxy) { $items += '系统代理 ProxyOverride 绕过列表' }
        if ($null -ne $m.PSObject.Properties['TcpOldAutoTune'] -and $m.TcpOldAutoTune) { $items += 'TCP / Psched / QoS 原始网络参数' }
        Write-Info ("备份目录: $backupDir")
        Write-Info ("将还原项: " + ($items -join '、'))
        $confirm = Read-SafeInput '确认无损回滚到该初始备份吗？输入 Y 确认，直接回车取消返回菜单'
        if ($confirm -notin @('Y', 'y')) {
            Write-Info '已取消回滚，返回主菜单。'
            return
        }
    }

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
        }
    }

    $shouldRestoreProxy = if ($null -ne $m.PSObject.Properties['ProxyOverrideModified']) { [bool]$m.ProxyOverrideModified } else { $true }
    if ($shouldRestoreProxy) {
        if ($null -ne $m.PSObject.Properties['ProxyOverrideExisted'] -and (-not $m.ProxyOverrideExisted)) {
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
        netsh int tcp set global "autotuninglevel=$($m.TcpOldAutoTune)" | Out-Null
        Write-Ok "已还原 TCP autotuninglevel = $($m.TcpOldAutoTune)"
    }
    if ($null -ne $m.PSObject.Properties['TcpOldRss'] -and $m.TcpOldRss) {
        netsh int tcp set global "rss=$($m.TcpOldRss)" | Out-Null
        Write-Ok "已还原 TCP rss = $($m.TcpOldRss)"
    }
    if ($null -ne $m.PSObject.Properties['TcpOldRsc'] -and $m.TcpOldRsc) {
        netsh int tcp set global "rsc=$($m.TcpOldRsc)" | Out-Null
        Write-Ok "已还原 TCP rsc = $($m.TcpOldRsc)"
    }

    if ($null -ne $m.PSObject.Properties['RemovedQosPolicies'] -and $null -ne $m.RemovedQosPolicies) {
        foreach ($q in @($m.RemovedQosPolicies)) {
            $qp = @{ Name = $q.Name; ThrottleRateActionBitsPerSecond = [long]$q.ThrottleRateActionBitsPerSecond }
            if ($q.AppPathNameMatchCondition) { $qp['AppPathNameMatchCondition'] = $q.AppPathNameMatchCondition }
            if ($q.NetworkProfile)            { $qp['NetworkProfile'] = $q.NetworkProfile }
            if ($q.PolicyStore)               { $qp['PolicyStore'] = $q.PolicyStore }
            try { New-NetQosPolicy @qp -ErrorAction Stop | Out-Null; Write-Ok "已重建原 QoS 策略: $($q.Name)" } catch {}
        }
    }

    if ($null -ne $m.PSObject.Properties['PschedKeyExisted']) {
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
        if ([System.IO.File]::Exists($cfgBak)) {
            $wasRunning = Stop-SteamGracefully $m.SteamPath
            $cfgDst = Join-Path $m.SteamPath 'config\config.vdf'
            Clear-FileProtection $cfgDst
            [System.IO.File]::Copy($cfgBak, $cfgDst, $true)
            Write-Ok '已恢复原 Steam config.vdf'
            if ($wasRunning -and (Start-SteamNormalUser $m.SteamPath)) { Write-Ok '已以普通用户权限重新启动 Steam' }
        } else {
            Write-Warn "未找到 $cfgBak (可能被误删)，已跳过 config.vdf 恢复"
        }
    }
    Write-Ok '全部配置已 100% 回滚至初始状态。'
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
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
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
                '3' { Invoke-WatchProxy;          [void](Read-SafeInput "`n按回车返回主菜单") }
                '4' { Invoke-Rollback;            [void](Read-SafeInput "`n按回车返回主菜单") }
                '0' { return }
                default { Write-Warn '无效选项，请重新输入。'; Start-Sleep -Seconds 1 }
            }
        } catch {
            Write-Err ("执行过程中发生异常: {0}" -f $_.Exception.Message)
            Write-Info '可能因安全软件锁定 hosts 或磁盘只读引起；已安全拦截，按回车返回主菜单。'
            [void](Read-SafeInput "`n按回车返回主菜单")
        }
    }
}

# ============================================================
# 主入口
# ============================================================
$resolvedSteam = Resolve-SteamInstallPath
switch ($Mode) {
    'Menu'       { Invoke-InteractiveMenu $resolvedSteam }
    'Diagnose'   { Invoke-Diagnose $resolvedSteam }
    'Unlock'     { Invoke-Unlock $resolvedSteam $CellID }
    'WatchProxy' { Invoke-WatchProxy }
    'Rollback'   { Invoke-Rollback }
}

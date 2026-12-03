# 演示脚本的公共部分，由 setup.ps1、start.ps1、stop.ps1、reset.ps1、tamper_audit.ps1 点号引入。
# 兼容 Windows PowerShell 5.1 和 PowerShell 7。
# 所有演示文件都在仓库的 local\demo\ 下（local\ 已在 .gitignore 中，不会进仓库）。

$ErrorActionPreference = 'Stop'

$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ($env:FWDS_BIN) {
  if ([IO.Path]::IsPathRooted($env:FWDS_BIN)) {
    $Bin = $env:FWDS_BIN
  } else {
    $Bin = Join-Path $Repo $env:FWDS_BIN
  }
} else {
  $Bin = Join-Path $Repo 'build\dev\bin'
}

$DemoRel = 'local/demo'
$DemoDir = Join-Path $Repo 'local\demo'

$Port = 19443
if ($env:DEMO_PORT) { $Port = [int]$env:DEMO_PORT }
$SlowPort = 19444
if ($env:DEMO_SLOW_PORT) { $SlowPort = [int]$env:DEMO_SLOW_PORT }
$SlowRate = 2000000
if ($env:DEMO_SLOW_RATE) { $SlowRate = [int]$env:DEMO_SLOW_RATE }
$Model = 'PLC-X200'

# setup.ps1 之后以生成的配置为准，start.ps1 不用再设一遍环境变量（重新 setup 时可用 $env:DEMO_PORT 换端口）
$ServerIniPath = Join-Path $DemoDir 'conf\server.ini'
$Dev002IniPath = Join-Path $DemoDir 'conf\DEV-002.ini'

# 演示设备：ID、分组、是否显示界面、连哪个端口
#   DEV-001  单台升级、坏固件回滚、断网补传      界面
#   DEV-002  灰度发布的金丝雀，经慢速链路下载    界面
#   DEV-003  灰度发布的全量批                    无界面
#   DEV-004  灰度发布的全量批                    无界面
$Devices = @('DEV-001', 'DEV-002', 'DEV-003', 'DEV-004')

function Get-DeviceGroup([string]$Dev) {
  if ($Dev -eq 'DEV-002') { return 'canary' }
  return 'line-A'
}

function Test-DeviceHasUi([string]$Dev) {
  return ($Dev -eq 'DEV-001' -or $Dev -eq 'DEV-002')
}

function Get-DevicePort([string]$Dev) {
  if ($Dev -eq 'DEV-002') { return $SlowPort }
  return $Port
}

function Write-DemoStep([string]$Message) {
  Write-Host '==> ' -ForegroundColor Cyan -NoNewline
  Write-Host $Message
}

function Write-DemoWarn([string]$Message) {
  Write-Host '注意：' -ForegroundColor Yellow -NoNewline
  Write-Host $Message
}

function Stop-DemoError([string]$Message) {
  Write-Host '失败：' -ForegroundColor Red -NoNewline
  Write-Host $Message
  exit 1
}

function Read-Utf8Lines([string]$File) {
  @(Get-Content -LiteralPath $File -Encoding UTF8)
}

function Write-Utf8NoBomLines([string]$File, [string[]]$Lines) {
  # 不带 BOM 的 UTF-8：Qt 的 QSettings 不认 BOM
  [IO.File]::WriteAllLines($File, [string[]]$Lines, (New-Object Text.UTF8Encoding($false)))
}

function Get-IniSectionName([string]$Line) {
  if ($Line -match '^\[(.+)\]\s*$') { return $Matches[1] }
  return $null
}

# 把 ini 文件中 [Section] 里的 Key 改成 Value；没有这一项就加在该段末尾
function Set-IniValue([string]$File, [string]$Section, [string]$Key, [string]$Value) {
  $out = New-Object Collections.Generic.List[string]
  $inSection = $false
  $done = $false
  foreach ($line in (Read-Utf8Lines $File)) {
    $name = Get-IniSectionName $line
    if ($null -ne $name) {
      if ($inSection -and -not $done) {
        $out.Add("$Key=$Value")
        $done = $true
      }
      $inSection = ($name -eq $Section)
      $out.Add($line)
      continue
    }
    if ($inSection -and $line.StartsWith("$Key=")) {
      if (-not $done) {
        $out.Add("$Key=$Value")
        $done = $true
      }
      continue
    }
    $out.Add($line)
  }
  if (-not $done) {
    if (-not $inSection) { $out.Add("[$Section]") }
    $out.Add("$Key=$Value")
  }
  Write-Utf8NoBomLines $File $out
}

function Get-IniValue([string]$File, [string]$Section, [string]$Key) {
  $inSection = $false
  foreach ($line in (Read-Utf8Lines $File)) {
    $name = Get-IniSectionName $line
    if ($null -ne $name) {
      $inSection = ($name -eq $Section)
      continue
    }
    if ($inSection -and $line.StartsWith("$Key=")) {
      return $line.Substring($Key.Length + 1).Trim()
    }
  }
  return ''
}

if (-not $env:DEMO_PORT -and (Test-Path -LiteralPath $ServerIniPath)) {
  $pVal = Get-IniValue $ServerIniPath 'server' 'listen_port'
  if ($pVal) { $Port = [int]$pVal }
  if (Test-Path -LiteralPath $Dev002IniPath) {
    $spVal = Get-IniValue $Dev002IniPath 'client' 'server_port'
    if ($spVal) { $SlowPort = [int]$spVal }
  }
}

function Format-ProcessArg([string]$Arg) {
  if ($null -eq $Arg -or $Arg -eq '') { return '""' }
  if ($Arg -notmatch '[\s"]') { return $Arg }
  $escaped = $Arg -replace '(\\*)"', '$1$1\"'
  $escaped = $escaped -replace '(\\+)$', '$1$1'
  return '"' + $escaped + '"'
}

function Format-ProcessArgList([string[]]$Arguments) {
  if (-not $Arguments -or $Arguments.Count -eq 0) { return '' }
  $parts = @()
  foreach ($a in $Arguments) {
    $parts += (Format-ProcessArg $a)
  }
  return ($parts -join ' ')
}

function Invoke-DemoProgram([string]$Exe, [string[]]$Arguments, [hashtable]$EnvVars = $null) {
  $outFile = [IO.Path]::GetTempFileName()
  $errFile = [IO.Path]::GetTempFileName()
  $savedEnv = @{}
  if ($EnvVars) {
    foreach ($k in $EnvVars.Keys) {
      $envPath = "Env:$k"
      if (Test-Path -LiteralPath $envPath) {
        $savedEnv[$k] = (Get-Item -LiteralPath $envPath).Value
      } else {
        $savedEnv[$k] = $null
      }
      Set-Item -LiteralPath $envPath -Value ([string]$EnvVars[$k])
    }
  }
  try {
    $argStr = Format-ProcessArgList $Arguments
    $spParams = @{
      FilePath               = $Exe
      WorkingDirectory       = $Repo
      NoNewWindow            = $true
      Wait                   = $true
      PassThru               = $true
      RedirectStandardOutput = $outFile
      RedirectStandardError  = $errFile
    }
    if ($argStr) { $spParams['ArgumentList'] = $argStr }
    $p = Start-Process @spParams
    $outLines = @()
    if ((Test-Path -LiteralPath $outFile) -and (Get-Item -LiteralPath $outFile).Length -gt 0) {
      $outLines = @(Get-Content -LiteralPath $outFile -Encoding UTF8)
    }
    $errLines = @()
    if ((Test-Path -LiteralPath $errFile) -and (Get-Item -LiteralPath $errFile).Length -gt 0) {
      $errLines = @(Get-Content -LiteralPath $errFile -Encoding UTF8)
    }
    return [pscustomobject]@{
      ExitCode = $p.ExitCode
      Output   = $outLines
      Error    = $errLines
    }
  } finally {
    if ($EnvVars) {
      foreach ($k in $EnvVars.Keys) {
        $envPath = "Env:$k"
        if ($null -eq $savedEnv[$k]) {
          Remove-Item -LiteralPath $envPath -ErrorAction SilentlyContinue
        } else {
          Set-Item -LiteralPath $envPath -Value $savedEnv[$k]
        }
      }
    }
    Remove-Item -LiteralPath $outFile, $errFile -ErrorAction SilentlyContinue
  }
}

function Assert-DemoBins {
  foreach ($p in 'fwds-signer.exe', 'fwds-server.exe', 'fwds-client.exe', 'fwds-demo-seed.exe') {
    $full = Join-Path $Bin $p
    if (-not (Test-Path -LiteralPath $full)) {
      Stop-DemoError "没有 $full。先构建：cmake --preset dev -G Ninja -DCMAKE_PREFIX_PATH=`"`$Qt`" -DOPENSSL_ROOT_DIR=`"`$Ssl`" ; cmake --build --preset dev（或设置 `$env:FWDS_BIN）"
    }
  }
  $probe = Invoke-DemoProgram (Join-Path $Bin 'fwds-server.exe') @('--version')
  if ($probe.ExitCode -ne 0) {
    $detail = ''
    if ($probe.Error.Count -gt 0) { $detail = "（$($probe.Error -join ' ')）" }
    Stop-DemoError "fwds-server.exe 启动自检失败（退出码 $($probe.ExitCode)）$detail。请确认已将 Qt 和 OpenSSL 的 bin 目录加入 PATH：`$env:PATH = `"`$Qt\bin;`$Ssl\bin;`$env:PATH`""
  }
}

function Find-Python {
  $candidates = @(
    @{ Cmd = 'py'; Prefix = @('-3') },
    @{ Cmd = 'python'; Prefix = @() },
    @{ Cmd = 'python3'; Prefix = @() }
  )
  foreach ($c in $candidates) {
    $found = Get-Command $c.Cmd -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $found) { continue }
    $args = @($c.Prefix) + @('-c', 'import sys; assert sys.version_info >= (3, 7)')
    try {
      $r = Invoke-DemoProgram $found.Source $args
      if ($r.ExitCode -eq 0) {
        return [pscustomobject]@{
          Exe        = $found.Source
          PrefixArgs = [string[]]$c.Prefix
        }
      }
    } catch {
      continue
    }
  }
  Stop-DemoError '没有可用的 Python 3（慢速链路代理和审计演示要用，且须避开 Microsoft Store 占位命令）。请安装 Python 3 并加入 PATH。'
}

# 不回显地读一个口令。$RequireAlphaNum 时校验同时包含字母和数字；$Confirm 时要求输入两遍
function Read-Secret([string]$Prompt, [int]$MinLen, [switch]$Confirm, [switch]$RequireAlphaNum) {
  while ($true) {
    $s1 = Read-Host $Prompt -AsSecureString
    $a = [Net.NetworkCredential]::new('', $s1).Password
    if ($a.Length -lt $MinLen) {
      Write-DemoWarn "至少 $MinLen 个字符"
      continue
    }
    if ($RequireAlphaNum -and (-not ($a -match '[A-Za-z]' -and $a -match '[0-9]'))) {
      Write-DemoWarn '口令必须同时包含字母和数字'
      continue
    }
    if ($Confirm) {
      $s2 = Read-Host '再输入一遍' -AsSecureString
      $b = [Net.NetworkCredential]::new('', $s2).Password
      if ($a -cne $b) {
        Write-DemoWarn '两次输入不一致'
        continue
      }
    }
    return $a
  }
}

function Test-PortBusy([int]$TargetPort) {
  $client = New-Object System.Net.Sockets.TcpClient
  try {
    $iar = $client.BeginConnect('127.0.0.1', $TargetPort, $null, $null)
    $ok = $iar.AsyncWaitHandle.WaitOne(200, $false)
    if (-not $ok) { return $false }
    $client.EndConnect($iar)
    return $true
  } catch {
    return $false
  } finally {
    $client.Close()
  }
}

function Get-DemoProcess([string]$PidFile) {
  if (-not (Test-Path -LiteralPath $PidFile)) { return $null }
  $raw = (Get-Content -LiteralPath $PidFile -Raw -ErrorAction SilentlyContinue)
  if (-not $raw) { return $null }
  $procId = 0
  if (-not [int]::TryParse($raw.Trim(), [ref]$procId)) { return $null }
  $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
  if (-not $p) { return $null }
  if ($p.HasExited) { return $null }
  if ($p.ProcessName -notmatch '^(fwds-|python|py)') { return $null }
  return $p
}

function Test-PidAlive([string]$PidFile) {
  return ($null -ne (Get-DemoProcess $PidFile))
}

function Stop-DemoByPidFile([string]$PidFile) {
  $p = Get-DemoProcess $PidFile
  $stopped = $false
  if ($p) {
    $stopped = $true
    try { $null = $p.CloseMainWindow() } catch {}
    for ($i = 0; $i -lt 10; $i++) {
      if ($p.HasExited) { break }
      Start-Sleep -Milliseconds 500
      $p.Refresh()
    }
    if (-not $p.HasExited) {
      try {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        $null = $p.WaitForExit(5000)
      } catch {}
    }
  }
  Remove-Item -LiteralPath $PidFile -ErrorAction SilentlyContinue
  return $stopped
}

# 停掉 run\ 下记录的全部进程：先 CloseMainWindow（让服务端借此写审计检查点），5 秒后仍在的再强制结束
function Stop-AllDemo {
  $runDir = Join-Path $DemoDir 'run'
  if (-not (Test-Path -LiteralPath $runDir)) { return }
  $pidFiles = @(Get-ChildItem -LiteralPath $runDir -Filter '*.pid' -ErrorAction SilentlyContinue)
  $procs = @()
  foreach ($f in $pidFiles) {
    $p = Get-DemoProcess $f.FullName
    if ($p) {
      try { $null = $p.CloseMainWindow() } catch {}
      $procs += $p
    }
  }
  if ($procs.Count -gt 0) {
    for ($i = 0; $i -lt 10; $i++) {
      $any = $false
      foreach ($p in $procs) {
        $p.Refresh()
        if (-not $p.HasExited) { $any = $true }
      }
      if (-not $any) { break }
      Start-Sleep -Milliseconds 500
    }
    foreach ($p in $procs) {
      $p.Refresh()
      if (-not $p.HasExited) {
        try {
          Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
          $null = $p.WaitForExit(5000)
        } catch {}
      }
    }
  }
  foreach ($f in $pidFiles) {
    Remove-Item -LiteralPath $f.FullName -ErrorAction SilentlyContinue
  }
}

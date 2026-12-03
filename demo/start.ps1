# 启动演示：服务端、慢速链路代理、四台设备，全部在后台运行，终端随即回到提示符。
#   .\demo\start.ps1            启动全部（已在运行的进程跳过，所以也可以用来补起被停掉的服务端）
#   .\demo\start.ps1 DEV-001    只（重新）启动一台设备，例如演示“立即断电”之后把它开回来
# 只问一次演示密钥口令，分别交给每个进程（各自读取后从环境中清除）。
# 每个进程的输出在 local\demo\logs\<名字>.out，进程号在 local\demo\run\<名字>.pid。
param(
  [Parameter(ValueFromRemainingArguments = $true)][string[]]$Targets
)
. "$PSScriptRoot\lib.ps1"

Assert-DemoBins
if (-not (Test-Path -LiteralPath $ServerIniPath)) {
  Stop-DemoError '还没有准备演示环境，先运行 .\demo\setup.ps1'
}

New-Item -ItemType Directory -Force -Path (Join-Path $DemoDir 'logs'), (Join-Path $DemoDir 'run') | Out-Null

# 后台启动一个进程，记下进程号
function Start-BackgroundProcess([string]$Name, [string]$Exe, [string[]]$Arguments, [hashtable]$EnvVars = $null, [switch]$StdoutPrimary) {
  $pidFile = Join-Path $DemoDir "run\$Name.pid"
  if (Test-PidAlive $pidFile) {
    $existing = (Get-Content -LiteralPath $pidFile -Raw).Trim()
    Write-Host "  $Name 已在运行（进程 $existing）"
    return
  }

  if ($StdoutPrimary) {
    $outFile = Join-Path $DemoDir "logs\$Name.out"
    $errFile = Join-Path $DemoDir "logs\$Name.err.log"
  } else {
    $outFile = Join-Path $DemoDir "logs\$Name.stdout.log"
    $errFile = Join-Path $DemoDir "logs\$Name.out"
  }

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
      PassThru               = $true
      RedirectStandardOutput = $outFile
      RedirectStandardError  = $errFile
    }
    if ($argStr) { $spParams['ArgumentList'] = $argStr }
    $p = Start-Process @spParams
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
  }

  Set-Content -LiteralPath $pidFile -Value $p.Id -Encoding ASCII
  Write-Host "  $Name 已启动（进程 $($p.Id)）"
}

function Start-DemoServer([string]$KeyPass) {
  $pidFile = Join-Path $DemoDir 'run\server.pid'
  if (-not (Test-PidAlive $pidFile) -and (Test-PortBusy $Port)) {
    Stop-DemoError "端口 $Port 已被占用。先运行 .\demo\stop.ps1；还不行就换端口重新准备：`$env:DEMO_PORT=19543; `$env:DEMO_SLOW_PORT=19544; .\demo\setup.ps1"
  }
  Start-BackgroundProcess 'server' (Join-Path $Bin 'fwds-server.exe') @('--config', "$DemoRel/conf/server.ini") @{ FWDS_KEY_PASSPHRASE = $KeyPass }
  # 等服务端开始监听（最多 15 秒），失败时直接给出日志尾部
  $listening = $false
  for ($i = 0; $i -lt 30; $i++) {
    if (Test-PortBusy $Port) {
      $listening = $true
      break
    }
    if (-not (Test-PidAlive $pidFile)) {
      $logPath = Join-Path $DemoDir 'logs\server.out'
      if (Test-Path -LiteralPath $logPath) {
        Get-Content -LiteralPath $logPath -Tail 20 -Encoding UTF8 | ForEach-Object { Write-Host $_ -ForegroundColor Red }
      }
      Stop-DemoError "服务端没有起来，日志见 $DemoRel/logs/server.out"
    }
    Start-Sleep -Milliseconds 500
  }
  if (-not $listening) {
    Write-DemoWarn "服务端 15 秒内未开始监听端口 $Port，日志见 $DemoRel/logs/server.out"
  }
}

function Start-DemoProxy($PyInfo = $null) {
  $pidFile = Join-Path $DemoDir 'run\slow-proxy.pid'
  if (-not (Test-PidAlive $pidFile) -and (Test-PortBusy $SlowPort)) {
    Stop-DemoError "端口 $SlowPort 已被占用。先运行 .\demo\stop.ps1"
  }
  if (-not $PyInfo) { $PyInfo = Find-Python }
  $pyArgs = @($PyInfo.PrefixArgs) + @('tests/attack_tools/tls_proxy.py', "$SlowPort", "$Port", 'slow', "$SlowRate")
  Start-BackgroundProcess 'slow-proxy' $PyInfo.Exe $pyArgs $null -StdoutPrimary
}

function Start-DemoDevice([string]$Dev, [string]$KeyPass) {
  $confPath = Join-Path $DemoDir "conf\$Dev.ini"
  if (-not (Test-Path -LiteralPath $confPath)) {
    Stop-DemoError "找不到设备配置 $DemoRel/conf/$Dev.ini"
  }
  $args = @('--config', "$DemoRel/conf/$Dev.ini")
  if (-not (Test-DeviceHasUi $Dev)) { $args += '--headless' }
  Start-BackgroundProcess $Dev (Join-Path $Bin 'fwds-client.exe') $args @{ FWDS_KEY_PASSPHRASE = $KeyPass }
}

if ($Targets -and $Targets.Count -gt 0) {
  $needKey = $false
  foreach ($t in $Targets) {
    if ($t -ne 'slow-proxy') { $needKey = $true }
  }
  $keyPass = $null
  if ($needKey) { $keyPass = Read-Secret '演示密钥口令' 1 }
  try {
    foreach ($t in $Targets) {
      if ($t -eq 'server') {
        Start-DemoServer $keyPass
      } elseif ($t -eq 'slow-proxy') {
        Start-DemoProxy
      } else {
        Start-DemoDevice $t $keyPass
      }
    }
  } finally {
    $keyPass = $null
  }
  exit 0
}

$pyInfo = Find-Python
if (-not (Test-PidAlive (Join-Path $DemoDir 'run\server.pid')) -and (Test-PortBusy $Port)) {
  Stop-DemoError "端口 $Port 已被占用。先运行 .\demo\stop.ps1；还不行就换端口重新准备：`$env:DEMO_PORT=19543; `$env:DEMO_SLOW_PORT=19544; .\demo\setup.ps1"
}
if (-not (Test-PidAlive (Join-Path $DemoDir 'run\slow-proxy.pid')) -and (Test-PortBusy $SlowPort)) {
  Stop-DemoError "端口 $SlowPort 已被占用。先运行 .\demo\stop.ps1"
}

$keyPass = Read-Secret '演示密钥口令' 1
try {
  Write-DemoStep '启动服务端'
  Start-DemoServer $keyPass

  Write-DemoStep "启动慢速链路代理（DEV-002 经它连接，$SlowRate 字节/秒）"
  Start-DemoProxy $pyInfo

  Write-DemoStep '启动设备'
  foreach ($dev in $Devices) {
    Start-DemoDevice $dev $keyPass
  }
} finally {
  $keyPass = $null
}

Write-Host '全部在后台运行。服务端窗口里用维护员 maint01 登录；设备 DEV-001、DEV-002 有窗口，DEV-003、DEV-004 无窗口。'
Write-Host '窗口没出现时用 Alt-Tab 切过去。停止：.\demo\stop.ps1；回到演示前的状态：.\demo\reset.ps1。'

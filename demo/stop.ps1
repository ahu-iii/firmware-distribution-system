# 停止演示的全部进程（服务端、设备、代理）。数据保留，.\demo\start.ps1 可以接着演示。
#   .\demo\stop.ps1            全部停止
#   .\demo\stop.ps1 DEV-001    只停一台设备
param(
  [Parameter(ValueFromRemainingArguments = $true)][string[]]$Targets
)
. "$PSScriptRoot\lib.ps1"

if ($Targets -and $Targets.Count -gt 0) {
  foreach ($name in $Targets) {
    $pidFile = Join-Path $DemoDir "run\$name.pid"
    if (Stop-DemoByPidFile $pidFile) {
      Write-Host "  已停止 $name"
    }
  }
  exit 0
}

Stop-AllDemo
Write-DemoStep '已全部停止'

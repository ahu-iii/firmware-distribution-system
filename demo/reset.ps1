# 回到演示前的状态：停止全部进程，用 setup.ps1 存的快照恢复服务端数据库、固件库、审计检查点和四台设备的分区，
# 清空运行日志。证书、密钥、许可证、固件包不动，所以几秒内完成，不用再输口令。
# 演示中任何一步卡住、或者审计日志被 tamper_audit.ps1 改过，都用它重来。
. "$PSScriptRoot\lib.ps1"

$snapData = Join-Path $DemoDir 'snapshot\data'
$snapDevice = Join-Path $DemoDir 'snapshot\device'
if (-not (Test-Path -LiteralPath $snapData)) {
  Stop-DemoError '没有快照，先运行 .\demo\setup.ps1'
}

Stop-AllDemo

foreach ($sub in 'data', 'device', 'logs') {
  $p = Join-Path $DemoDir $sub
  if (Test-Path -LiteralPath $p) {
    Remove-Item -LiteralPath $p -Recurse -Force
  }
}

Copy-Item -LiteralPath $snapData, $snapDevice -Destination $DemoDir -Recurse -Force
New-Item -ItemType Directory -Force -Path (Join-Path $DemoDir 'logs'), (Join-Path $DemoDir 'run') | Out-Null

Write-DemoStep '已恢复到演示前的状态。运行 .\demo\start.ps1 重新启动'

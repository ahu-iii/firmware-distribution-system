# 一键准备答辩演示环境（Windows PowerShell）。在仓库根目录或任何位置运行都可以：
#   .\demo\setup.ps1
# 做的事情（全部生成在 local\demo\ 下，不进仓库）：
#   1. 自建 CA，签发服务端证书和 DEV-001 ~ DEV-004 四台设备的证书
#   2. 生成固件签名密钥 FSK，签发四台设备的许可证（绑定本机硬件指纹，所以必须在演示机上运行）
#   3. 生成四个演示固件包：2.0.0（出厂）、2.1.0（正常升级）、2.2.0（自检失败，演示回滚）、1.9.0（降级，演示被拒）
#   4. 生成服务端和每台设备的配置，给四台设备出厂写入 2.0.0
#   5. 用 fwds-demo-seed 建三个账号、注册四台设备、导入固件（和界面操作走同一套接口，记审计日志）
#   6. 把准备好的数据存一份快照，.\demo\reset.ps1 用它在几秒内回到演示前的状态
# 只问两个口令：演示密钥口令（CA、FSK、全部私钥共用）和演示账号口令（三个账号共用）。
# 口令只在本次运行的内存里，不写进任何文件；start.ps1 启动时再输一次密钥口令。
. "$PSScriptRoot\lib.ps1"

Assert-DemoBins

if (Test-Path -LiteralPath $DemoDir) {
  $ans = Read-Host "$DemoRel 已存在，重新生成会删除其中的证书、密钥和数据。继续？(y/N)"
  if ($ans -ne 'y' -and $ans -ne 'Y') {
    Write-Host '没有改动。'
    exit 0
  }
  try { Stop-AllDemo } catch {}
  Remove-Item -LiteralPath $DemoDir -Recurse -Force
}

foreach ($sub in 'conf', 'img', 'fw', 'lic', 'run', 'logs') {
  New-Item -ItemType Directory -Force -Path (Join-Path $DemoDir $sub) | Out-Null
}

Write-Host '演示密钥口令：CA、固件签名密钥和全部私钥共用，至少 12 个字符。'
$keyPass = Read-Secret '演示密钥口令' 12 -Confirm
Write-Host '演示账号口令：维护员、操作员、审计员共用，至少 10 个字符，含字母和数字。'
$accPass = Read-Secret '演示账号口令' 10 -Confirm -RequireAlphaNum

$signerExe = Join-Path $Bin 'fwds-signer.exe'
$serverExe = Join-Path $Bin 'fwds-server.exe'
$clientExe = Join-Path $Bin 'fwds-client.exe'
$seedExe = Join-Path $Bin 'fwds-demo-seed.exe'

function Invoke-SignerChecked([string[]]$Arguments, [hashtable]$EnvVars = $null) {
  $res = Invoke-DemoProgram $signerExe $Arguments $EnvVars
  if ($res.ExitCode -ne 0) {
    foreach ($line in $res.Output) { Write-Host $line }
    foreach ($line in $res.Error) { Write-Host $line -ForegroundColor Red }
    Stop-DemoError "fwds-signer $($Arguments[0]) 失败（退出码 $($res.ExitCode)）"
  }
  return $res
}

try {
  $caEnv = @{ FWDS_CA_PASSPHRASE = $keyPass; FWDS_KEY_PASSPHRASE = $keyPass }
  $fskEnv = @{ FWDS_FSK_PASSPHRASE = $keyPass }

  Write-DemoStep '1/6 固件签名密钥 FSK'
  $fskRes = Invoke-SignerChecked @('fsk-init', '--fsk-dir', "$DemoRel/fsk") $fskEnv
  $fskOut = $fskRes.Output -join "`n"
  if ($fskOut -notmatch '([0-9a-f]{64})') {
    Stop-DemoError '没有从 fsk-init 的输出里取到公钥指纹'
  }
  $fskSha = $Matches[1]
  Write-Host "  公钥指纹 $fskSha"

  Write-DemoStep '2/6 配置文件（由 deploy\config\dev.ini 生成）'
  $serverIniRel = "$DemoRel/conf/server.ini"
  $serverIni = Join-Path $DemoDir 'conf\server.ini'
  Copy-Item -LiteralPath (Join-Path $Repo 'deploy\config\dev.ini') -Destination $serverIni -Force
  Set-IniValue $serverIni 'server' 'listen_port' "$Port"
  Set-IniValue $serverIni 'server' 'db_file' "$DemoRel/data/fwds-server.db"
  Set-IniValue $serverIni 'server' 'firmware_dir' "$DemoRel/data/firmware"
  Set-IniValue $serverIni 'server' 'audit_checkpoint_file' "$DemoRel/data/fwds-server.audit-checkpoint"
  Set-IniValue $serverIni 'server' 'log_dir' "$DemoRel/logs"
  Set-IniValue $serverIni 'server' 'fsk_pub_file' "$DemoRel/fsk/fsk.pub.pem"
  Set-IniValue $serverIni 'server' 'fsk_pub_sha256' $fskSha
  Set-IniValue $serverIni 'server' 'cert_file' "$DemoRel/pki/server/server.pem"
  Set-IniValue $serverIni 'server' 'key_file' "$DemoRel/pki/server/server.key"
  Set-IniValue $serverIni 'tls' 'ca_file' "$DemoRel/ca/ca.pem"
  Set-IniValue $serverIni 'tls' 'crl_file' "$DemoRel/ca/crl.pem"
  Set-IniValue $serverIni 'rollout' 'observe_s' '15'   # 观察期缩短到 15 秒，现场不用干等
  Set-IniValue $serverIni 'log' 'level' 'INFO'
  foreach ($dev in $Devices) {
    $ini = Join-Path $DemoDir "conf\$dev.ini"
    Copy-Item -LiteralPath $serverIni -Destination $ini -Force
    Set-IniValue $ini 'client' 'server_port' "$(Get-DevicePort $dev)"
    Set-IniValue $ini 'client' 'device_id' $dev
    Set-IniValue $ini 'client' 'model' $Model
    Set-IniValue $ini 'client' 'cert_file' "$DemoRel/pki/$dev/device.pem"
    Set-IniValue $ini 'client' 'key_file' "$DemoRel/pki/$dev/device.key"
    Set-IniValue $ini 'client' 'data_dir' "$DemoRel/device/$dev"
    Set-IniValue $ini 'client' 'fsk_pub_file' "$DemoRel/fsk/fsk.pub.pem"
    Set-IniValue $ini 'client' 'fsk_pub_sha256' $fskSha
    Set-IniValue $ini 'client' 'license_file' "$DemoRel/lic/$dev.lic"
    Set-IniValue $ini 'client' 'reboot_delay_ms' '8000'   # “重启中”停 8 秒，留出讲解和点“模拟断网”的时间
  }

  Write-DemoStep '3/6 自建 CA，签发服务端和设备证书'
  $null = Invoke-SignerChecked @('ca-init', '--ca-dir', "$DemoRel/ca", '--config', $serverIniRel) $caEnv
  $null = Invoke-SignerChecked @('issue-cert', '--ca-dir', "$DemoRel/ca", '--type', 'server', '--name', '127.0.0.1',
    '--out-dir', "$DemoRel/pki/server", '--config', $serverIniRel) $caEnv
  foreach ($dev in $Devices) {
    $null = Invoke-SignerChecked @('issue-cert', '--ca-dir', "$DemoRel/ca", '--type', 'device', '--name', $dev,
      '--out-dir', "$DemoRel/pki/$dev", '--config', $serverIniRel) $caEnv
    Write-Host "  $dev"
  }

  Write-DemoStep '4/6 设备许可证（绑定本机硬件指纹）'
  $hwRes = Invoke-DemoProgram $clientExe @('--hw-fingerprint')
  if ($hwRes.ExitCode -ne 0 -or $hwRes.Output.Count -eq 0) {
    foreach ($line in $hwRes.Error) { Write-Host $line -ForegroundColor Red }
    Stop-DemoError '取不到本机硬件指纹（fwds-client --hw-fingerprint 失败）'
  }
  $hw = ($hwRes.Output | Select-Object -First 1).Trim()
  foreach ($dev in $Devices) {
    $null = Invoke-SignerChecked @('issue-lic', '--fsk-dir', "$DemoRel/fsk", '--device-id', $dev,
      '--hw-fingerprint', $hw, '--out', "$DemoRel/lic/$dev.lic") $fskEnv
  }

  Write-DemoStep '5/6 演示固件包'
  # 版本、安全版本号、大小、说明、是否自检失败。2.1.0 做得大一些，经慢速链路下载约 16 秒，来得及点紧急停止
  function New-DemoPkg([string]$Ver, [int]$Sv, [long]$Size, [string]$Note, [switch]$SelfTestFail) {
    $imgRel = "$DemoRel/img/fw_$Ver.bin"
    $pkgRel = "$DemoRel/fw/fw_${Ver}_sv$Sv.fwpkg"
    $makeArgs = @('make-image', '--model', $Model, '--fw-version', $Ver, '--size', "$Size", '--out', $imgRel)
    if ($SelfTestFail) { $makeArgs += '--selftest-fail' }
    $null = Invoke-SignerChecked $makeArgs
    $null = Invoke-SignerChecked @('sign-fw', '--fsk-dir', "$DemoRel/fsk", '--image', $imgRel,
      '--model', $Model, '--fw-version', $Ver, '--security-version', "$Sv", '--note', $Note, '--out', $pkgRel) $fskEnv
    Write-Host "  fw_${Ver}_sv$Sv.fwpkg  $Note"
  }
  New-DemoPkg '2.0.0' 4 8388608 '出厂固件'
  New-DemoPkg '2.1.0' 5 33554432 '正常升级'
  New-DemoPkg '2.2.0' 6 8388608 '自检失败（演示回滚）' -SelfTestFail
  New-DemoPkg '1.9.0' 3 8388608 '旧版本（演示防降级）'
  Remove-Item -LiteralPath (Join-Path $DemoDir 'img') -Recurse -Force

  Write-DemoStep '6/6 设备出厂写入 2.0.0，服务端建账号、注册设备、导入固件'
  foreach ($dev in $Devices) {
    $provLog = Join-Path $DemoDir "logs\provision-$dev.log"
    $provRes = Invoke-DemoProgram $clientExe @('--config', "$DemoRel/conf/$dev.ini", '--provision', "$DemoRel/fw/fw_2.0.0_sv4.fwpkg")
    $combined = @($provRes.Output) + @($provRes.Error)
    Write-Utf8NoBomLines $provLog $combined
    if ($provRes.ExitCode -ne 0) {
      Stop-DemoError "$dev 出厂写入失败，见 $DemoRel/logs/provision-$dev.log"
    }
  }

  $seedArgs = @('--config', $serverIniRel, '--maintainer', 'maint01', '--operator', 'oper01', '--auditor', 'audit01')
  foreach ($dev in $Devices) {
    $seedArgs += @('--device', "$DemoRel/pki/$dev/device.pem,$Model,$(Get-DeviceGroup $dev)")
  }
  foreach ($pkg in 'fw_2.1.0_sv5.fwpkg', 'fw_2.2.0_sv6.fwpkg', 'fw_1.9.0_sv3.fwpkg') {
    $seedArgs += @('--firmware', "$DemoRel/fw/$pkg")
  }
  $seedRes = Invoke-DemoProgram $seedExe $seedArgs @{ FWDS_DEMO_ACCOUNT_PASSWORD = $accPass }
  if ($seedRes.ExitCode -ne 0) {
    foreach ($line in $seedRes.Output) { Write-Host $line }
    foreach ($line in $seedRes.Error) { Write-Host $line -ForegroundColor Red }
    Stop-DemoError "fwds-demo-seed 失败（退出码 $($seedRes.ExitCode)）"
  }
  foreach ($line in $seedRes.Output) {
    Write-Host "  $line"
  }
} finally {
  $keyPass = $null
  $accPass = $null
}

# 快照：reset.ps1 从这里恢复服务端数据库、固件库和四台设备的分区
$snapDir = Join-Path $DemoDir 'snapshot'
if (Test-Path -LiteralPath $snapDir) { Remove-Item -LiteralPath $snapDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $snapDir | Out-Null
Copy-Item -LiteralPath (Join-Path $DemoDir 'data'), (Join-Path $DemoDir 'device') -Destination $snapDir -Recurse -Force

Write-DemoStep '准备完成'
Write-Host '  账号：维护员 maint01、操作员 oper01、审计员 audit01（口令是刚才设置的演示账号口令）'
Write-Host "  设备：DEV-001、DEV-003、DEV-004 分组 line-A，DEV-002 分组 canary（经慢速链路），型号 $Model，均运行 2.0.0"
Write-Host '  固件库：2.1.0（安全版本号 5）、2.2.0（6，自检失败）、1.9.0（3，降级）'
Write-Host '下一步：.\demo\start.ps1 启动（输入演示密钥口令）；演示完或出错时 .\demo\reset.ps1 回到这个状态。'

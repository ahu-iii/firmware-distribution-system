# 演示审计日志防篡改：绕过程序，用 Python 标准库 sqlite3 直接改数据库里的一条审计日志，
# 然后由审计员在“审计日志”页点“校验日志完整性”，程序指出被改的是第几条。
#   .\demo\tamper_audit.ps1          把最近一条发布类（ROLLOUT）记录的操作者改成 intruder，没有下发记录时改中间一条
#   .\demo\tamper_audit.ps1 delete   删除同一条
# 演示完用 .\demo\reset.ps1 恢复。
param(
  [ValidateSet('', 'delete')][string]$Action = ''
)
. "$PSScriptRoot\lib.ps1"

$db = Join-Path $DemoDir 'data\fwds-server.db'
if (-not (Test-Path -LiteralPath $db)) {
  Stop-DemoError "没有数据库 $db，先运行 .\demo\setup.ps1"
}

$pyInfo = Find-Python
$mode = if ($Action -eq 'delete') { 'delete' } else { 'update' }

$pyCode = @'
import sqlite3
import sys

db_path, mode = sys.argv[1], sys.argv[2]
con = sqlite3.connect(db_path)
try:
    total = con.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    row = con.execute("SELECT COALESCE(MAX(id), 0) FROM audit_log WHERE category = 'ROLLOUT'").fetchone()
    target_id = row[0] if row and row[0] >= 1 else total // 2
    if total < 2 or target_id < 1:
        sys.stderr.write("审计日志太少\n")
        sys.exit(2)
    if target_id >= total:
        target_id = total - 1  # 不选最后一条：删最后一条要靠检查点发现，讲起来绕

    def show_row(tid):
        cols = ("id", "ts", "category", "actor", "message")
        r = con.execute(
            "SELECT id, ts, category, actor, message FROM audit_log WHERE id = ?",
            (tid,),
        ).fetchone()
        if not r:
            return
        vals = [str(v) for v in r]
        widths = [max(len(c), len(v)) for c, v in zip(cols, vals)]
        print("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
        print("  ".join("-" * w for w in widths))
        print("  ".join(v.ljust(w) for v, w in zip(vals, widths)))

    print(f"审计日志共 {total} 条，改第 {target_id} 条。改之前：")
    show_row(target_id)

    if mode == "delete":
        con.execute("DELETE FROM audit_log WHERE id = ?", (target_id,))
        con.commit()
        print(f"STEP:已删除第 {target_id} 条。预期校验结果：第 {target_id + 1} 条之前缺少记录（期望序号 {target_id}）")
    else:
        con.execute("UPDATE audit_log SET actor = 'intruder' WHERE id = ?", (target_id,))
        con.commit()
        print("改之后：")
        show_row(target_id)
        print(f"STEP:已把第 {target_id} 条的操作者改成 intruder。预期校验结果：第 {target_id} 条的内容与它的哈希不符")
finally:
    con.close()
'@

$tmpPy = [IO.Path]::Combine([IO.Path]::GetTempPath(), "fwds_tamper_$([Guid]::NewGuid().ToString('N')).py")
try {
  [IO.File]::WriteAllText($tmpPy, $pyCode, (New-Object Text.UTF8Encoding($false)))
  $pyArgs = @($pyInfo.PrefixArgs) + @($tmpPy, $db, $mode)
  $res = Invoke-DemoProgram $pyInfo.Exe $pyArgs @{ PYTHONUTF8 = '1' }
  foreach ($line in $res.Output) {
    if ($line.StartsWith('STEP:')) {
      Write-DemoStep $line.Substring(5)
    } else {
      Write-Host $line
    }
  }
  if ($res.ExitCode -ne 0) {
    foreach ($line in $res.Error) { Write-Host $line -ForegroundColor Red }
    Stop-DemoError '操作审计数据库失败'
  }
  Write-Host '现在用审计员 audit01 在“审计日志”页点“校验日志完整性”。'
} finally {
  Remove-Item -LiteralPath $tmpPy -ErrorAction SilentlyContinue
}

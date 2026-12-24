param(
  [string[]]$Paths,
  [int]$Days = 0
)
$Root     = 'C:\Program Files (x86)\ossec-agent'
$Dir      = "$Root\yara"
$Work     = "$Dir\work"
$Rules    = "$Root\shared\yara-rules"
$Yara     = "$Dir\yara64.exe"
$Yarac    = "$Dir\yarac64.exe"
$Comp     = "$Work\yara-compiled.yarc"
$Log      = "$Dir\yara_scan.log"
$SeenFile = "$Work\yara_seen.txt"
$ErrFile  = "$Work\last_scan_err.txt"
$Ext      = @('-d','filename=','-d','filepath=','-d','extension=','-d','filetype=','-d','owner=')

New-Item -ItemType Directory -Force -Path $Work | Out-Null
(Get-Process -Id $PID).PriorityClass = 'BelowNormal'

function Invoke-YaraBatch([string[]]$Batch) {
  & $Yara -C -f -p 2 $Comp @Batch 2>>$ErrFile | ForEach-Object {
    $i = $_.IndexOf(' ')
    if ($i -lt 1) { return }
    $rule = $_.Substring(0, $i)
    $file = $_.Substring($i + 1)
    $item = Get-Item -LiteralPath $file -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $key = "$rule|$file|$($item.LastWriteTimeUtc.Ticks)"
    if ($script:seenSet.Add($key)) {
      [System.IO.File]::AppendAllText($SeenFile, $key + "`n")
      $jf = $file.Replace('\','\\').Replace('"','\"')
      [System.IO.File]::AppendAllText($Log, '{"yara_scan":{"rule":"' + $rule + '","file":"' + $jf + '"}}' + "`n")
    }
  }
}

$mutex = New-Object System.Threading.Mutex($false, 'Global\YaraScanWazuh')
if (-not $mutex.WaitOne(300000)) { exit 0 }
try {
  if (-not $Paths -or $Paths.Count -eq 0) {
    $Paths = @('C:\Windows\Temp', 'C:\Users', 'C:\ProgramData')
  }

  $ruleFiles = @(Get-ChildItem -Path $Rules -Filter *.yar -File -ErrorAction SilentlyContinue)
  if ($ruleFiles.Count -eq 0) { exit 0 }
  $newest = ($ruleFiles | Measure-Object LastWriteTimeUtc -Maximum).Maximum
  if (-not (Test-Path $Comp) -or (Get-Item $Comp).LastWriteTimeUtc -lt $newest) {
    $inc = "$Work\yara_all.yar"
    $lines = $ruleFiles | ForEach-Object { 'include "' + ($_.FullName -replace '\\','/') + '"' }
    [System.IO.File]::WriteAllLines($inc, [string[]]$lines)
    & $Yarac @Ext $inc $Comp 2>$null
    if ($LASTEXITCODE -ne 0) {
      $good = foreach ($f in $ruleFiles) {
        & $Yarac @Ext $f.FullName "$Work\test.yarc" 2>$null
        if ($LASTEXITCODE -eq 0) { 'include "' + ($f.FullName -replace '\\','/') + '"' }
      }
      [System.IO.File]::WriteAllLines($inc, [string[]]$good)
      & $Yarac @Ext $inc $Comp 2>$null
    }
    Remove-Item "$Work\test.yarc" -ErrorAction SilentlyContinue
  }
  if (-not (Test-Path $Comp)) { exit 1 }

  $skip = '\\(node_modules|\.cache|WinSxS|Packages)\\'
  $cut  = if ($Days -gt 0) { (Get-Date).AddDays(-$Days) } else { [datetime]::MinValue }
  $files = @(foreach ($t in $Paths) {
    if (-not (Test-Path -LiteralPath $t)) { continue }
    if ((Get-Item -LiteralPath $t).PSIsContainer) {
      Get-ChildItem -LiteralPath $t -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -lt 20MB -and $_.LastWriteTime -gt $cut -and $_.FullName -notmatch $skip } |
        ForEach-Object { $_.FullName }
    } else { $t }
  })
  if ($files.Count -eq 0) { exit 0 }

  $seenSet = New-Object 'System.Collections.Generic.HashSet[string]'
  if (Test-Path $SeenFile) { $seenSet.UnionWith([string[]]@(Get-Content $SeenFile)) }
  Remove-Item $ErrFile -ErrorAction SilentlyContinue

  $batch = New-Object 'System.Collections.Generic.List[string]'
  $size = 0
  foreach ($f in $files) {
    if ($batch.Count -gt 0 -and ($batch.Count -ge 200 -or ($size + $f.Length + 3) -gt 28000)) {
      Invoke-YaraBatch $batch.ToArray()
      $batch.Clear(); $size = 0
    }
    $batch.Add($f); $size += $f.Length + 3
  }
  if ($batch.Count -gt 0) { Invoke-YaraBatch $batch.ToArray() }
}
finally { $mutex.ReleaseMutex() }

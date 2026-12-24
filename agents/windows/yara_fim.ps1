$raw = [Console]::In.ReadLine()
$log = 'C:\Program Files (x86)\ossec-agent\yara\work\fim_trigger.log'
$ts  = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
try { $j = $raw | ConvertFrom-Json } catch { Add-Content $log "$ts badjson"; exit 0 }
$p = $j.parameters.alert.syscheck.path
Add-Content $log "$ts start $p"
if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
  & 'C:\Program Files (x86)\ossec-agent\yara\yara_scan.ps1' -Paths $p
}
Add-Content $log ("{0} done {1}" -f ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0), $p)
exit 0

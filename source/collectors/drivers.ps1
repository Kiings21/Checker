# Read only the metadata needed to correlate a system driver load.
$since=(Get-Date).AddDays(-[int]$env:NOVA_DAYS)
$log='Microsoft-Windows-Sysmon/Operational'
$null=Get-WinEvent -ListLog $log -ErrorAction Stop
$cut=$false
try {
 $list=@(Get-WinEvent -FilterHashtable @{LogName=$log;Id=6;StartTime=$since} -MaxEvents 1501 -ErrorAction Stop)
} catch {
 if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}
 $list=@()
}
if($list.Count -gt 1500){$cut=$true}
$events=@(foreach($item in ($list | Select-Object -First 1500)){
 if($item.Id -ne 6){continue}
 $doc=[xml]$item.ToXml()
 $file=''
 $sha=''
 foreach($v in $doc.Event.EventData.Data){
  if($v.Name -eq 'ImageLoaded'){$file=([string]$v.'#text' -split '[\\/]')[-1]}
  if($v.Name -eq 'Hashes' -and [string]$v.'#text' -match '(?:^|,)\s*SHA256=([0-9a-f]{64})\s*(?:,|$)'){$sha=$Matches[1].ToLowerInvariant()}
 }
 if($file -notmatch '^[^:\r\n]{1,250}\.sys$'){$cut=$true;continue}
 [pscustomobject]@{ID=6;Record=$item.RecordId;When=$item.TimeCreated.ToUniversalTime().ToString('o');File=$file;Hash=$sha}
})
[pscustomobject]@{Cut=$cut;Events=$events}|ConvertTo-Json -Compress -Depth 4

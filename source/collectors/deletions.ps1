# Existing file audit only. Do not query payloads, change SACLs or enable logging.
$sid=$env:NOVA_SOURCE
if($sid -notmatch '^S-1-\d+(?:-\d+)+$'){throw 'SID'}
$filter=@{LogName='Security';ProviderName='Microsoft-Windows-Security-Auditing';Id=4660,4663;StartTime=(Get-Date).AddDays(-[int]$env:NOVA_DAYS)}
try{$batch=@(Get-WinEvent -FilterHashtable $filter -MaxEvents 4001 -ErrorAction Stop)}
catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw};$batch=@()}
$items=@(foreach($ev in $batch){
 $xml=[xml]$ev.ToXml()
 $d=@{}
 foreach($v in $xml.Event.EventData.Data){
  if($v.Name -in 'SubjectUserSid','SubjectLogonId','ObjectName','ObjectType','ProcessId','ProcessName','HandleId','AccessMask'){$d[[string]$v.Name]=[string]$v.'#text'}
 }
 if($d.SubjectUserSid -ne $sid -or !$d.HandleId -or !$d.ProcessId -or !$d.SubjectLogonId -or !$d.ProcessName){continue}
 $file=''
 if($ev.Id -eq 4663){
  if($d.ObjectType -ne 'File' -or $d.AccessMask -notmatch '^0x[0-9a-f]{1,8}$' -or (([Convert]::ToUInt32($d.AccessMask.Substring(2),16) -band 65536) -eq 0)){continue}
  if($d.ObjectName -match '(?i)^[a-z]:\\.+\.(dll|exe|asi|sys)$'){$file=$d.ObjectName}
 }
 [pscustomobject]@{ID=$ev.Id;Record=$ev.RecordId;When=$ev.TimeCreated.ToUniversalTime().ToString('o');File=[string]$file;Image=[string]$d.ProcessName;PID=[string]$d.ProcessId;Access=[string]$d.HandleId;Channel=[string]$d.SubjectLogonId}
})
[pscustomobject]@{Events=$items;Cut=($batch.Count -gt 4000)}|ConvertTo-Json -Compress -Depth 4

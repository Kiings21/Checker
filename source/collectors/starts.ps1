$sid=$env:NOVA_SOURCE
if(!$sid){throw 'SID'}
$filter=@{LogName='Security';ProviderName='Microsoft-Windows-Security-Auditing';Id=4688;StartTime=(Get-Date).AddDays(-[int]$env:NOVA_DAYS)}
try { $events=@(Get-WinEvent -FilterHashtable $filter -MaxEvents 6001 -ErrorAction Stop) }
catch { if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw};$events=@() }
$cut=$events.Count -gt 6000
if($cut){$events=$events[0..5999]}
$filter.Id=4689
$exitUnavailable=$false
try { $exits=@(Get-WinEvent -FilterHashtable $filter -MaxEvents 6001 -ErrorAction Stop) }
catch { if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){$exitUnavailable=$true};$exits=@() }
$exitCut=$exits.Count -gt 6000
if($exitCut){$exits=$exits[0..5999]}
$items=@(foreach($ev in ($events+@($exits|Where-Object {$_.Id -eq 4689}))){
 $xml=[xml]$ev.ToXml()
 $d=@{}
 foreach($v in $xml.Event.EventData.Data){
 if($v.Name -in 'SubjectUserSid','TargetUserSid','NewProcessName','ProcessName','ProcessId','NewProcessId','SubjectLogonId','TargetLogonId'){$d[[string]$v.Name]=[string]$v.'#text'}
 }
 $owner=$d.SubjectUserSid
 $session=$d.SubjectLogonId
 $app=$d.ProcessName
 $process=$d.ProcessId
 if($ev.Id -eq 4688){
  if($d.TargetUserSid -and $d.TargetUserSid -ne 'S-1-0-0'){
   $owner=$d.TargetUserSid
   $session=$d.TargetLogonId
  }
  $app=$d.NewProcessName
  $process=$d.NewProcessId
 }elseif($ev.Id -ne 4689 -or $app -notmatch '(?i)\\(gta5|ragemp_v)\.exe$'){continue}
 if($owner -ne $sid -or $app -notmatch '(?i)\.exe$'){continue}
 [pscustomobject]@{ID=$ev.Id;Record=$ev.RecordId;When=$ev.TimeCreated.ToUniversalTime().ToString('o');Image=[string]$app;PID=[string]$process;Channel=[string]$session}
})
[pscustomobject]@{Events=$items;Cut=$cut;ExitCut=$exitCut;ExitUnavailable=$exitUnavailable}|ConvertTo-Json -Compress -Depth 3

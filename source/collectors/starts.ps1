$sid=$env:NOVA_SOURCE
if(!$sid){throw 'SID'}
$filter=@{LogName='Security';ProviderName='Microsoft-Windows-Security-Auditing';Id=4688;StartTime=(Get-Date).AddDays(-[int]$env:NOVA_DAYS)}
$events=@(Get-WinEvent -FilterHashtable $filter -MaxEvents 6001 -ErrorAction Stop)
$cut=$events.Count -gt 6000
if($cut){$events=$events[0..5999]}
$items=@(foreach($ev in $events){
 $xml=[xml]$ev.ToXml()
 $d=@{}
 foreach($v in $xml.Event.EventData.Data){
 if($v.Name -in 'SubjectUserSid','TargetUserSid','NewProcessName'){$d[[string]$v.Name]=[string]$v.'#text'}
 }
 $owner=$d.TargetUserSid
 if(!$owner -or $owner -eq 'S-1-0-0'){$owner=$d.SubjectUserSid}
 if($owner -ne $sid -or $d.NewProcessName -notmatch '(?i)\.exe$'){continue}
 [pscustomobject]@{ID=4688;Record=$ev.RecordId;When=$ev.TimeCreated.ToUniversalTime().ToString('o');Image=$d.NewProcessName}
})
[pscustomobject]@{Events=$items;Cut=$cut}|ConvertTo-Json -Compress -Depth 3

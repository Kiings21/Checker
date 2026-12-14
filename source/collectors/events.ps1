$since=(Get-Date).AddDays(-[int]$env:NOVA_DAYS)
$cut=$false
$missing=$false
$oldest=''
$log=$env:NOVA_SOURCE
$account=[Environment]::UserDomainName+'\'+[Environment]::UserName
if($env:OS -eq 'Windows_NT'){$account=[Security.Principal.WindowsIdentity]::GetCurrent().Name}
if ($log -eq 'Security') { $ids=@(1102) }
elseif ($log -eq 'System') { $ids=@(104) }
else { $ids=@(1,5,7,8,10,23,25,26) }
$filter=@{LogName=$log;Id=$ids;StartTime=$since}
if ($log -eq 'System' -or $log -eq 'Security') { $filter.ProviderName='Microsoft-Windows-Eventlog' }
try {
 $null=Get-WinEvent -ListLog $log -ErrorAction Stop
 $first=Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop
 $oldest=$first.TimeCreated.ToUniversalTime().ToString('o')
 if($first.TimeCreated -gt $since){$missing=$true}
 $entries=@(Get-WinEvent -FilterHashtable $filter -MaxEvents 12001 -ErrorAction Stop)
} catch {
 if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){ $entries=@() }
 else { throw }
}
if($entries.Count -gt 12000){$cut=$true}
$events=@(foreach($ev in $entries){
 $xml=[xml]$ev.ToXml()
 $d=@{}
 foreach($v in $xml.Event.EventData.Data){ if($v.Name){$d[[string]$v.Name]=[string]$v.'#text'} }
 $sha=''
 if($d.Hashes -match '(?:^|,)SHA256=([0-9a-f]{64})(?:,|$)'){ $sha=$Matches[1].ToLowerInvariant() }
 $im=$d.Image
 $guid=$d.ProcessGuid
 if($ev.Id -in 8,10){$im=$d.SourceImage;$guid=$d.SourceProcessGuid}
 if($ev.Id -in 8,10 -and $d.TargetImage -notmatch '(?i)\\(gta5|ragemp_v|ragemp)\.exe$'){continue}
 if($ev.Id -in 5,7,25 -and $im -notmatch '(?i)\\(gta5|ragemp_v|ragemp)\.exe$'){continue}
 if($ev.Id -in 23,26 -and (!$sha -or $d.TargetFilename -notmatch '(?i)\.(exe|dll|sys|asi|msi|bin|tmp|dat|scr)$')){continue}
 $pidValue=$d.TargetProcessId
 if($ev.Id -eq 1){$pidValue=$d.ProcessId}
 $channel=[string]$xml.Event.UserData.LogFileCleared.Channel
 if($ev.Id -eq 104 -and !$channel){$channel=[string]$d.Channel}
 [pscustomobject]@{
  ID=$ev.Id; Record=$ev.RecordId; When=$ev.TimeCreated.ToUniversalTime().ToString('o')
  ParentImage=[string]$d.ParentImage; ParentGuid=[string]$d.ParentProcessGuid
  Image=[string]$im; Guid=[string]$guid; Hash=$sha; Access=[string]$d.GrantedAccess
  OtherUser=($ev.Id -eq 1 -and $d.User -ne $account); PID=[string]$pidValue; Target=[string]$d.TargetImage; TargetGuid=[string]$d.TargetProcessGuid
  File=[string]$d.TargetFilename; Module=[string]$d.ImageLoaded; Channel=$channel
 }
})
[pscustomobject]@{Events=$events;Cut=$cut;Missing=$missing;Oldest=$oldest} | ConvertTo-Json -Compress -Depth 4

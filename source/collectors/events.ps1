$since=(Get-Date).AddDays(-[int]$env:NOVA_DAYS)
$cut=$false
$missing=$false
$oldest=''
$log=$env:NOVA_SOURCE
$account=[Environment]::UserDomainName+'\'+[Environment]::UserName
if($env:OS -eq 'Windows_NT'){$account=[Security.Principal.WindowsIdentity]::GetCurrent().Name}
$groups=@()
if ($log -eq 'Security') { $groups+=,@(1102) }
elseif ($log -eq 'System') { $groups+=,@(104) }
else {
 # Give creation and deletion events separate budgets from busy access logs.
 $groups+=,@(1,5)
 $groups+=,@(23,26)
 $groups+=,@(8,25)
 $groups+=,@(7)
 $groups+=,@(10)
}
$null=Get-WinEvent -ListLog $log -ErrorAction Stop
try {
 $first=Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop
 $oldest=$first.TimeCreated.ToUniversalTime().ToString('o')
 if($first.TimeCreated -gt $since){$missing=$true}
} catch {
 if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){ $missing=$true } else {throw}
}
$limits=@(6000,3000,2000,12000,6000)
$retry=@{}
$recovered=0
$retryError=$false
$idx=0
$entries=@(foreach($ids in $groups){
 $filter=@{LogName=$log;Id=$ids;StartTime=$since}
 if ($log -eq 'System' -or $log -eq 'Security') { $filter.ProviderName='Microsoft-Windows-Eventlog' }
 $limit=$limits[$idx]
 $idx++
 try {
   $batch=@(Get-WinEvent -FilterHashtable $filter -MaxEvents ($limit+1) -ErrorAction Stop)
   if($batch.Count -gt $limit){$cut=$true;foreach($id in $ids){$retry[$id]=$true};$batch[0..($limit-1)]} else {$batch}
 } catch {
   if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}
 }
})
# Recover game-specific rows even when unrelated traffic filled a group.
# Filtering is performed by Windows before the recovery limit. No raw user
# string is interpolated into XPath. Never clear Cut after a partial read.
if($retry.Count -gt 0 -and $log -eq 'Microsoft-Windows-Sysmon/Operational'){
 $seen=@{}
 $games=@()
 foreach($item in $entries){
  $seen[[long]$item.RecordId]=$true
  if($item.Id -ne 1 -or $games.Count -ge 4){continue}
  $doc=[xml]$item.ToXml()
  $fields=@{}
  foreach($v in $doc.Event.EventData.Data){if($v.Name){$fields[[string]$v.Name]=[string]$v.'#text'}}
  $g=[string]$fields.ProcessGuid
  if($fields.User -eq $account -and $fields.Image -match '(?i)\\(gta5|ragemp_v)\.exe$' -and $g -match '^\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$' -and $games -notcontains $g){$games+=$g}
 }
 $extra=@(foreach($g in $games){
  foreach($id in 7,8,10,25,5){
   if(!$retry[$id]){continue}
   $field=if($id -in 8,10){'TargetProcessGuid'}else{'ProcessGuid'}
   $query="*[System[EventID=$id] and EventData[Data[@Name='$field']='$g']]"
   $cap=if($id -eq 7){1500}else{300}
   try{
    $records=@(Get-WinEvent -LogName $log -FilterXPath $query -MaxEvents ($cap+1) -ErrorAction Stop)
    if($records.Count -gt $cap){$retryError=$true}
    foreach($row in ($records | Select-Object -First $cap)){
     if($row.Id -ne $id -or $row.TimeCreated -lt $since -or $seen[[long]$row.RecordId]){continue}
     $seen[[long]$row.RecordId]=$true
     $row
    }
   }catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){$retryError=$true}}
  }
 })
 $entries+=$extra
 $recovered=$extra.Count
}
$events=@(foreach($ev in $entries){
 $xml=[xml]$ev.ToXml()
 $d=@{}
 foreach($v in $xml.Event.EventData.Data){ if($v.Name){$d[[string]$v.Name]=[string]$v.'#text'} }
 $sha=''
 if($d.Hashes -match '(?:^|,)\s*SHA256=([0-9a-f]{64})\s*(?:,|$)'){ $sha=$Matches[1].ToLowerInvariant() }
 $im=$d.Image
 $guid=$d.ProcessGuid
 if($ev.Id -in 8,10){$im=$d.SourceImage;$guid=$d.SourceProcessGuid}
 if($ev.Id -in 8,10 -and $d.TargetImage -notmatch '(?i)\\(gta5|ragemp_v|ragemp)\.exe$'){continue}
 if($ev.Id -in 5,7,25 -and $im -notmatch '(?i)\\(gta5|ragemp_v|ragemp)\.exe$'){continue}
 if($ev.Id -in 23,26 -and (!$sha -or ($d.IsExecutable -ne 'true' -and $d.TargetFilename -notmatch '(?i)\.(exe|dll|sys|asi|msi|bin|tmp|dat|scr)$'))){continue}
 $pidValue=$d.TargetProcessId
 if($ev.Id -eq 1){$pidValue=$d.ProcessId}
 $channel=[string]$xml.Event.UserData.LogFileCleared.Channel
 if($ev.Id -eq 104 -and !$channel){$channel=[string]$d.Channel}
 [pscustomobject]@{
  ID=$ev.Id; Record=$ev.RecordId; When=$ev.TimeCreated.ToUniversalTime().ToString('o')
  Original=[string]$d.OriginalFileName; ParentImage=[string]$d.ParentImage; ParentGuid=[string]$d.ParentProcessGuid
  Image=[string]$im; Guid=[string]$guid; Hash=$sha; Access=[string]$d.GrantedAccess
  OtherUser=($ev.Id -eq 1 -and $d.User -ne $account); PID=[string]$pidValue; Target=[string]$d.TargetImage; TargetGuid=[string]$d.TargetProcessGuid
  File=[string]$d.TargetFilename; Module=[string]$d.ImageLoaded; Channel=$channel
 }
})
[pscustomobject]@{Events=$events;Cut=$cut;Missing=$missing;Oldest=$oldest;Recovered=$recovered;RetryError=$retryError} | ConvertTo-Json -Compress -Depth 4

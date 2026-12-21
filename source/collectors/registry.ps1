# Only the selected profile and the allowlisted history families. No value data,
# target names, user SIDs or command lines leave this projection.
$sid=$env:NOVA_SOURCE
if($sid -notmatch '^S-1-\d+(?:-\d+)+$'){throw 'SID'}
$base='HKU\'+$sid+'\Software\'
$mui='Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
$roots=@{
 UserAssist=@($base+'Microsoft\Windows\CurrentVersion\Explorer\UserAssist')
 MUICache=@(($base+'Classes\'+$mui),('HKU\'+$sid+'_Classes\'+$mui))
 PCA=@($base+'Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store')
}
foreach($type in 'BAM','DAM'){
 $prefix='HKLM\System\CurrentControlSet\Services\'+$type+'\'
 $roots[$type]=@(($prefix+'State\UserSettings\'+$sid),($prefix+'UserSettings\'+$sid))
}
$filter=@{LogName='Microsoft-Windows-Sysmon/Operational';Id=12;StartTime=(Get-Date).AddDays(-[int]$env:NOVA_DAYS)}
try { $items=@(Get-WinEvent -FilterHashtable $filter -MaxEvents 6001 -ErrorAction Stop) }
catch {
 if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){$items=@()}else{throw}
}
$cut=$items.Count -gt 6000
if($cut){$items=$items[0..5999]}
$skipped=0
$events=@(foreach($ev in $items){
 try {
  $xml=[xml]$ev.ToXml()
  $d=@{}
  foreach($v in $xml.Event.EventData.Data){
   if($v.Name -in 'EventType','ProcessGuid','Image','TargetObject'){$d[[string]$v.Name]=[string]$v.'#text'}
  }
  if($d.EventType -notin 'DeleteKey','DeleteValue'){continue}
  $target=([string]$d.TargetObject).TrimEnd('\')
  $family=''
  $rootKey=$false
  $ownPCA=$false
  foreach($key in $roots.Keys){
   foreach($root in $roots[$key]){
    if($target -eq $root -or $target.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){
     $family=$key
     if($key -eq 'PCA' -and $d.EventType -eq 'DeleteValue' -and $d.Image -match '^[A-Za-z]:\\.+[.]exe$'){
      $ownPCA=($target -eq ($root+'\'+$d.Image))
     }
     $rootKey=($target -eq $root -and $d.EventType -eq 'DeleteKey')
     break
    }
   }
   if($family){break}
  }
  if(!$family){continue}
  [pscustomobject]@{
   When=$ev.TimeCreated.ToUniversalTime().ToString('o');Record=$ev.RecordId
   Guid=[string]$d.ProcessGuid;Image=[string]$d.Image;Store=$family;Root=$rootKey;OwnPCA=$ownPCA
   Action=[string]$d.EventType
  }
 }catch{$skipped++}
})
[pscustomobject]@{Events=$events;Cut=$cut;Read=$items.Count;Skipped=$skipped}|ConvertTo-Json -Compress -Depth 3

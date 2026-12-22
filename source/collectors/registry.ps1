# Only the selected profile and the allowlisted history families. No value data,
# target names, user SIDs or command lines leave this projection.
function Convert-UserAssistName([string]$name) {
 $chars=$name.ToCharArray()
 for($i=0;$i -lt $chars.Length;$i++){
  $x=[int]$chars[$i]
  if($x -ge 65 -and $x -le 90){$chars[$i]=[char](65+(($x-65+13)%26))}
  elseif($x -ge 97 -and $x -le 122){$chars[$i]=[char](97+(($x-97+13)%26))}
 }
 return (-join $chars)
}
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
  $ownEntry=$false
  foreach($key in $roots.Keys){
   foreach($root in $roots[$key]){
    if($target -eq $root -or $target.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){
     $family=$key
     if($key -eq 'PCA' -and $d.EventType -eq 'DeleteValue' -and $d.Image -match '^[A-Za-z]:\\.+[.]exe$'){
      $ownPCA=($target -eq ($root+'\'+$d.Image))
     }
     if($d.EventType -eq 'DeleteValue' -and $d.Image -match '^[A-Za-z]:\\.+[.]exe$' -and $d.Image.Length -le 1024){
      if($key -eq 'MUICache'){
       $ownEntry=($target -eq ($root+'\'+$d.Image+'.FriendlyAppName'))
      }
      if($key -eq 'UserAssist' -and $target.Length -gt $root.Length){
       $tail=$target.Substring($root.Length+1)
       if($tail -match '^\{[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}\\Count\\(.{1,1024})$'){
        $ownEntry=((Convert-UserAssistName $Matches[1]) -eq $d.Image)
       }
      }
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
   Guid=[string]$d.ProcessGuid;Image=[string]$d.Image;Store=$family;Root=$rootKey;OwnPCA=$ownPCA;OwnEntry=$ownEntry
   Action=[string]$d.EventType
  }
 }catch{$skipped++}
})
[pscustomobject]@{Events=$events;Cut=$cut;Read=$items.Count;Skipped=$skipped}|ConvertTo-Json -Compress -Depth 3

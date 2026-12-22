# Test only. Substitutes deterministic objects for Windows cmdlets.
$ErrorActionPreference='Stop'
function Get-PnpDevice {param([switch]$PresentOnly)
 [pscustomobject]@{InstanceId='PCI\SYNTHETIC';Class='Test';Status='OK';FriendlyName='Fixture'}
}
function Get-PnpDeviceProperty {param($InstanceId)
 foreach($k in 'HardwareIds','CompatibleIds','FirmwareVersion','LocationPaths','DriverVersion','Service'){
  [pscustomobject]@{KeyName='DEVPKEY_Device_'+$k;Data='fixture-'+$k}
 }
}
function Get-CimInstance {param($Namespace,$ClassName)
 [pscustomobject]@{AvailableSecurityProperties=@(1,3)}
}
function Get-WinEvent {param($ListLog,$LogName,[switch]$Oldest,$MaxEvents,$FilterHashtable)
 if($ListLog){return 'ok'}
 if($Oldest){return [pscustomobject]@{TimeCreated=(Get-Date).AddDays(-40)}}
 if($FilterHashtable.Id -contains 26){
  $d=[pscustomobject]@{Id=26;RecordId=117;TimeCreated=(Get-Date)}
  $d|Add-Member -MemberType ScriptMethod -Name ToXml -Value {
   '<Event><EventData><Data Name="Image">C:\Lab.dll</Data><Data Name="ProcessGuid">test</Data><Data Name="TargetFilename">C:\tmp.x</Data><Data Name="IsExecutable">true</Data><Data Name="Hashes">SHA1=X, SHA256='+('B'*64)+'</Data></EventData></Event>'
  }
  $d
  return
 }
 if($FilterHashtable.Id -notcontains 7){return}
 $record=[pscustomobject]@{Id=7;RecordId=112;TimeCreated=(Get-Date)}
 $record|Add-Member -MemberType ScriptMethod -Name ToXml -Value {
   '<Event><EventData><Data Name="Image">C:\Game\GTA5.exe</Data><Data Name="ProcessGuid">test</Data><Data Name="OriginalFileName">Original.dll</Data><Data Name="ImageLoaded">C:\Lab.dll</Data><Data Name="Hashes">SHA256='+('a'*64)+'</Data></EventData></Event>'
 }
 $record
}
$env:NOVA_DAYS='7'
$env:NOVA_SOURCE='Microsoft-Windows-Sysmon/Operational'
$trace=(& "$PSScriptRoot/../source/collectors/events.ps1")|ConvertFrom-Json
if($trace.Events.Count -ne 2 -or $trace.Events[0].Hash -ne ('b'*64) -or $trace.Events[1].Original -ne 'Original.dll' -or $trace.Events[1].Hash -ne ('a'*64) -or $trace.Events[1].Guid -ne 'test' -or $trace.Missing){throw 'Event projection failed'}
$hw=(& "$PSScriptRoot/../source/collectors/pci.ps1")|ConvertFrom-Json
if($hw.List.Count -ne 1 -or $hw.List[0].ID -ne 'fixture-HardwareIds' -or !$hw.Dma){throw 'PnP projection failed'}
'PASS synthetic PowerShell objects: event XML projection, PnP properties and DMA capability'
function Get-WinEvent {param($FilterHashtable,$MaxEvents)
 $record=[pscustomobject]@{Id=1116;RecordId=18;TimeCreated=(Get-Date)}
 $record|Add-Member -MemberType ScriptMethod -Name ToXml -Value {
   '<Event><EventData><Data Name="Threat Name">GameHack:LAB</Data><Data Name="Path">file:_C:\Game\lab.dll</Data></EventData></Event>'
 }
 $record
}
$d=(& "$PSScriptRoot/../source/collectors/defender.ps1")|ConvertFrom-Json
if($d.Events.Count -ne 1 -or $d.Events[0].File -ne 'C:\Game\lab.dll'){throw 'defender fields'}
function Get-AuthenticodeSignature {param($LiteralPath)
 if($LiteralPath -ne 'C:\Game\test.dll'){throw 'input'}
 [pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject='lab'}}
}
[Console]::SetIn([System.IO.StringReader]::new('["QzpcR2FtZVx0ZXN0LmRsbA=="]'))
$sign=(& "$PSScriptRoot/../source/collectors/signatures.ps1")|ConvertFrom-Json
if($sign.Items.Count -ne 1 -or $sign.Items[0].Publisher -ne 'lab'){throw 'signature selection'}
'PASS synthetic Defender event and signature projection'
function Get-WinEvent {param($FilterHashtable,$MaxEvents)
 foreach($sid in 'TEST-USER','UNKNOWN'){
 $record=[pscustomobject]@{Id=4688;RecordId=18;TimeCreated=(Get-Date);Sid=$sid}
 $record|Add-Member -MemberType ScriptMethod -Name ToXml -Value {
   '<Event><EventData><Data Name="NewProcessName">C:\Game\lab.exe</Data><Data Name="CommandLine">private</Data><Data Name="TargetUserSid">S-1-0-0</Data><Data Name="SubjectUserSid">'+$this.Sid+'</Data></EventData></Event>'
 }
 $record
 }
}
$env:NOVA_SOURCE='TEST-USER'
$raw=(& "$PSScriptRoot/../source/collectors/starts.ps1")
$launch=$raw|ConvertFrom-Json
if($launch.Events.Count -ne 1 -or $launch.Events[0].Image -ne 'C:\Game\lab.exe' -or $raw -match 'private|UNKNOWN'){throw '4688 projection'}
'PASS synthetic Security 4688, account isolation and no command line'
function Get-PnpDevice {throw 'PnP unavailable'}
function Get-CimInstance {param($Namespace,$ClassName)
 if($ClassName -eq 'Win32_PnPEntity') {
 foreach($present in $true,$false){
 [pscustomobject]@{Present=$present;DeviceID='PCI\SYNTH';HardwareID=@('PCI\VEN_1234&DEV_0001');CompatibleID=@('PCI\CC_0200');Name='Network';PNPClass='Net'}
 }
 }
}
$alt=(& "$PSScriptRoot/../source/collectors/pci.ps1")|ConvertFrom-Json
if(!$alt.Fallback -or $alt.List.Count -ne 1 -or !$alt.List[0].Partial -or $alt.List[0].ID -ne 'PCI\VEN_1234&DEV_0001'){throw 'CIM fallback failed'}
'PASS CIM fallback excludes disconnected devices and marks partial profiles'
function Get-WinEvent {param($FilterHashtable,$MaxEvents)
 if($FilterHashtable.Id -ne 12 -or $MaxEvents -ne 6001){throw 'wrong registry filter'}
 $n=100
 foreach($entry in @(
 'DeleteValue|HKU\S-1-5-21-99\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{id}\Count\secret',
 'DeleteKey|HKU\S-1-5-21-99_Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache',
 'DeleteValue|HKU\S-1-5-21-99\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache\private',
 'DeleteValue|HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-99\private',
 'DeleteValue|HKLM\SYSTEM\CurrentControlSet\Services\dam\UserSettings\S-1-5-21-99\private',
 'DeleteKey|HKU\S-1-5-21-99\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store',
 'DeleteValue|HKU\S-1-5-21-99\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store\C:\Lab.exe',
 'DeleteValue|HKU\S-1-5-21-99\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{01234567-abcd-efab-1234-000000000000}\Count\P:\Yno.rkr',
 'DeleteValue|HKU\S-1-5-21-99_Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache\C:\Lab.exe.FriendlyAppName',
 'DeleteValue|HKU\S-1-5-21-99\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{01234567-abcd-efab-1234-000000000000}\Count\P:\bgure\Yno.rkr',
 'DeleteValue|HKU\S-1-5-21-99_Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache\C:\other\Lab.exe.FriendlyAppName',
 'CreateKey|HKU\S-1-5-21-99\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist',
 'DeleteKey|HKU\S-1-5-21-999\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist',
 'DeleteKey|HKU\S-1-5-21-99\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssistOther',
 'DeleteValue|HKU\S-1-5-21-99\Software\Other\secret',
 'DeleteValue|HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-991\private'
 )){
  $type,$target=$entry.Split('|')
  $n++
  $r=[pscustomobject]@{TimeCreated=Get-Date;RecordId=$n;Kind=$type;Target=$target}
  $r|Add-Member -MemberType ScriptMethod -Name ToXml -Value {
   '<Event><EventData><Data Name="EventType">'+$this.Kind+'</Data><Data Name="Image">C:\Lab.exe</Data><Data Name="ProcessGuid">{lab}</Data><Data Name="TargetObject">'+$this.Target+'</Data><Data Name="Details">private</Data></EventData></Event>'
  }
  $r
 }
}
$env:NOVA_SOURCE='S-1-5-21-99'
$raw=(& "$PSScriptRoot/../source/collectors/registry.ps1")
$a=$raw|ConvertFrom-Json
if($a.Events.Count -ne 11 -or $a.Skipped -ne 0 -or $a.Read -ne 16 -or $raw -match 'private|secret|S-1-5-|TargetObject|Yno|FriendlyAppName'){throw 'registry privacy or projection'}
if(!$a.Events[6].OwnPCA -or @($a.Events|Where-Object {$_.OwnPCA}).Count -ne 1){throw 'own PCA projection'}
if(($a.Events.Store -join ',') -ne 'UserAssist,MUICache,MUICache,BAM,DAM,PCA,PCA,UserAssist,MUICache,UserAssist,MUICache' -or @($a.Events|Where-Object {$_.Root}).Count -ne 2){throw 'registry families'}
if(!$a.Events[7].OwnEntry -or !$a.Events[8].OwnEntry -or @($a.Events|Where-Object {$_.OwnEntry}).Count -ne 2){throw 'expected only exact own-image entries in UserAssist and MUICache'}
'PASS Sysmon 12 projection, SID isolation, exact key boundaries, no exported value names or data'
function Get-WinEvent {param($FilterHashtable,$MaxEvents)
 Write-Error -ErrorId NoMatchingEventsFound -Message "fixture" -ErrorAction Stop
}
$emptyStarts=(& "$PSScriptRoot/../source/collectors/starts.ps1")|ConvertFrom-Json
if($null -eq $emptyStarts -or $emptyStarts.Events.Count -ne 0 -or $emptyStarts.Cut){throw 'Empty result misclassified'}
function Get-WinEvent {param($FilterHashtable,$MaxEvents)
 throw 'Access denied'
}
$blocked=$false
try { $null=(& "$PSScriptRoot/../source/collectors/starts.ps1") } catch { $blocked=$true }
if(!$blocked){throw 'Access denial misclassified'}
'PASS empty Security 4688 and denied access remain distinct'
function Get-PnpDevice {param([switch]$PresentOnly)
 [pscustomobject]@{InstanceId='PCI\SYNTHETIC';Class='Net';Status='OK';FriendlyName='Fixture'}
}
function Get-CimInstance {param($Namespace,$ClassName)
 if($ClassName -eq 'Win32_NetworkAdapter'){[pscustomobject]@{PNPDeviceID='PCI\SYNTHETIC'}}
 if($ClassName -eq 'Win32_DeviceGuard'){[pscustomobject]@{AvailableSecurityProperties=@(1,3);VirtualizationBasedSecurityStatus=2;SecurityServicesConfigured=@(2);SecurityServicesRunning=@(1)}}
}
$hw=(& "$PSScriptRoot/../source/collectors/pci.ps1")|ConvertFrom-Json
if(!$hw.Dma -or !$hw.HVConfigured -or $hw.HVRunning -or $hw.VBS -ne 2 -or !$hw.AdapterRead -or $hw.Adapters[0] -ne $hw.Instances[0]){throw 'Wrong DeviceGuard or NIC projection'}
'PASS DMA available, VBS running, HVCI configured but inactive, PCI instance join'

# Simulate many unrelated events and targeted reread. Verify that only event
# metadata is returned and that a supplemental read never resets Cut.
$env:NOVA_SOURCE='Microsoft-Windows-Sysmon/Operational'
$env:NOVA_DAYS='7'
function New-LabRecord($id,$rec,$body){
 $o=[pscustomobject]@{Id=$id;RecordId=$rec;TimeCreated=(Get-Date);Body=$body}
 $o|Add-Member -MemberType ScriptMethod -Name ToXml -Value {'<Event><EventData>'+$this.Body+'</EventData></Event>'}
 $o
}
$global:novaLabGuid='{10000000-0000-0000-0000-000000000001}'
$global:novaLabDeny=$false
function Get-WinEvent {param($ListLog,$LogName,[switch]$Oldest,$MaxEvents,$FilterHashtable,$FilterXPath)
 if($ListLog){return 'ok'}
 if($Oldest){return [pscustomobject]@{TimeCreated=(Get-Date).AddDays(-40)}}
 if($FilterXPath){
  if($global:novaLabDeny){throw 'Denied'}
  if($FilterXPath -notlike '*EventID=8*'){return}
  if(!$FilterXPath.Contains($global:novaLabGuid) -or !$FilterXPath.Contains('TargetProcessGuid')){throw 'Wrong XPath'}
  $rec=New-LabRecord 8 15 ('<Data Name="TargetImage">C:\Game\GTA5.exe</Data><Data Name="TargetProcessGuid">'+$global:novaLabGuid+'</Data><Data Name="SourceImage">C:\Lab.exe</Data>')
  $rec;$rec
  return
 }
 if($FilterHashtable.Id -contains 1){
  $account=$env:USERDOMAIN+'\'+$env:USERNAME
  $account=[Environment]::UserDomainName+'\'+[Environment]::UserName
  if($env:OS -eq 'Windows_NT'){$account=[Security.Principal.WindowsIdentity]::GetCurrent().Name}
  New-LabRecord 1 11 ('<Data Name="Image">C:\Game\GTA5.exe</Data><Data Name="User">'+$account+'</Data><Data Name="ProcessGuid">'+$global:novaLabGuid+'</Data>')
 }
 if($FilterHashtable.Id -contains 8){
  $noise=New-LabRecord 8 44 '<Data Name="TargetImage">C:\Other.exe</Data>'
  for($i=0;$i -lt $MaxEvents;$i++){$noise}
 }
 if($FilterHashtable.Id -contains 6){
  New-LabRecord 6 55 ('<Data Name="ImageLoaded">C:\Users\private\example.sys</Data><Data Name="Hashes">SHA256='+('B'*64)+'</Data>')
 }
}
$trace=(& "$PSScriptRoot/../source/collectors/events.ps1")|ConvertFrom-Json
if(!$trace.Cut -or $trace.Recovered -ne 1 -or $trace.RetryError -or $trace.Events.Count -ne 2 -or $trace.Events[1].Record -ne 15){throw 'recovery'}
$global:novaLabDeny=$true
$trace=(& "$PSScriptRoot/../source/collectors/events.ps1")|ConvertFrom-Json
if(!$trace.Cut -or !$trace.RetryError -or $trace.Events.Count -ne 1){throw 'fallback lost events'}
$raw=& "$PSScriptRoot/../source/collectors/drivers.ps1"
$d=$raw|ConvertFrom-Json
if($d.Cut -or $raw -match 'private' -or $d.Events.Count -ne 1 -or $d.Events[0].File -ne 'example.sys' -or $d.Events[0].Hash -ne ('b'*64)){throw 'Sysmon 6'}
'PASS bounded session recovery, deduplication, access denial, Sysmon 6 minimization'
function Get-WinEvent {param($FilterHashtable,$MaxEvents)
 foreach($id in 4663,4660){
  $r=[pscustomobject]@{Id=$id;RecordId=200+$id;TimeCreated=(Get-Date)}
  $r|Add-Member -MemberType ScriptMethod -Name ToXml -Value {
   '<Event><EventData><Data Name="SubjectUserSid">S-1-5-21</Data><Data Name="SubjectLogonId">123</Data><Data Name="HandleId">7</Data><Data Name="ProcessId">42</Data><Data Name="ProcessName">worker.exe</Data><Data Name="ObjectName">C:\Temp\demo.dll</Data><Data Name="AccessMask">0x10000</Data><Data Name="ObjectType">File</Data><Data Name="Secret">private</Data></EventData></Event>'
  }
  $r
 }
}
$env:NOVA_SOURCE='S-1-5-21'
$proj=& "$PSScriptRoot/../source/collectors/deletions.ps1"
if($proj -match 'private' -or ($proj|ConvertFrom-Json).Events.Count -ne 2){throw 'delete projection'}
$env:NOVA_SOURCE='S-1-5-22'
if(((& "$PSScriptRoot/../source/collectors/deletions.ps1")|ConvertFrom-Json).Events.Count){throw 'wrong SID'}
'PASS Security deletion pairs and SID filtering'
$env:NOVA_SOURCE='S-1-5-21'
function Get-WinEvent {param($FilterHashtable,$MaxEvents)
 if($FilterHashtable.Id -eq 4688){
  New-LabRecord 4688 120 '<Data Name="NewProcessName">C:\Lab\GTA5.exe</Data><Data Name="SubjectUserSid">S-1-5-18</Data><Data Name="TargetUserSid">S-1-5-21</Data><Data Name="NewProcessId">0x10</Data><Data Name="TargetLogonId">0x8</Data><Data Name="CommandLine">private</Data>'
 }elseif($FilterHashtable.Id -eq 4689){
  New-LabRecord 4689 121 '<Data Name="SubjectUserSid">S-1-5-21</Data><Data Name="ProcessName">C:\Lab\GTA5.exe</Data><Data Name="SubjectLogonId">0x8</Data><Data Name="ProcessId">0x10</Data>'
  New-LabRecord 4689 122 '<Data Name="SubjectUserSid">S-1-5-22</Data><Data Name="ProcessName">C:\Lab\GTA5.exe</Data>'
  New-LabRecord 4689 123 '<Data Name="SubjectUserSid">S-1-5-21</Data><Data Name="ProcessName">C:\Lab\private.exe</Data>'
 }
}
$raw=& "$PSScriptRoot/../source/collectors/starts.ps1"
$test=$raw|ConvertFrom-Json
if($test.Events.Count -ne 2 -or $raw -match 'private|S-1-5' -or $test.Events[1].Record -ne 121 -or $test.Events[0].PID -ne '0x10' -or $test.Events[1].Channel -ne '0x8'){throw 'account-bound session'}
'PASS Security 4688 / 4689 target SID, logon and exit projection'

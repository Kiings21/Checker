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
 $record=[pscustomobject]@{Id=7;RecordId=112;TimeCreated=(Get-Date)}
 $record|Add-Member -MemberType ScriptMethod -Name ToXml -Value {
   '<Event><EventData><Data Name="Image">C:\Game\GTA5.exe</Data><Data Name="ProcessGuid">test</Data><Data Name="ImageLoaded">C:\Lab.dll</Data><Data Name="Hashes">SHA256='+('a'*64)+'</Data></EventData></Event>'
 }
 $record
}
$env:NOVA_DAYS='7'
$env:NOVA_SOURCE='Microsoft-Windows-Sysmon/Operational'
$trace=(& "$PSScriptRoot/../collectors/events.ps1")|ConvertFrom-Json
if($trace.Events.Count -ne 1 -or $trace.Events[0].Hash -ne ('a'*64) -or $trace.Events[0].Guid -ne 'test' -or $trace.Missing){throw 'Event projection failed'}
$hw=(& "$PSScriptRoot/../collectors/pci.ps1")|ConvertFrom-Json
if($hw.List.Count -ne 1 -or $hw.List[0].ID -ne 'fixture-HardwareIds' -or !$hw.Dma){throw 'PnP projection failed'}
'PASS synthetic PowerShell objects: event XML projection, PnP properties and DMA capability'
function Get-WinEvent {param($FilterHashtable,$MaxEvents)
 $record=[pscustomobject]@{Id=1116;RecordId=18;TimeCreated=(Get-Date)}
 $record|Add-Member -MemberType ScriptMethod -Name ToXml -Value {
   '<Event><EventData><Data Name="Threat Name">GameHack:LAB</Data><Data Name="Path">file:_C:\Game\lab.dll</Data></EventData></Event>'
 }
 $record
}
$d=(& "$PSScriptRoot/../collectors/defender.ps1")|ConvertFrom-Json
if($d.Events.Count -ne 1 -or $d.Events[0].File -ne 'C:\Game\lab.dll'){throw 'defender fields'}
function Get-AuthenticodeSignature {param($LiteralPath)
 if($LiteralPath -ne 'C:\Game\test.dll'){throw 'input'}
 [pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject='lab'}}
}
[Console]::SetIn([System.IO.StringReader]::new('["QzpcR2FtZVx0ZXN0LmRsbA=="]'))
$sign=(& "$PSScriptRoot/../collectors/signatures.ps1")|ConvertFrom-Json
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
$raw=(& "$PSScriptRoot/../collectors/starts.ps1")
$launch=$raw|ConvertFrom-Json
if($launch.Events.Count -ne 1 -or $launch.Events[0].Image -ne 'C:\Game\lab.exe' -or $raw -match 'private|UNKNOWN'){throw '4688 projection'}
'PASS synthetic Security 4688, account isolation and no command line'

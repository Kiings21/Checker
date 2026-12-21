$fallback=$false
$devices=@()
try {
 $devices=@(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { $_.InstanceId -like 'PCI\*' })
} catch { $devices=@() }
if(!$devices.Count){
 $fallback=$true
 $devices=@(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop | Where-Object { $_.Present -eq $true -and $_.DeviceID -like 'PCI\*' })
}
$drivers=@{}
try {
 Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop | Where-Object { $_.DeviceID -like 'PCI\*' } | ForEach-Object {$drivers[$_.DeviceID]=$_}
} catch {}
$items = @(foreach ($dev in $devices) {
 if($fallback){
  $driver=$drivers[$dev.DeviceID]
  [pscustomobject]@{
   Provider=[string]$driver.DriverProviderName; Signed=[string]$driver.IsSigned; Signer=[string]$driver.Signer
   Name=[string]$dev.Name; Class=[string]$dev.PNPClass; Status=[string]$dev.Status
   ID=[string](@($dev.HardwareID)[0]); Compatible=(@($dev.CompatibleID | Sort-Object) -join '|')
   Driver=[string]$driver.DriverVersion; Service=[string]$dev.Service; Problem=[string]$dev.ConfigManagerErrorCode
   Partial=$true
  }
  continue
 }
 $props = @{}
 $bad = $false
 try {
  Get-PnpDeviceProperty -InstanceId $dev.InstanceId -ErrorAction Stop | ForEach-Object { $props[$_.KeyName]=$_.Data }
 } catch { $bad = $true }
 $driver=$drivers[$dev.InstanceId]
 $parent=([string]$props['DEVPKEY_Device_Parent'] -split '\\') | Select-Object -First 2
 $ids = @($props['DEVPKEY_Device_HardwareIds'])
 $compat = @($props['DEVPKEY_Device_CompatibleIds'] | Sort-Object)
 $loc = @($props['DEVPKEY_Device_LocationPaths'])
 [pscustomobject]@{
  Provider=[string]$driver.DriverProviderName; Signed=[string]$driver.IsSigned; Signer=[string]$driver.Signer
  Group=[string]$props['DEVPKEY_Device_ContainerId']
  FirmwareDate=[string]$props['DEVPKEY_Device_FirmwareDate']; Bus=[string]$props['DEVPKEY_Device_BusReportedDeviceDesc']
  Parent=($parent -join '\'); Problem=[string]$props['DEVPKEY_Device_ProblemCode']
  Remapping=[string]$props['DEVPKEY_Device_DmaRemappingPolicy']
  Name=[string]$dev.FriendlyName; Class=[string]$dev.Class; Status=[string]$dev.Status
  ID=[string]$ids[0]; Compatible=($compat -join '|'); Location=[string]$loc[0]
  Driver=[string]$props['DEVPKEY_Device_DriverVersion']; Service=[string]$props['DEVPKEY_Device_Service']
  Firmware=[string]$props['DEVPKEY_Device_FirmwareVersion']; Partial=$bad
 }
})
$adapterRead=$false
$adapters=@()
try{
 $adapters=@(Get-CimInstance -ClassName Win32_NetworkAdapter -ErrorAction Stop | Where-Object { $_.PNPDeviceID -like 'PCI\*' } | ForEach-Object { [string]$_.PNPDeviceID })
 $adapterRead=$true
}catch{}
$instances=@(foreach($dev in $devices){if($fallback){[string]$dev.DeviceID}else{[string]$dev.InstanceId}})
$vbs=$null
$configured=$null
$running=$null
$dma=$null
try {
 $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
 if($null -ne $guard.VirtualizationBasedSecurityStatus){$vbs=[int]$guard.VirtualizationBasedSecurityStatus}
 if($null -ne $guard.SecurityServicesConfigured){$configured=($guard.SecurityServicesConfigured -contains 2)}
 if($null -ne $guard.SecurityServicesRunning){$running=($guard.SecurityServicesRunning -contains 2)}
 if($null -ne $guard.AvailableSecurityProperties){ $dma=($guard.AvailableSecurityProperties -contains 3) }
} catch {}
$board=''
try {
 $mb=Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop | Select-Object -First 1
 $bios=Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop | Select-Object -First 1
 $board=(@($mb.Manufacturer,$mb.Product,$bios.SMBIOSBIOSVersion) | Where-Object {$_}) -join ' / '
} catch {}
[pscustomobject]@{VBS=$vbs;HVConfigured=$configured;HVRunning=$running;Instances=$instances;AdapterRead=$adapterRead;Adapters=$adapters;Fallback=$fallback;List=$items; Dma=$dma;Board=$board} | ConvertTo-Json -Compress -Depth 4

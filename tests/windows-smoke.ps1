# Optional native smoke test. Never starts a scan. Works from a release
# directory (with SHA256SUMS.txt) or with the output of build.cmd.
param([string] $Folder = (Join-Path $PSScriptRoot '..\out'))
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT' -or ![Environment]::Is64BitOperatingSystem) {throw 'Windows x64 required'}
$root=(Resolve-Path -LiteralPath $Folder).Path
$sums=Join-Path $root 'SHA256SUMS.txt'
foreach($name in 'Checker.exe','Admin.exe'){
 $file=Join-Path $root $name
 if(Test-Path -LiteralPath $sums){
    $actual=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if((Get-Content -LiteralPath $sums) -notcontains ($actual+'  '+$name)){throw "Checksum mismatch for $name"}
 }
 $child=Start-Process -FilePath $file -ArgumentList '--self-test' -PassThru
 if(!$child.WaitForExit(30000)){throw "Self-test timeout for $name"}
 $child.Refresh()
 if($child.ExitCode -ne 0){throw "$name self-test returned $($child.ExitCode)"}
 Write-Output "PASS $name --self-test"
}

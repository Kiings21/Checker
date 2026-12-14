$paths = @([Console]::In.ReadToEnd() | ConvertFrom-Json)
$items = @(foreach ($encoded in $paths) {
 $path=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded))
 try {
  $sig=Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
  [pscustomobject]@{Status=[string]$sig.Status;Publisher=[string]$sig.SignerCertificate.Subject}
 } catch {
  [pscustomobject]@{Status='Unavailable';Publisher=''}
 }
})
[pscustomobject]@{Items=$items} | ConvertTo-Json -Compress -Depth 4

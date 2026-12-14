$since=(Get-Date).AddDays(-[int]$env:NOVA_DAYS)
$filter=@{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116;StartTime=$since}
try {$entries=@(Get-WinEvent -FilterHashtable $filter -MaxEvents 2001 -ErrorAction Stop)}
catch {
 if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){ $entries=@() } else {throw}
}
$events=@(foreach($ev in $entries){
 $xml=[xml]$ev.ToXml()
 $d=@{}
 foreach($v in $xml.Event.EventData.Data){if($v.Name){$d[[string]$v.Name]=[string]$v.'#text'}}
 $name=[string]$d['Threat Name']
 if($name -notmatch '(?i)gamehack|gamecheat|cheattool|hacktool|gametool'){continue}
 $file=[string]$d['Path']
 if($file -notmatch '(?i)^file:_?([a-z]:\\[^;]+)$'){continue}
 [pscustomobject]@{ID=1116;Record=$ev.RecordId;When=$ev.TimeCreated.ToUniversalTime().ToString('o');File=$Matches[1];Channel=$name}
})
[pscustomobject]@{Events=$events;Cut=($entries.Count -gt 2000)} | ConvertTo-Json -Compress -Depth 4

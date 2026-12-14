@echo off
setlocal
cd /d "%~dp0"
set GOOS=windows
set GOARCH=amd64
set CGO_ENABLED=0
set GOTOOLCHAIN=local
if not exist out\admin mkdir out\admin
go vet -buildvcs=false -mod=vendor ./... || exit /b 1
go test -buildvcs=false -mod=vendor ./... || exit /b 1
go build -buildvcs=false -mod=vendor -trimpath -ldflags="-s -w -H=windowsgui" -o "out\Nova RP.exe" . || exit /b 1
go build -buildvcs=false -mod=vendor -trimpath -ldflags="-s -w" -o "out\admin\rules.exe" ./cmd/rules || exit /b 1
echo OK

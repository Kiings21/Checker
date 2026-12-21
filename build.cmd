@echo off
cd /d "%~dp0"
set GOOS=windows
set GOARCH=amd64
set CGO_ENABLED=0
set GOTOOLCHAIN=local
if not exist out mkdir out
go vet -buildvcs=false -mod=vendor ./... || exit /b 1
go build -buildvcs=false -mod=vendor -trimpath -ldflags="-s -w -H=windowsgui" -o out/Checker.exe ./source || exit /b 1
go build -tags analyst -buildvcs=false -mod=vendor -trimpath -ldflags="-s -w -H=windowsgui" -o out/Admin.exe ./source || exit /b 1
go build -buildvcs=false -mod=vendor -trimpath -ldflags="-s -w" -o out/rules.exe ./source/cmd/rules || exit /b 1

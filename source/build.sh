#!/bin/sh
set -eu
cd "$(dirname "$0")"
export CGO_ENABLED=0 GOARCH=amd64 GOOS=windows GOTOOLCHAIN=local
mkdir -p out/admin
go vet -buildvcs=false -mod=vendor ./...
go build -buildvcs=false -mod=vendor -trimpath -ldflags="-s -w -H=windowsgui" -o "out/Nova RP.exe" .
go build -buildvcs=false -mod=vendor -trimpath -ldflags="-s -w" -o "out/admin/rules.exe" ./cmd/rules

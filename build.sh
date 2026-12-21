#!/bin/sh
set -eu
cd "$(dirname "$0")"
export CGO_ENABLED=0 GOARCH=amd64 GOOS=windows GOTOOLCHAIN=local
mkdir -p out
go vet -buildvcs=false -mod=vendor ./...
for pair in 'player Checker' 'admin Admin'; do
 set -- $pair
 tags=player; if [ "$1" = admin ]; then tags=analyst; fi
 go build -tags "$tags" -buildvcs=false -mod=vendor -trimpath -ldflags="-s -w -H=windowsgui" -o out/$2.exe ./source
done
go build -buildvcs=false -mod=vendor -trimpath -ldflags="-s -w" -o out/rules.exe ./source/cmd/rules

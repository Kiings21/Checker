#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
go version
go vet -buildvcs=false ./...
GOOS=windows GOARCH=amd64 go vet -buildvcs=false ./...
go test -buildvcs=false -race -v -count=1 ./...
node --check ui/ui.js
pwsh -NoProfile -File tests/collectors.ps1
python3 tests/ui.py
echo 'PASS Linux checks'

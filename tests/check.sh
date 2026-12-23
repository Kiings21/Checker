#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
go version
go vet -buildvcs=false ./...
GOOS=windows GOARCH=amd64 go vet -buildvcs=false ./...
go test -buildvcs=false -race -v -count=1 ./...
node --check source/ui/ui.js
node --check source/ui/studio.js
node --check source/ui/motion.js
node --check source/ui/review.js
node tests/investigation.js
pwsh -NoProfile -File tests/collectors.ps1
(cd source && python3 ../tests/ui.py)
echo 'PASS Linux checks'

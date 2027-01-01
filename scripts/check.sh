#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(cat VERSION)
python3 -B scripts/check_public.py
python3 -B scripts/test_site_build.py
go test -race -count=1 ./mac ./internal/... ./cmd/... ./desktop/Agent
go vet ./mac ./internal/... ./cmd/... ./desktop/Agent
make -C route test
./desktop/build.sh
./desktop/test.sh
python3 -B scripts/check_public.py "desktop/build/$version/Roamfin.app"

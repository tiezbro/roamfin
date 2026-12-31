#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-}
if [[ -z "$out" || "$out" != /* || -e "$out" ]]; then
    echo 'Require a new absolute output directory' >&2; exit 1
fi
mkdir -m 700 "$out"
for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$out/roamfin-rules-linux-$arch" ./cmd/roamfin-rules
done
python3 - "$out" <<'PY2'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1])
artifacts=[]
for arch in ('amd64','arm64'):
    f=p/f'roamfin-rules-linux-{arch}'
    data=f.read_bytes()
    if data[:4]!=b'\x7fELF' or data[4:6]!=b'\x02\x01' or int.from_bytes(data[18:20],'little')!={'amd64':62,'arm64':183}[arch]:
        raise SystemExit('unexpected Linux ELF artifact')
    artifacts.append({'architecture':arch,'file':f.name,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)})
(p/'manifest.json').write_text(json.dumps({'schema':1,'artifacts':artifacts},separators=(',',':')))
PY2

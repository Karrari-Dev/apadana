#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 3 || ! $2 =~ ^[0-9a-f]{64}$ ]]; then
  echo 'usage: build-panel-release.sh source.tar expected-sha256 new-output-directory' >&2
  exit 2
fi
archive=$(realpath -e -- "$1")
expected=$2
output=$(realpath -m -- "$3")
if [[ -e $output || -L $output ]]; then
  echo 'output directory already exists' >&2
  exit 2
fi
actual=$(sha256sum -- "$archive")
[[ ${actual%% *} == "$expected" ]] || { echo 'source checksum mismatch' >&2; exit 1; }
commit=$(git get-tar-commit-id < "$archive")
[[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo 'missing archive commit' >&2; exit 1; }

work=$(mktemp -d -- "${TMPDIR:-/tmp}/apadana-build.XXXXXXXX")
publish=''
cleanup() {
  if [[ -n $publish ]]; then rm -rf -- "$publish"; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$work/source" "$work/home" "$work/tmp"
export HOME="$work/home" TMPDIR="$work/tmp" GOCACHE="$work/go-build" GOMODCACHE="$work/go-mod"
export npm_config_cache="$work/npm-cache" NEXT_TELEMETRY_DISABLED=1
export GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off GOFLAGS=-modcacherw
tar -xf "$archive" --no-same-owner -C "$work/source"
cd "$work/source"
required=$(awk '$1 == "go" {print "go" $2; exit}' go.mod)
[[ $(go env GOVERSION) == "$required" ]] || { echo "expected $required" >&2; exit 1; }
export APADANA_BUILD_COMMIT="$commit"
version=$(cat VERSION)
(
  cd web
  npm ci --no-audit --no-fund
  grep -R -l fonts.googleapis.com node_modules/next | while IFS= read -r fontfile; do sed -i 's#https://fonts.googleapis.com#https://fonts.loli.net#g' "$fontfile"; done
  npm run build:static
)
python3 scripts/embed-approved-ui.py
publish=$(mktemp -d -- "$(dirname -- "$output")/.apadana-release.XXXXXXXX")
go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.sourceCommit=$commit" -o "$publish/apadana-panel" ./cmd/apadana-panel
go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w" -o "$publish/apadana-agent" ./cmd/apadana-agent
[[ $("$publish/apadana-panel" version) == "apadana-panel $version ($commit)" ]]
cd "$publish"
sha256sum apadana-panel > SHA256SUMS
binary_hash=$(cut -d ' ' -f 1 SHA256SUMS)
python3 - "$version" "$expected" "$commit" "$binary_hash" <<'PY'
import json
import sys

version, build_id, commit, sha256 = sys.argv[1:]
with open("release.json", "x", encoding="utf-8") as f:
    json.dump(dict(schema_version=1, version=version, build_id=build_id, commit=commit, sha256=sha256), f)
    f.write("\n")
PY
cd /
mv -Tn -- "$publish" "$output"
[[ ! -d $publish ]] || { echo 'output directory changed while building' >&2; exit 1; }
publish=''
printf 'panel %s source %s sha256 %s\n' "$version" "$commit" "$binary_hash"

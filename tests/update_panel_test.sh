#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${APADANA_CLI:-$root/scripts/apadana}
exec unshare --user --map-root-user --mount --net bash -s "$cli" <<'RIG'
set -euo pipefail
cli=$1
for d in /opt /root /usr/local/bin /var/lib /etc/systemd/system /tmp; do mount -t tmpfs rig "$d"; done
systemctl() { return 0; }
sleep() { :; }
source "$cli"
role() { printf '%s\n' panel; }
need_root() { :; }
runuser() { shift 3; "$@"; }
pg_tool() { printf '%s\n' "/tmp/pg/$1"; }
health() { grep -q "echo old" /opt/apadana/bin/apadana-panel; }
mkdir -p /tmp/pg
printf '#!/bin/sh\n[ -e /tmp/pg/dump-fails ] && exit 1\necho "SELECT 1; -- preimage"\n' > /tmp/pg/pg_dump
printf '#!/bin/sh\ncat > /tmp/pg/restored.sql\n' > /tmp/pg/psql
chmod 755 /tmp/pg/pg_dump /tmp/pg/psql
mkdir -p /opt/apadana/bin /var/lib/apadana/install
printf '#!/bin/sh\necho old\n' > /opt/apadana/bin/apadana-panel
printf '#!/bin/sh\necho agent\n' > /opt/apadana/bin/apadana-agent
chmod 755 /opt/apadana/bin/*
python3 - <<'PY'
import base64, json, pathlib
body = base64.b64encode(json.dumps({"revision": 4, "release": {"sha256": "0" * 64}}).encode()).decode()
pathlib.Path("/var/lib/apadana/install/ownership.json").write_text(json.dumps({"body": body}))
PY
release() {
  local dir=$1 refresh=$2
  mkdir -p "$dir"
  cat > "$dir/apadana-panel" <<SH
#!/bin/sh
case \$1 in
  install-refresh) [ $refresh = ok ] || exit 1; cp "\$0" /opt/apadana/bin/apadana-panel ;;
  install-migrate) exit 1 ;;
esac
SH
  printf '#!/bin/sh\necho agent\n' > "$dir/apadana-agent"
  chmod 755 "$dir/apadana-panel" "$dir/apadana-agent"
  printf '{"schema_version": 1, "sha256": "%s"}\n' "$(sha256sum "$dir/apadana-panel" | cut -d' ' -f1)" > "$dir/release.json"
}
release /tmp/refused no
touch /tmp/pg/dump-fails
out=$( (cmd_update --local /tmp/refused) 2>&1 || true)
grep -q "snapshot could not be taken. Nothing was changed" <<<"$out" || { echo "fail: a failed snapshot did not stop the update: $out"; exit 1; }
grep -q "echo old" /opt/apadana/bin/apadana-panel || { echo "fail: a failed snapshot changed the panel"; exit 1; }
ls -d /root/apadana-pre-update.* >/dev/null 2>&1 && { echo "fail: a failed snapshot was left behind"; exit 1; }
rm /tmp/pg/dump-fails
out=$( (cmd_update --local /tmp/refused) 2>&1 || true)
grep -q "previous version was restored and answers" <<<"$out" || { echo "fail: a refused refresh was not rolled back: $out"; exit 1; }
grep -q "echo old" /opt/apadana/bin/apadana-panel || { echo "fail: a refused refresh changed the panel"; exit 1; }
[[ ! -e /tmp/pg/restored.sql ]] || { echo "fail: the database was restored although the migration never started"; exit 1; }
release /tmp/placed ok
out=$( (cmd_update --local /tmp/placed) 2>&1 || true)
grep -q "previous version was restored and answers" <<<"$out" || { echo "fail: a failed migration was not rolled back: $out"; exit 1; }
grep -q "echo old" /opt/apadana/bin/apadana-panel || { echo "fail: the old panel was not restored after a failed migration"; exit 1; }
grep -q "preimage" /tmp/pg/restored.sql 2>/dev/null || { echo "fail: the database preimage was not restored after the migration started"; exit 1; }
ls -d /root/apadana-pre-update.* >/dev/null 2>&1 && { echo "fail: a confirmed rollback left its snapshot"; exit 1; }
echo "panel update rig ok"
RIG

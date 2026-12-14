#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${APADANA_CLI:-$root/scripts/apadana}
exec unshare --user --map-root-user --mount bash -s "$cli" <<'RIG'
set -euo pipefail
cli=$1
for d in /opt /root /usr/local/bin /var/lib /etc/systemd/system; do mount -t tmpfs rig "$d"; done
state=$(mktemp -d)
touch /etc/systemd/system/apadana-agent.service
systemctl() {
  case $1 in
    start)
      [[ -f $state/active ]] && return 0
      grep -q BROKEN /opt/apadana/bin/apadana-agent && return 1
      sha256sum < /opt/apadana/bin/apadana-agent > "$state/running"; touch "$state/active" ;;
    stop) rm -f "$state/active" ;;
    restart) systemctl stop "$2"; systemctl start "$2" ;;
    is-active) [[ -f $state/active ]] ;;
    *) return 0 ;;
  esac
}
release() {
  local dir=$1 agent=$2
  mkdir -p "$dir"
  printf '#!/bin/sh\necho panel\n' > "$dir/apadana-panel"
  chmod 755 "$dir/apadana-panel"
  printf '#!/bin/sh\necho %s\n' "$agent" > "$dir/apadana-agent"
  printf '{"schema_version": 1, "sha256": "%s"}\n' "$(sha256sum "$dir/apadana-panel" | cut -d' ' -f1)" > "$dir/release.json"
}
source "$cli"
role() { printf '%s\n' node; }
need_root() { :; }
mkdir -p /opt/apadana/bin
printf '#!/bin/sh\necho old\n' > /opt/apadana/bin/apadana-agent
old=$(sha256sum < /opt/apadana/bin/apadana-agent)
systemctl start apadana-agent.service
release /tmp/next new-agent
(cmd_update --local /tmp/next) >/dev/null
want=$(sha256sum < /tmp/next/apadana-agent)
if [[ $(cat "$state/running") != "$want" ]]; then
  echo "fail: after update the old agent is still the running one"; exit 1
fi
release /tmp/broken BROKEN
if (cmd_update --local /tmp/broken) >/dev/null 2>&1; then
  echo "fail: a broken agent passed the health check"; exit 1
fi
if [[ $(cat "$state/running") != "$want" || $(sha256sum < /opt/apadana/bin/apadana-agent) != "$want" ]]; then
  echo "fail: the broken agent was not rolled back"; exit 1
fi
ls /opt/apadana/bin | grep -q '\.new$' && { echo "fail: a .new file was left"; exit 1; }
echo "update rig ok"
RIG

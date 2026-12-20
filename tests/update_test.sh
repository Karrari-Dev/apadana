#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${APADANA_CLI:-$root/scripts/apadana}
exec unshare --user --map-root-user --mount bash -s "$cli" <<'RIG'
set -euo pipefail
cli=$1
for d in /opt /root /usr/local/bin /var/lib /etc/systemd/system; do mount -t tmpfs rig "$d"; done
state=$(mktemp -d)
trap 'rm -rf "$state"' EXIT
touch /etc/systemd/system/apadana-agent.service
sleep() { :; }
systemctl() {
  case $1 in
    start)
      [[ -f $state/active ]] && return 0
      grep -q BROKEN /opt/apadana/bin/apadana-agent && return 1
      rm -f "$state/checks"
      sha256sum < /opt/apadana/bin/apadana-agent > "$state/running"; touch "$state/active" ;;
    stop) rm -f "$state/active" "$state/checks" ;;
    restart) systemctl stop "$2"; systemctl start "$2" ;;
    is-active)
      [[ -f $state/active ]] || return 1
      if grep -q FLAKY /opt/apadana/bin/apadana-agent; then
        local n=0
        [[ -f $state/checks ]] && n=$(cat "$state/checks")
        n=$((n + 1))
        printf '%s
' "$n" > "$state/checks"
        if [[ $n -ge 2 ]]; then
          rm -f "$state/active"
          return 1
        fi
      fi
      return 0 ;;
    *) return 0 ;;
  esac
}
release() {
  local dir=$1 agent=$2
  rm -rf "$dir"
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
release "$state/next" new-agent
(cmd_update --local "$state/next") >/dev/null
want=$(sha256sum < "$state/next/apadana-agent")
if [[ $(cat "$state/running") != "$want" ]]; then
  echo "fail: after update the old agent is still the running one"; exit 1
fi
[[ ! -e /opt/apadana/bin/apadana-panel ]] || { echo "fail: node update installed apadana-panel"; exit 1; }
release "$state/broken" BROKEN
if (cmd_update --local "$state/broken") >/dev/null 2>&1; then
  echo "fail: a broken agent passed the health check"; exit 1
fi
if [[ $(cat "$state/running") != "$want" || $(sha256sum < /opt/apadana/bin/apadana-agent) != "$want" ]]; then
  echo "fail: the broken agent was not rolled back"; exit 1
fi
release "$state/flaky" FLAKY
if (cmd_update --local "$state/flaky") >/dev/null 2>&1; then
  echo "fail: an agent that crashed during settle passed the health check"; exit 1
fi
if [[ $(cat "$state/running") != "$want" || $(sha256sum < /opt/apadana/bin/apadana-agent) != "$want" ]]; then
  echo "fail: the flaky agent was not rolled back"; exit 1
fi
ls /opt/apadana/bin | grep -q '\.new$' && { echo "fail: a .new file was left"; exit 1; }
printf '#!/bin/sh\necho old-cli\n' > /usr/local/bin/apadana
chmod 0755 /usr/local/bin/apadana
cli_hash=$(sha256sum < /usr/local/bin/apadana)
printf '#!/bin/sh\necho new-cli\n' > "$state/broken/apadana"
chmod 0755 "$state/broken/apadana"
if (APADANA_UPDATE_TREE="$state/bootstrap" cmd_update --local "$state/broken") >/dev/null 2>&1; then
  echo "fail: an update with a broken agent reported success"; exit 1
fi
[[ $(sha256sum < /usr/local/bin/apadana) == "$cli_hash" ]] || { echo "fail: rollback did not restore the previous CLI"; exit 1; }
rm /usr/local/bin/apadana
if (APADANA_UPDATE_TREE="$state/bootstrap" cmd_update --local "$state/broken") >/dev/null 2>&1; then
  echo "fail: a failed first CLI installation reported success"; exit 1
fi
[[ ! -e /usr/local/bin/apadana ]] || { echo "fail: rollback left a newly installed CLI behind"; exit 1; }
echo "update rig ok"
RIG

#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
installer=${APADANA_INSTALLER:-$root/install.sh}
exec unshare --user --map-root-user --mount bash -s "$installer" "$root/scripts/apadana" <<'RIG'
set -euo pipefail
installer=$1
for d in /opt /root /usr/local/bin /var/lib /etc/systemd/system; do mount -t tmpfs rig "$d"; done
state=$(mktemp -d)
listen() { printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >> "$state/listen"; }
ss() {
  [[ -f $state/listen ]] || return 0
  while read -r proto port pid unit; do
    if [[ $pid == - ]]; then
      printf '%s UNCONN 0 0 0.0.0.0:%s 0.0.0.0:*\n' "$proto" "$port"
    else
      printf '%s LISTEN 0 0 0.0.0.0:%s 0.0.0.0:* users:(("d",pid=%s,fd=3))\n' "$proto" "$port" "$pid"
    fi
  done < "$state/listen"
}
ps() { awk -v p="${@: -1}" '$3 == p {print $4; exit}' "$state/listen"; }
systemctl() {
  case $1 in
    stop) [[ -f $state/listen ]] && { awk -v u="$2" '$4 != u' "$state/listen" > "$state/l2"; mv "$state/l2" "$state/listen"; }; echo "$2" >> "$state/stopped" ;;
    is-active) [[ $2 == --quiet ]] && shift; grep -q " $2\$" "$state/listen" 2>/dev/null ;;
    *) return 0 ;;
  esac
}
source "$installer"
APADANA_CLI_SOURCE=$2
bits=$(mktemp -d)
printf '#!/bin/sh\necho installed > /var/lib/agent-ran\n' > "$bits/apadana-agent"
printf '#!/bin/sh\n' > "$bits/apadana-panel"
chmod 755 "$bits"/*
parse_args node --panel-url https://panel.example:8443 --token "$(printf 'a%.0s' $(seq 64))"
listen udp 1194 101 apadana-node-openvpn.service
listen tcp 4443 102 apadana-node-ocserv.service
listen udp 51821 - apadana-node-wg.service
out=$( (run_node "$bits") 2>&1 ) || { echo "fail: a re-run stopped on ports held by our own units: $out"; exit 1; }
[[ -f /var/lib/agent-ran ]] || { echo "fail: the node install did not run"; exit 1; }
for u in apadana-node-openvpn.service apadana-node-ocserv.service apadana-node-wg.service; do
  grep -qx "$u" "$state/stopped" || { echo "fail: $u was not stopped"; exit 1; }
done
rm -f /var/lib/agent-ran "$state/stopped" "$state/listen"
listen tcp 4443 201 nginx.service
listen udp 1194 101 apadana-node-openvpn.service
out=$( (run_node "$bits") 2>&1 ) && { echo "fail: a port held by another program was taken over"; exit 1; }
grep -q "port 4443 is already in use" <<<"$out" || { echo "fail: wrong refusal: $out"; exit 1; }
[[ -f $state/stopped ]] && { echo "fail: units were stopped before a foreign port refused the install: $(cat "$state/stopped")"; exit 1; }
[[ -f /var/lib/agent-ran ]] && { echo "fail: install ran with a foreign port in use"; exit 1; }
echo "node re-run rig ok"
RIG

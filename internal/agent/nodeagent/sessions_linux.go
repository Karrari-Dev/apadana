//go:build linux

package nodeagent

import (
	"fmt"
	"os"
	"path/filepath"
)

func writeAccountCap(username string, ceiling, elsewhere int) error {
	dir := filepath.Join(stateDir, "account-cap")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, username)
	if ceiling <= 0 {
		err := os.Remove(path)
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if elsewhere < 0 {
		elsewhere = 0
	}
	return writeChanged(path, []byte(fmt.Sprintf("%d\n%d\n", ceiling, elsewhere)), 0600)
}

func writeNodeSessionScripts() error {
	cisco := filepath.Join(stateDir, "ocserv")
	l2tpDir := filepath.Join(stateDir, "l2tp")
	if err := os.MkdirAll(cisco, 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(l2tpDir, 0700); err != nil {
		return err
	}
	files := map[string]string{
		filepath.Join(cisco, "connect"):        nodeCiscoUp,
		filepath.Join(cisco, "disconnect"):     nodeCiscoDown,
		filepath.Join(l2tpDir, "session-up"):   nodeL2TPUp,
		filepath.Join(l2tpDir, "session-down"): nodeL2TPDown,
	}
	for path, body := range files {
		if err := os.WriteFile(path, []byte(body), 0700); err != nil {
			return err
		}
	}
	return nil
}

func countLiveFiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			n++
		}
	}
	return n
}

const nodeCiscoDown = `#!/bin/sh
set -eu
name=${USERNAME-}
id=${ID-}
case "$name" in
*[!A-Za-z0-9_-]*|""|?|??) exit 0 ;;
esac
case "$id" in
*[!0-9]*|"") exit 0 ;;
esac
up=${STATS_BYTES_IN-}
down=${STATS_BYTES_OUT-}
case "$up$down" in
''|*[!0-9]*) ;;
*)
if [ -n "$up" ] && [ -n "$down" ]; then
mkdir -p /var/lib/apadana/node/final
printf '%s %s %s %s\n' "$name" "anyconnect:$id" "$up" "$down" > "/var/lib/apadana/node/final/.anyconnect-$id"
mv -f "/var/lib/apadana/node/final/.anyconnect-$id" "/var/lib/apadana/node/final/anyconnect-$id"
fi
;;
esac
rm -f "/var/lib/apadana/node/ocserv/live/$name/$id"
agent=/opt/apadana/bin/apadana-agent
if [ ! -x "$agent" ]; then
agent=$(command -v apadana-agent 2>/dev/null || true)
fi
if [ -n "$agent" ]; then
"$agent" seat drop "$name" anyconnect "$id" || true
fi
exit 0
`

const nodeL2TPUp = `#!/bin/sh
set -eu
if [ -f /var/lib/apadana/node/runtime.deny ]; then
logger -t apadana-seat -- "seat user=$(printf '%s' "${PEERNAME-}" | tr -cd 'A-Za-z0-9_-') protocol=l2tp_ipsec refused: the panel cannot reach this node" 2>/dev/null || true
exit 1
fi
name=${PEERNAME-}
case "$name" in
*[!A-Za-z0-9_-]*|""|?|??) exit 0 ;;
esac
live=/var/lib/apadana/node/l2tp/live/$name
mkdir -p "$live" /var/lib/apadana/node
exec 8>/var/lib/apadana/node/session.lock
flock -w 3 8
n=0
for slot in "$live"/*; do
[ -f "$slot" ] || continue
pid=$(basename -- "$slot")
case "$pid" in
*[!0-9]*) rm -f "$slot"; continue ;;
esac
if kill -0 "$pid" 2>/dev/null; then
n=$((n+1))
else
rm -f "$slot"
fi
done
who=$name
` + openVPNLiveCount + `n=$((n+${counted:-0}))
for slot in /var/lib/apadana/node/ocserv/live/"$name"/* /var/lib/apadana/node/wireguard/live/"$name"/*; do
[ -f "$slot" ] || continue
n=$((n+1))
done
capfile=/var/lib/apadana/node/account-cap/$name
if [ -f "$capfile" ]; then
cap=$(sed -n '1p' "$capfile" | tr -cd 0123456789)
other=$(sed -n '2p' "$capfile" | tr -cd 0123456789)
other=${other:-0}
case "$cap" in
''|*[!0-9]*|0*) ;;
*)
if [ $((n+other)) -ge "$cap" ]; then
logger -t apadana-seat -- "seat user=$name protocol=l2tp_ipsec refused: connection limit reached (this node $n, other nodes $other, cap $cap)" 2>/dev/null || true
kill "$PPID" 2>/dev/null || true
exit 0
fi
;;
esac
fi
agent=/opt/apadana/bin/apadana-agent
if [ ! -x "$agent" ]; then
agent=$(command -v apadana-agent 2>/dev/null || true)
fi
if [ -z "$agent" ]; then
kill "$PPID" 2>/dev/null || true
exit 0
fi
"$agent" seat "$name" l2tp "$PPID"
status=$?
if [ "$status" -ne 0 ]; then
kill "$PPID" 2>/dev/null || true
exit 0
fi
printf '%s\n' "${IFNAME:-}" > "$live/$PPID"
chmod 0600 "$live/$PPID"
exit 0
`

const nodeL2TPDown = `#!/bin/sh
set -eu
name=${PEERNAME-}
case "$name" in
*[!A-Za-z0-9_-]*|""|?|??) exit 0 ;;
esac
up=${BYTES_RCVD-}
down=${BYTES_SENT-}
case "$up$down" in
''|*[!0-9]*) ;;
*)
if [ -n "$up" ] && [ -n "$down" ]; then
mkdir -p /var/lib/apadana/node/final
printf '%s %s %s %s\n' "$name" "l2tp:$PPID" "$up" "$down" > "/var/lib/apadana/node/final/.l2tp-$PPID"
mv -f "/var/lib/apadana/node/final/.l2tp-$PPID" "/var/lib/apadana/node/final/l2tp-$PPID"
fi
;;
esac
rm -f "/var/lib/apadana/node/l2tp/live/$name/$PPID"
agent=/opt/apadana/bin/apadana-agent
if [ ! -x "$agent" ]; then
agent=$(command -v apadana-agent 2>/dev/null || true)
fi
if [ -n "$agent" ]; then
"$agent" seat drop "$name" l2tp "$PPID" || true
fi
exit 0
`

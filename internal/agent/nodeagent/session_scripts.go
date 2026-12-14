package nodeagent

import "strings"

func ciscoDisconnectDone(exitOK bool, output string, listed bool) bool {
	if exitOK {
		return true
	}
	text := strings.ToLower(output)
	if strings.Contains(text, "not found") || strings.Contains(text, "no such") || strings.Contains(text, "not connected") {
		return true
	}
	return !listed
}

const nodeOpenVPNAuth = `#!/bin/sh
set -eu
user=$(sed -n '1p' "$1")
case "$user" in
*[!A-Za-z0-9_-]*|"") exit 1 ;;
esac
if [ -f /var/lib/apadana/node/runtime.deny ]; then
logger -t apadana-seat -- "seat user=$user protocol=openvpn refused: the panel cannot reach this node" 2>/dev/null || true
exit 1
fi
mkdir -p /var/lib/apadana/node
exec 8>/var/lib/apadana/node/session.lock
flock -w 3 8
local=0
who=$user
` + openVPNLiveCount + `local=${counted:-0}
for slot in /var/lib/apadana/node/ocserv/live/"$user"/* /var/lib/apadana/node/l2tp/live/"$user"/* /var/lib/apadana/node/wireguard/live/"$user"/*; do
[ -f "$slot" ] || continue
local=$((local+1))
done
serial=${tls_serial_0-}
current=/var/lib/apadana/node/openvpn/clients/$user.serial
if [ -n "$serial" ] && [ -f "$current" ]; then
want=$(tr -cd 0123456789 < "$current")
if [ -n "$want" ] && [ "$serial" != "$want" ]; then
exit 1
fi
fi
have=0
filecap=0
fileother=0
capfile=/var/lib/apadana/node/account-cap/$user
if [ -f "$capfile" ]; then
have=1
filecap=$(sed -n '1p' "$capfile" | tr -cd 0123456789)
fileother=$(sed -n '2p' "$capfile" | tr -cd 0123456789)
filecap=${filecap:-0}
fileother=${fileother:-0}
fi
verdict=$(awk -v u="$user" -v local="$local" -v have="$have" -v filecap="$filecap" -v fileother="$fileother" '
BEGIN { FS="\t" }
FILENAME==ARGV[1] { if(FNR==2){p=$0; encoded=p; gsub(/%/,"%25",encoded); gsub(/\t/,"%09",encoded)}; next }
p!="" && ("x" $1)==("x" u) && ((NF==4 && ("x" $2)==("x" p)) || (NF==5 && $5=="apv2" && ("x" $2)==("x" encoded))) {cap=$3; other=$4; ok=1}
END { if(ok!=1){print "bad";exit 0} if(have==1){ cap=filecap; other=fileother } if(cap>0 && local+other>=cap){print "limit " cap+0 " " other+0;exit 0} print "ok" }
' "$1" /var/lib/apadana/node/openvpn/users) || exit 1
case "$verdict" in
ok) exit 0 ;;
limit*)
cap=${verdict#limit }
cap=${cap%% *}
logger -t apadana-seat -- "seat user=$user protocol=openvpn refused: connection limit reached (this node $local, other nodes ${verdict##* }, cap $cap)" 2>/dev/null || true
exit 1 ;;
esac
exit 1
`

const nodeOpenVPNConnect = `#!/bin/sh
set -eu
user=${common_name:-}
ip=${ifconfig_pool_remote_ip:-}
case "$user" in
*[!A-Za-z0-9_-]*|"") exit 1 ;;
esac
case "$ip" in
*.*.*.*) ;;
*) exit 1 ;;
esac
token=$(printf '%s' "$ip" | tr '.' 'x')
agent=/opt/apadana/bin/apadana-agent
if [ ! -x "$agent" ]; then
agent=$(command -v apadana-agent 2>/dev/null || true)
fi
if [ -z "$agent" ]; then exit 1; fi
"$agent" seat "$user" openvpn "$token"
status=$?
if [ "$status" -ne 0 ]; then exit 1; fi
mkdir -p /var/lib/apadana/node/openvpn/fresh
printf '%s\n' "$user" > "/var/lib/apadana/node/openvpn/fresh/.$token"
mv -f "/var/lib/apadana/node/openvpn/fresh/.$token" "/var/lib/apadana/node/openvpn/fresh/$token"
exit 0
`

const nodeOpenVPNDisconnect = `#!/bin/sh
set -eu
user=${common_name:-}
ip=${ifconfig_pool_remote_ip:-}
case "$user" in
*[!A-Za-z0-9_-]*|"") exit 0 ;;
esac
case "$ip" in
*.*.*.*) ;;
*) exit 0 ;;
esac
token=$(printf '%s' "$ip" | tr '.' 'x')
up=${bytes_received:-}
down=${bytes_sent:-}
since=${time_unix:-}
case "$up$down$since" in
''|*[!0-9]*) ;;
*)
if [ -n "$up" ] && [ -n "$down" ] && [ -n "$since" ]; then
mkdir -p /var/lib/apadana/node/final
printf '%s %s %s %s\n' "$user" "openvpn:$token:$since" "$up" "$down" > "/var/lib/apadana/node/final/.openvpn-$token-$since"
mv -f "/var/lib/apadana/node/final/.openvpn-$token-$since" "/var/lib/apadana/node/final/openvpn-$token-$since"
fi
;;
esac
agent=/opt/apadana/bin/apadana-agent
if [ ! -x "$agent" ]; then
agent=$(command -v apadana-agent 2>/dev/null || true)
fi
rm -f "/var/lib/apadana/node/openvpn/fresh/$token"
mkdir -p /var/lib/apadana/node/openvpn/gone
printf '%s\n' "${time_unix:-}" > "/var/lib/apadana/node/openvpn/gone/$token"
if [ -n "$agent" ]; then
"$agent" seat drop "$user" openvpn "$token" || true
fi
exit 0
`

const nodeCiscoUp = `#!/bin/sh
set -eu
if [ -f /var/lib/apadana/node/runtime.deny ]; then
logger -t apadana-seat -- "seat user=$(printf '%s' "${USERNAME-}" | tr -cd 'A-Za-z0-9_-') protocol=anyconnect refused: the panel cannot reach this node" 2>/dev/null || true
exit 1
fi
name=${USERNAME-}
case "$name" in
*[!A-Za-z0-9_-]*|""|?|??) exit 0 ;;
esac
id=${ID-}
case "$id" in
""|*[!0-9]*) exit 1 ;;
esac
capfile=/var/lib/apadana/node/account-cap/$name
cap=""
other=0
if [ -f "$capfile" ]; then
cap=$(sed -n '1p' "$capfile" | tr -cd 0123456789)
other=$(sed -n '2p' "$capfile" | tr -cd 0123456789)
other=${other:-0}
fi
limit=0
case "$cap" in
''|*[!0-9]*|0*) limit=0 ;;
*) limit=1 ;;
esac
mkdir -p /var/lib/apadana/node
exec 8>/var/lib/apadana/node/session.lock
flock -w 3 8
n=0
who=$name
` + openVPNLiveCount + `n=$((n+${counted:-0}))
live=/var/lib/apadana/node/ocserv/live/$name
mkdir -p "$live"
for slot in "$live"/*; do
[ -f "$slot" ] || continue
if [ "$(basename -- "$slot")" = "$id" ]; then
continue
fi
n=$((n+1))
done
for slot in /var/lib/apadana/node/l2tp/live/"$name"/* /var/lib/apadana/node/wireguard/live/"$name"/*; do
[ -f "$slot" ] || continue
n=$((n+1))
done
if [ "$limit" = 1 ] && [ $((n+other)) -ge "$cap" ]; then
logger -t apadana-seat -- "seat user=$name protocol=anyconnect refused: connection limit reached (this node $n, other nodes $other, cap $cap)" 2>/dev/null || true
exit 1
fi
agent=/opt/apadana/bin/apadana-agent
if [ ! -x "$agent" ]; then
agent=$(command -v apadana-agent 2>/dev/null || true)
fi
if [ -z "$agent" ]; then exit 1; fi
"$agent" seat "$name" anyconnect "$id"
status=$?
if [ "$status" -ne 0 ]; then exit 1; fi
printf '%s\n' "$id" > "$live/$id"
chmod 0600 "$live/$id"
exit 0
`

const openVPNLiveCount = `st=/var/lib/apadana/node/openvpn/status.log
counted=0
if [ -f "$st" ]; then
while IFS=' ' read -r vip since; do
[ -n "$vip" ] || continue
gone=/var/lib/apadana/node/openvpn/gone/$(printf '%s' "$vip" | tr '.' 'x')
if [ -n "$since" ] && [ -f "$gone" ] && [ "$(cat "$gone" 2>/dev/null)" = "$since" ]; then
continue
fi
counted=$((counted+1))
done <<VIPS
$(awk -F, -v u="$who" '$1=="HEADER" && $2=="CLIENT_LIST" {for(i=3;i<=NF;i++){if($i=="Virtual Address")v=i-1; if($i=="Connected Since (time_t)")t=i-1}} $1=="CLIENT_LIST" && $2==u && v && t && $v!="" {print $v" "$t}' "$st")
VIPS
fi
`

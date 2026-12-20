package l2tp

import (
	"apadana.local/apadana/internal/domain/vpnpool"
	"bytes"
	"errors"
	"strings"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/sessioncount"
)

const (
	ProductDirectory = "/var/lib/apadana/l2tp"

	ChapPath = "/etc/ppp/chap-secrets"

	ListenPort = 1701
)

var ErrDaemon = errors.New("l2tp daemon did not start")

type Login struct {
	Name     string
	Password []byte
}

const (
	chapBegin = "# APADANA-L2TP-BEGIN\n"
	chapEnd   = "# APADANA-L2TP-END\n"
)

func ProductConfig() []byte {
	return []byte("[global]\nport = 1701\nlisten-addr = 0.0.0.0\nforce userspace = yes\naccess control = no\n\n[lns default]\nip range = " + vpnpool.FirstClient(vpnpool.PanelL2TP).String() + "-" + vpnpool.LastClient(vpnpool.PanelL2TP).String() + "\nlocal ip = " + vpnpool.Gateway(vpnpool.PanelL2TP).String() + "\nrefuse pap = yes\nrequire authentication = yes\nname = apadana\npppoptfile = /var/lib/apadana/l2tp/options.xl2tpd\nlength bit = yes\n")
}

func ProductPPPOptions() []byte {
	return []byte("require-mschap-v2\nauth\nrefuse-pap\nrefuse-eap\nrefuse-mschap\nms-dns 8.8.8.8\nms-dns 1.1.1.1\nnoipv6\nmtu 1280\nmru 1280\nnodefaultroute\nnoipdefault\nnobsdcomp\nnovj\nnovjccomp\nnopcomp\nnoaccomp\nnoccp\nlcp-echo-interval 30\nlcp-echo-failure 5\nip-up-script /var/lib/apadana/l2tp/session-up\nip-down-script /var/lib/apadana/l2tp/session-down\n")
}

func sessionUpScript() []byte {
	return []byte(`#!/bin/sh
set -eu
name=${PEERNAME-}
case "$name" in
*[!A-Za-z0-9_-]*|""|?|??) exit 0 ;;
esac
if [ ${#name} -gt 96 ]; then
exit 0
fi
live=/var/lib/apadana/l2tp/live/$name
mkdir -p /var/lib/apadana/l2tp/calls "$live" /var/lib/apadana/local-node
exec 8>/var/lib/apadana/local-node/session.lock
flock -w 3 8
exec 9>/var/lib/apadana/l2tp/live.lock
flock 9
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
capfile=/var/lib/apadana/l2tp/caps/$name
if [ -f "$capfile" ]; then
cap=$(tr -cd 0123456789 < "$capfile")
case "$cap" in
''|*[!0-9]*|0*) ;;
*)
` + sessioncount.ExtraShell("l2tp") + `if [ "$n" -ge "$cap" ]; then
kill "$PPID" 2>/dev/null || true
exit 0
fi
;;
esac
fi
panel=/opt/apadana/bin/apadana-panel
if [ ! -x "$panel" ]; then
kill "$PPID" 2>/dev/null || true
exit 0
fi
status=0
"$panel" l2tp-seat hold "$name" "$PPID" || status=$?
if [ "$status" -ne 0 ]; then
kill "$PPID" 2>/dev/null || true
exit 0
fi
printf '%s\n' "$PPID" > "$live/$PPID"
chmod 0600 "$live/$PPID"
iface=
case "${IFNAME-}" in
ppp[0-9]|ppp[0-9][0-9]|ppp[0-9][0-9][0-9]|ppp[0-9][0-9][0-9][0-9]) iface=$IFNAME ;;
esac
base="/var/lib/apadana/l2tp/calls/$name"
mkdir -p "$base"
if [ -n "$iface" ]; then
printf '%s\n%s\n' "$PPID" "$iface" > "/var/lib/apadana/l2tp/calls/$name/$PPID"
else
printf '%s\n' "$PPID" > "/var/lib/apadana/l2tp/calls/$name/$PPID"
fi
chmod 0600 "/var/lib/apadana/l2tp/calls/$name/$PPID"
exit 0
`)
}

func sessionDownScript() []byte {
	return []byte(`#!/bin/sh
set -eu
name=${PEERNAME-}
case "$name" in
*[!A-Za-z0-9_-]*|""|?|??) exit 0 ;;
esac
if [ ${#name} -gt 96 ]; then
exit 0
fi
file="/var/lib/apadana/l2tp/calls/$name/$PPID"
close_session() {
rm -f "/var/lib/apadana/l2tp/live/$name/$PPID" || true
if [ -x /opt/apadana/bin/apadana-panel ]; then
/opt/apadana/bin/apadana-panel l2tp-seat drop "$name" "$PPID" || true
fi
[ -f "$file" ] || return 0
IFS= read -r pid < "$file" || return 0
if [ "$pid" = "$PPID" ]; then
rm -f "$file" || true
fi
}
trap close_session EXIT
iface=
if [ -f "$file" ]; then
n=0
while IFS= read -r line; do
n=$((n+1))
if [ "$n" -eq 2 ]; then
iface=$line
break
fi
done < "$file"
fi
up=
down=
case "$iface" in
ppp[0-9]|ppp[0-9][0-9]|ppp[0-9][0-9][0-9]|ppp[0-9][0-9][0-9][0-9])
rx="/sys/class/net/$iface/statistics/rx_bytes"
tx="/sys/class/net/$iface/statistics/tx_bytes"
if [ -f "$rx" ] && [ -f "$tx" ]; then
up=$(tr -cd 0123456789 < "$rx" 2>/dev/null) || up=
down=$(tr -cd 0123456789 < "$tx" 2>/dev/null) || down=
fi
;;
esac
if [ -z "$up" ] || [ -z "$down" ]; then
up=${BYTES_RCVD-}
down=${BYTES_SENT-}
fi
case "$up" in ''|*[!0-9]*) up= ;; esac
case "$down" in ''|*[!0-9]*) down= ;; esac
if [ -n "$up" ] && [ -n "$down" ]; then
final="/var/lib/apadana/l2tp/final/$name"
mkdir -p "$final"
printf '%s %s %s\n' "$PPID" "$up" "$down" > "$final/.$PPID"
chmod 0600 "$final/.$PPID"
mv -f "$final/.$PPID" "$final/$PPID"
fi
exit 0
`)
}

func storeLogins(logins []Login, held []string, write, end func([]Login) error) error {
	if err := write(omitHeld(logins, held)); err != nil {
		return err
	}
	return end(logins)
}

func staleNames(recorded []string, allowed []Login) []string {
	keep := make(map[string]bool, len(allowed))
	for _, login := range allowed {
		if command.ValidLoginName(login.Name) {
			keep[login.Name] = true
		}
	}
	out := make([]string, 0)
	seen := make(map[string]bool, len(recorded))
	for _, name := range recorded {
		if !command.ValidLoginName(name) || keep[name] || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func pidLine(body []byte) (int, bool) {
	line, _, _ := bytes.Cut(body, []byte{'\n'})
	line = bytes.TrimSpace(line)
	if len(line) == 0 || len(line) > 7 {
		return 0, false
	}
	n := 0
	for _, c := range line {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	if n <= 1 {
		return 0, false
	}
	return n, true
}

func callIface(body []byte) (string, bool) {
	_, rest, found := bytes.Cut(body, []byte{'\n'})
	if !found {
		return "", false
	}
	line, _, _ := bytes.Cut(rest, []byte{'\n'})
	iface := strings.TrimSpace(string(line))
	if !pppIface(iface) {
		return "", false
	}
	return iface, true
}

func pppIface(name string) bool {
	if len(name) < 4 || len(name) > 7 || !strings.HasPrefix(name, "ppp") {
		return false
	}
	for _, c := range name[3:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

const productPPPFile = "/var/lib/apadana/l2tp/options.xl2tpd"

func pppdCommandAccepted(args []string) bool {
	if len(args) < 3 {
		return false
	}
	base := args[0]
	if base != "pppd" && !strings.HasSuffix(base, "/pppd") {
		return false
	}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "file" && args[i+1] == productPPPFile {
			return true
		}
	}
	return false
}

func ConfigAccepted(body []byte) bool {
	return bytes.Equal(body, ProductConfig()) && !bytes.Contains(body, []byte("443")) && !bytes.Contains(body, []byte("500")) && !bytes.Contains(body, []byte("4500"))
}

func MergeChap(existing []byte, logins []Login) ([]byte, error) {
	if len(logins) > command.MaxProtocolLogins {
		return nil, ErrInvalid
	}
	block := make([]byte, 0, len(logins)*80)
	seen := make(map[string]bool, len(logins))
	for _, login := range logins {
		if !command.ValidLoginName(login.Name) || seen[login.Name] || !PasswordAccepted(login.Password) {
			return nil, ErrInvalid
		}
		seen[login.Name] = true
		block = append(block, login.Name...)
		block = append(block, " * "...)
		block = append(block, ChapSecret(login.Password)...)
		block = append(block, " *\n"...)
	}
	preserved, err := chapOutside(existing)
	if err != nil {
		return nil, err
	}
	for _, login := range logins {
		if chapNames(preserved, login.Name) {
			return nil, ErrInvalid
		}
	}
	out := make([]byte, 0, len(preserved)+len(chapBegin)+len(block)+len(chapEnd)+1)
	out = append(out, preserved...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, chapBegin...)
	out = append(out, block...)
	out = append(out, chapEnd...)
	return out, nil
}

func ChapSecret(secret []byte) []byte {
	out := make([]byte, 0, len(secret)+2)
	out = append(out, '"')
	for _, c := range secret {
		if c == '"' || c == '\\' {
			out = append(out, '\\')
		}
		out = append(out, c)
	}
	return append(out, '"')
}

func chapOutside(existing []byte) ([]byte, error) {
	if len(existing) == 0 {
		return nil, nil
	}
	beginCount := bytes.Count(existing, []byte(chapBegin))
	endCount := bytes.Count(existing, []byte(chapEnd))
	if beginCount == 0 && endCount == 0 {
		return append([]byte(nil), existing...), nil
	}
	if beginCount != 1 || endCount != 1 {
		return nil, ErrInvalid
	}
	begin := bytes.Index(existing, []byte(chapBegin))
	end := bytes.Index(existing, []byte(chapEnd))
	if begin < 0 || end < begin {
		return nil, ErrInvalid
	}
	out := make([]byte, 0, len(existing))
	out = append(out, existing[:begin]...)
	out = append(out, existing[end+len(chapEnd):]...)
	return out, nil
}

func chapNames(preserved []byte, name string) bool {
	for _, line := range bytes.Split(preserved, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		field, _, _ := bytes.Cut(line, []byte(" "))
		field, _, _ = bytes.Cut(field, []byte("\t"))
		if string(field) == name {
			return true
		}
	}
	return false
}

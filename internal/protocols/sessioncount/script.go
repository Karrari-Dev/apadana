package sessioncount

func ExtraShell(skip string) string {
	var body string
	if skip != "openvpn" {
		body += `if [ -f /var/lib/apadana/openvpn/names ]; then
while read -r uuid login; do
[ "$login" = "$name" ] || continue
case "$uuid" in
[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
*) continue ;;
esac
for slot in /var/lib/apadana/openvpn/live/"$uuid"/*; do
[ -f "$slot" ] || continue
n=$((n+1))
done
done < /var/lib/apadana/openvpn/names
fi
`
	}
	if skip != "ocserv" {
		body += `for slot in /var/lib/apadana/ocserv/live/"$name"/*; do
[ -f "$slot" ] || continue
n=$((n+1))
done
`
	}
	if skip != "l2tp" {
		body += `for slot in /var/lib/apadana/l2tp/live/"$name"/*; do
[ -f "$slot" ] || continue
n=$((n+1))
done
`
	}

	body += `for slot in /var/lib/apadana/wireguard/live/"$name"/*; do
[ -f "$slot" ] || continue
n=$((n+1))
done
if [ -f ` + CountDir + `/elsewhere/"$name" ]; then
extra=$(tr -cd 0123456789 < ` + CountDir + `/elsewhere/"$name")
n=$((n+${extra:-0}))
fi
`
	return body
}

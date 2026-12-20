package nodesvc

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"time"
)

var stableNodeVersion = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)

func updateNodeCommand(version, updater string) (string, error) {
	if !stableNodeVersion.MatchString(version) || updater == "" {
		return "", ErrInvalid
	}
	tag := shellQuote("v" + version)
	script := `set -eu
[ "$(id -u)" = 0 ] || { echo "Run the node update as root."; exit 1; }
[ ! -e /etc/apadana/panel-api.json ] && [ -f /etc/apadana/node-agent.json ] || { echo "This server is not an Apadana remote node."; exit 1; }
if [ -x /usr/local/bin/apadana ]; then
  exec /usr/local/bin/apadana update --version ` + tag + `
fi
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/apadana"
printf '%s  %s\n' ` + fmt.Sprintf("%x", sha256.Sum256([]byte(updater))) + ` "$work/apadana" | sha256sum -c --status || { echo "The updater transfer did not pass its checksum."; exit 1; }
bash "$work/apadana" update --version ` + tag
	return "bash -c " + shellQuote(script), nil
}

func heartbeatMatches(at *time.Time, started time.Time, current, expected string) bool {
	return at != nil && at.After(started) && (expected == "" || current == expected)
}

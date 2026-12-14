//go:build linux

package ocserv

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/vpnpool"
)

func TestApplySpeedsRemovesUploadShapesLeftByAnEarlierProcess(t *testing.T) {
	classes := map[string]bool{"1": true, "9": true, "a": true}
	filters := map[string]bool{"9": true, "a": true}
	previous, previousLink := tcCombined, linkCombined
	defer func() { tcCombined, linkCombined = previous, previousLink }()
	linkCombined = func(args ...string) ([]byte, error) {
		if len(args) == 4 && args[0] == "link" && args[1] == "show" && args[3] == "ocsifb0" {
			return []byte("7: ocsifb0: <BROADCAST,NOARP,UP,LOWER_UP> mtu 1500"), nil
		}
		return []byte("Device does not exist"), errors.New("exit 1")
	}
	tcCombined = func(args ...string) ([]byte, error) {
		if len(args) < 4 || args[3] != "ocsifb0" && args[2] != "ocsifb0" {
			return nil, nil
		}
		switch args[0] + " " + args[1] {
		case "class show":
			var b strings.Builder
			for _, token := range keys(classes) {
				fmt.Fprintf(&b, "class htb 1:%s root prio 0 rate 4096Kbit ceil 4096Kbit burst 1600b cburst 1600b\n", token)
			}
			return []byte(b.String()), nil
		case "filter show":
			var b strings.Builder
			for _, token := range keys(filters) {
				value, _ := strconv.ParseUint(token, 16, 16)
				fmt.Fprintf(&b, "filter parent 1: protocol ip pref %d flower chain 0 handle 0x%s classid 1:%s\n", value, token, token)
			}
			return []byte(b.String()), nil
		case "class del":
			token := strings.TrimPrefix(args[len(args)-1], "1:")
			if !classes[token] {
				return []byte("Error: Cannot find specified class"), errors.New("exit 2")
			}
			delete(classes, token)
		case "filter del":
			for token := range filters {
				if strconv.FormatUint(hexToken(token), 10) == args[len(args)-1] {
					delete(filters, token)
					return nil, nil
				}
			}
			return []byte("Error: Cannot find specified filter chain."), errors.New("exit 2")
		}
		return nil, nil
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ocserv.conf"), []byte("device = apocs0\nipv4-network = "+vpnpool.Network(vpnpool.PanelAnyConnect)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &Running{dir: dir}
	if err := r.ApplySpeeds(nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(keys(classes), ","); got != "1" || len(filters) != 0 {
		t.Fatalf("ocsifb0 classes %q filters %v: upload shapes of sessions from before this process stay forever", got, filters)
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

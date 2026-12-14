//go:build linux

package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestFirstRatePassAfterRestartRemovesShapesOfTheEarlierProcess(t *testing.T) {
	ifb := ifbName("apnode0")
	ovifb := ifbName("apnodeov0")
	kernel := map[string]map[string]bool{
		"apnode0":   {"class 1:1": true, "class 1:ffff": true, "class 1:2": true, "class 1:3": true, "prio 2": true, "prio 3": true},
		ifb:         {"class 1:1": true, "class 1:ffff": true, "class 1:2": true, "class 1:3": true, "prio 2": true, "prio 3": true},
		"apnodeov0": {"class 1:1": true, "class 1:ffff": true, "class 1:9": true, "prio 9": true},
		ovifb:       {"class 1:1": true, "class 1:ffff": true, "class 1:9": true, "prio 9": true},
	}
	previous := rateTool
	defer func() { rateTool = previous }()
	rateTool = func(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
		if len(args) >= 4 && args[1] == "show" {
			state, ok := kernel[args[3]]
			if !ok {
				return []byte("Cannot find device"), errors.New("exit 1")
			}
			var b strings.Builder
			for key := range state {
				kind, value, _ := strings.Cut(key, " ")
				if args[0] == "class" && kind == "class" {
					fmt.Fprintf(&b, "class htb %s root rate 4096Kbit ceil 4096Kbit burst 1600b cburst 1600b\n", value)
				}
				if args[0] == "filter" && kind == "prio" {
					fmt.Fprintf(&b, "filter parent 1: protocol ip pref %s u32 chain 0\nfilter parent 1: protocol ip pref %s u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 flowid 1:%s\n", value, value, value)
				}
			}
			return []byte(b.String()), nil
		}
		for _, line := range strings.Split(string(stdin), "\n") {
			f := strings.Fields(line)
			switch {
			case len(f) == 10 && f[0] == "filter" && f[1] == "del":
				delete(kernel[f[3]], "prio "+f[9])
			case len(f) == 6 && f[0] == "class" && f[1] == "del":
				delete(kernel[f[3]], "class "+f[5])
			}
		}
		return nil, nil
	}
	next := []rateBinding{{Protocol: "wireguard", Dev: "apnode0", IP: "10.80.0.2", User: "u1", Kbps: 4096, Class: "2", Handle: "2"}}
	if err := sweepRates(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"apnode0": "class 1:1,class 1:2,class 1:ffff,prio 2", ifb: "class 1:1,class 1:2,class 1:ffff,prio 2", "apnodeov0": "class 1:1,class 1:ffff", ovifb: "class 1:1,class 1:ffff"}
	for dev, expect := range want {
		got := make(map[string]bool, len(kernel[dev]))
		for k := range kernel[dev] {
			got[k] = true
		}
		if s := strings.Join(sortedKeys(got), ","); s != expect {
			t.Fatalf("%s after restart: %s, want %s (shapes of sessions the earlier process shaped stay on persistent devices)", dev, s, expect)
		}
	}
}

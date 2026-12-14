//go:build linux

package openvpn

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeTC struct {
	classes map[string]map[string]string
	filters map[string]map[string]bool
}

func (f *fakeTC) run(args ...string) ([]byte, error) {
	at := func(key string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == key {
				return args[i+1]
			}
		}
		return ""
	}
	dev := at("dev")
	if f.classes[dev] == nil {
		f.classes[dev], f.filters[dev] = map[string]string{}, map[string]bool{}
	}
	switch {
	case args[0] == "qdisc" && args[1] == "show":
		return []byte("qdisc htb 1: root refcnt 2 r2q 10 default 0x1\nqdisc ingress ffff: parent ffff:fff1\n"), nil
	case args[0] == "class" && args[1] == "show":
		var b strings.Builder
		for _, token := range sorted(f.classes[dev]) {
			fmt.Fprintf(&b, "class htb 1:%s root prio 0 rate %s ceil %s burst 1600b cburst 1600b\n", token, f.classes[dev][token], f.classes[dev][token])
		}
		return []byte(b.String()), nil
	case args[0] == "filter" && args[1] == "show" && at("parent") == "ffff:":
		return []byte("filter parent ffff: protocol ip pref 1 u32 action order 1: mirred (Egress Redirect to device ovpifb0) stolen\n"), nil
	case args[0] == "filter" && args[1] == "show":
		var b strings.Builder
		for token := range f.filters[dev] {
			fmt.Fprintf(&b, "filter parent 1: protocol ip pref %d flower chain 0 handle 0x%s classid 1:%s\n", hexToken(token), token, token)
		}
		return []byte(b.String()), nil
	case args[0] == "class" && args[1] == "replace":
		f.classes[dev][strings.TrimPrefix(at("classid"), "1:")] = strings.Replace(at("rate"), "kbit", "Kbit", 1)
	case args[0] == "class" && args[1] == "del":
		token := strings.TrimPrefix(at("classid"), "1:")
		if _, ok := f.classes[dev][token]; !ok {
			return []byte("Error: Cannot find specified class"), errors.New("exit 2")
		}
		delete(f.classes[dev], token)
	case args[0] == "filter" && args[1] == "replace" && at("parent") == "1:":
		f.filters[dev][strings.TrimPrefix(at("classid"), "1:")] = true
	case args[0] == "filter" && args[1] == "del":
		for token := range f.filters[dev] {
			if strconv.FormatUint(hexToken(token), 10) == at("pref") {
				delete(f.filters[dev], token)
				return nil, nil
			}
		}
		return []byte("Error: Cannot find specified filter chain."), errors.New("exit 2")
	}
	return nil, nil
}

func sorted(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestApplySpeedsRemovesShapesLeftByAnEarlierProcess(t *testing.T) {
	tc := &fakeTC{classes: map[string]map[string]string{}, filters: map[string]map[string]bool{}}
	previous, previousLink := tcCombined, linkCombined
	tcCombined, linkCombined = tc.run, func(...string) ([]byte, error) { return nil, nil }
	defer func() { tcCombined, linkCombined = previous, previousLink }()
	for _, token := range []string{"9", "a", "3"} {
		tc.run("class", "replace", "dev", "ovpifb0", "parent", "1:", "classid", "1:"+token, "htb", "rate", "4096kbit")
		tc.run("filter", "replace", "dev", "ovpifb0", "parent", "1:", "classid", "1:"+token)
	}
	tc.run("class", "replace", "dev", "apovpn0", "parent", "1:", "classid", "1:3", "htb", "rate", "4096kbit")
	tc.run("filter", "replace", "dev", "apovpn0", "parent", "1:", "classid", "1:3")
	name := "0065adca-d1f0-44a2-ae42-55fa045cfd63"
	body := "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID\n" +
		"CLIENT_LIST," + name + ",127.0.0.1:4000,10.71.0.2,,3,4,stamp,1700000000," + name + ",0,0\n"
	r := &Running{device: "apovpn0", statusAt: time.Now(), statusOf: body, shaped: map[string]shapedPeer{"10.71.0.3": {name: "fresh", kbps: 4096, at: time.Now()}}}
	rate := int64(2048)
	if err := r.ApplySpeeds([]SpeedLimit{{Name: name, Kbps: &rate}}); err != nil {
		t.Fatal(err)
	}
	got := func(dev string) string { return strings.Join(sorted(tc.classes[dev]), ",") }
	if got("ovpifb0") != "1,2,3" || got("apovpn0") != "1,2,3" || len(tc.filters["ovpifb0"]) != 2 {
		t.Fatalf("upload ifb classes %q filters %v, tunnel classes %q: shapes of sessions gone before this process started stay forever", got("ovpifb0"), tc.filters["ovpifb0"], got("apovpn0"))
	}
	if tc.classes["ovpifb0"]["2"] != "2048Kbit" {
		t.Fatalf("upload rate %q", tc.classes["ovpifb0"]["2"])
	}
}

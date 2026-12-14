package wgpolicykernel

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/wgpolicy"
)

func withSpeed(t *testing.T, target Target, kbps *int64) Target {
	t.Helper()
	s := target.Policy.Spec()
	s.SpeedKbps = kbps
	p, e := wgpolicy.New(s)
	if e != nil {
		t.Fatal(e)
	}
	target.Policy = p
	return target
}

func TestBulkSpeedScriptKeepsEachPeersOwnRate(t *testing.T) {
	_, base := kernelTarget(t)
	empty := tcPresence{class: map[uint16]bool{}, queue: map[uint16]bool{}, filter: map[uint16]bool{}}
	for _, kbps := range []int64{2000, 10000} {
		v := kbps
		var w bytes.Buffer
		speedScript(&w, "apdt0", false, 2, withSpeed(t, base, &v), empty)
		got := w.String()
		rate := strings.TrimSpace(strings.Split(strings.Split(got, " rate ")[1], " ")[0])
		if strings.Count(got, "\n") != 3 || rate != itoa(kbps)+"kbit" || !strings.Contains(got, " ceil "+itoa(kbps)+"kbit ") || !strings.Contains(got, "qdisc add dev apdt0 parent 1:2 fq_codel") || !strings.Contains(got, "flower skip_hw dst_ip 10.41.0.2/32 classid 1:2") {
			t.Fatalf("limited peer script %q", got)
		}
	}
	v := int64(2000)
	var up bytes.Buffer
	speedScript(&up, "apdi0", true, 2, withSpeed(t, base, &v), tcPresence{class: map[uint16]bool{2: true}, queue: map[uint16]bool{2: true}, filter: map[uint16]bool{2: true}})
	if strings.Contains(up.String(), "qdisc add") || !strings.Contains(up.String(), "src_ip 10.41.0.2/32") {
		t.Fatalf("upload script %q", up.String())
	}
	var none bytes.Buffer
	speedScript(&none, "apdt0", false, 2, withSpeed(t, base, nil), empty)
	if none.Len() != 0 {
		t.Fatalf("unlimited peer without objects got %q", none.String())
	}
	speedScript(&none, "apdt0", false, 2, withSpeed(t, base, nil), tcPresence{class: map[uint16]bool{2: true}, queue: map[uint16]bool{2: true}, filter: map[uint16]bool{2: true}})
	if none.String() != "filter del dev apdt0 parent 1: protocol ip pref 2\nqdisc del dev apdt0 parent 1:2\nclass del dev apdt0 classid 1:2\n" {
		t.Fatalf("unlimited peer kept a limit %q", none.String())
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

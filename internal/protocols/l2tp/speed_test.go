package l2tp

import (
	"strconv"
	"strings"
	"testing"
)

func TestSpeedPlanUsesTheCallDevice(t *testing.T) {
	rate := int64(64)
	plan, err := speedCommands("ppp0", &rate)
	if err != nil || len(plan) != 4 {
		t.Fatal("the call was not shaped")
	}
	joined := strings.Join(flatten(plan), " ")
	if !strings.Contains(joined, "dev ppp0") || !strings.Contains(joined, "rate 64kbit") || strings.Contains(joined, "443") || strings.Contains(joined, "500") || strings.Contains(joined, "4500") || strings.Contains(joined, "apovpn0") || strings.Contains(joined, "apdwg0") {
		t.Fatal("the call was not shaped")
	}
	cleared, err := speedCommands("ppp12", nil)
	if err != nil || len(cleared) != 2 || !strings.Contains(strings.Join(flatten(cleared), " "), "dev ppp12") {
		t.Fatal("the limit was not removed")
	}
	zero := int64(0)
	if _, err = speedCommands("eth0", &rate); err == nil {
		t.Fatal("another device was accepted")
	}
	if _, err = speedCommands("ppp", &rate); err == nil {
		t.Fatal("an incomplete device was accepted")
	}
	if _, err = speedCommands("ppp0", &zero); err == nil {
		t.Fatal("a zero rate was accepted")
	}
	bad := int64(-1)
	if ApplySpeed(ProductDirectory, "l2tpsp1", &bad) == nil {
		t.Fatal("a negative rate was accepted")
	}
	if ApplySpeed(t.TempDir(), "l2tpsp1", &rate) == nil {
		t.Fatal("another directory was accepted")
	}
}

func flatten(plan [][]string) []string {
	var out []string
	for _, args := range plan {
		out = append(out, args...)
	}
	return out
}

func TestSpeedPlanReplacesOneIngressFilterInPlace(t *testing.T) {
	for _, kbps := range []int64{4096, 2048} {
		plan, err := speedCommands("ppp3", &kbps)
		if err != nil {
			t.Fatal(err)
		}
		var filters []string
		for _, args := range plan {
			if args[0] == "filter" {
				filters = append(filters, strings.Join(args, " "))
			}
		}
		want := "filter replace dev ppp3 parent ffff: protocol ip prio 1 handle 800::800 u32 match u32 0 0 police rate " + strconv.FormatInt(kbps, 10) + "kbit burst "
		if len(filters) != 1 || !strings.HasPrefix(filters[0], want) {
			t.Fatalf("ingress filter %q: a replace without a fixed u32 handle adds a new filter on every pass and the first one keeps the old rate", filters)
		}
	}
}

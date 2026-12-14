package nodeagent

import "testing"

func TestL2TPGateOpensWhenTheSlotIsFreeAndClosesWhenFull(t *testing.T) {
	held := map[string]desiredAccount{
		"q67user":  {Username: "q67user", ConnectionMode: "strict", MaxConnections: 1},
		"ctraffic": {Username: "ctraffic", ConnectionMode: "unlimited"},
		"busy":     {Username: "busy", ConnectionMode: "strict", MaxConnections: 2, SessionsElsewhere: 1},
	}
	body := "ctraffic * s1 *\n#GATE q67user * s2 *\nbusy * s3 *\nforeign line\n"
	live := map[string]int{"busy": 1}
	got := regateChap(body, held, func(name string) int { return live[name] })
	want := "ctraffic * s1 *\nq67user * s2 *\n#GATE busy * s3 *\nforeign line\n"
	if got != want {
		t.Fatalf("%q", got)
	}
	live["q67user"] = 1
	live["busy"] = 0
	got = regateChap(got, held, func(name string) int { return live[name] })
	if got != "ctraffic * s1 *\n#GATE q67user * s2 *\nbusy * s3 *\nforeign line\n" {
		t.Fatalf("%q", got)
	}
}

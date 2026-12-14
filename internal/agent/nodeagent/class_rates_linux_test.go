//go:build linux

package nodeagent

import "testing"

func TestClassRatesReadsEachClassInBits(t *testing.T) {
	text := "class htb 1:101 parent 1:1 prio 0 rate 4096Kbit ceil 4096Kbit burst 128Kb cburst 1600b \nclass htb 1:102 parent 1:1 prio 0 rate 2Mbit ceil 2Mbit burst 64Kb cburst 1600b \nclass htb 1:1 root rate 10Gbit ceil 10Gbit burst 0b cburst 0b \n"
	got := classRates(text)
	want := map[string]int64{"1:101": 4096000, "1:102": 2000000, "1:1": 10000000000}
	for class, bits := range want {
		if got[class] != bits {
			t.Fatalf("%s: got %d want %d", class, got[class], bits)
		}
	}
}

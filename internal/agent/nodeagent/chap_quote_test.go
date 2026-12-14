package nodeagent

import "testing"

func TestRegateKeepsAQuotedSecretWhole(t *testing.T) {
	line := chapLine("ada", `two "words" \ #x`, false)
	held := map[string]desiredAccount{"ada": {ConnectionMode: "strict", MaxConnections: 1}}
	gated := regateChap(line, held, func(string) int { return 1 })
	if gated != "#GATE "+line {
		t.Fatalf("gating changed the line: %q", gated)
	}
	if open := regateChap(gated, held, func(string) int { return 0 }); open != line {
		t.Fatalf("opening changed the line: %q", open)
	}
	if line != `ada * "two \"words\" \\ #x" *` {
		t.Fatalf("line %q", line)
	}
}

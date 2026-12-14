package identity

import (
	"strings"
	"testing"
)

func TestPasswordRuleMatchesEverySurface(t *testing.T) {
	for _, ok := range []string{"abc1", "Ab12", "رمز۱", strings.Repeat("a1", 64)} {
		if PasswordProblem(ok) != "" {
			t.Fatalf("%q rejected: %s", ok, PasswordProblem(ok))
		}
	}
	for bad, want := range map[string]string{
		"ab1":                    "at least 4",
		"abcdefgh":               "letter and one number",
		"12345678":               "letter and one number",
		strings.Repeat("a1", 65): "at most 128",
		"abc1\xff":               "valid text",
	} {
		if got := PasswordProblem(bad); !strings.Contains(got, want) {
			t.Fatalf("%q -> %q", bad, got)
		}
	}
}

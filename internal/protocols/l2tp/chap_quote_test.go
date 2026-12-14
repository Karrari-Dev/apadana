package l2tp

import (
	"strings"
	"testing"
)

func pppdWords(line string) []string {
	var words []string
	i := 0
	for i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) || line[i] == '#' {
			break
		}
		var word strings.Builder
		var quote byte
		for i < len(line) {
			c := line[i]
			if quote == 0 && (c == ' ' || c == '\t') {
				break
			}
			if c == '\\' && i+1 < len(line) {
				word.WriteByte(line[i+1])
				i += 2
				continue
			}
			if quote == 0 && (c == '"' || c == '\'') {
				quote = c
				i++
				continue
			}
			if quote != 0 && c == quote {
				quote = 0
				i++
				continue
			}
			word.WriteByte(c)
			i++
		}
		words = append(words, word.String())
	}
	return words
}

func TestChapLinesKeepPasswordsWithSpacesQuotesHashesAndStarsWhole(t *testing.T) {
	passwords := []string{"two words", "#hashfirst", `say"hi"`, `back\slash`, "star*", "pad *", "it's", "x # y"}
	logins := make([]Login, len(passwords))
	for i, p := range passwords {
		logins[i] = Login{Name: "user" + string(rune('a'+i)) + "x", Password: []byte(p)}
	}
	body, err := MergeChap(nil, logins)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		words := pppdWords(line)
		if len(words) == 0 {
			continue
		}
		if len(words) != 4 || words[1] != "*" || words[3] != "*" {
			t.Fatalf("pppd reads %q as %q", line, words)
		}
		got[words[0]] = words[2]
	}
	for _, login := range logins {
		if got[login.Name] != string(login.Password) {
			t.Fatalf("pppd reads the secret of %s as %q, want %q", login.Name, got[login.Name], login.Password)
		}
	}
}

package nodeagent

import "strings"

func regateChap(body string, held map[string]desiredAccount, live func(string) int) string {
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		rest := strings.TrimPrefix(line, "#GATE ")
		name, tail, ok := strings.Cut(rest, " * ")
		if !ok || name == "" || strings.ContainsAny(name, " \t#") || !strings.HasSuffix(tail, " *") {
			continue
		}
		account, ok := held[name]
		if !ok {
			continue
		}
		door := doorCap(account.ConnectionMode, account.MaxConnections)
		if door > 0 && live(name)+account.SessionsElsewhere >= door {
			lines[i] = "#GATE " + rest
		} else {
			lines[i] = rest
		}
	}
	return strings.Join(lines, "\n")
}

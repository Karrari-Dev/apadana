package nodeagent

import "apadana.local/apadana/internal/protocols/l2tp"

func admit(local, elsewhere, ceiling int) bool {
	if ceiling <= 0 {
		return true
	}
	if local < 0 || elsewhere < 0 {
		return false
	}
	return local+elsewhere < ceiling
}

func doorCap(mode string, max int) int {
	if mode == "soft" || mode == "unlimited" || max < 1 {
		return 0
	}
	return max
}

func chapLine(username, secret string, gated bool) string {
	line := username + " * " + string(l2tp.ChapSecret([]byte(secret))) + " *"
	if gated {
		return "#GATE " + line
	}
	return line
}

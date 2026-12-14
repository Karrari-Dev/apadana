package nodeagent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func commandSeen(id int64) bool {
	if id < 1 {
		return false
	}
	body, err := os.ReadFile(filepath.Join(stateDir, "command-ids"))
	if err != nil {
		return false
	}
	want := strconv.FormatInt(id, 10)
	for _, line := range strings.Split(string(body), "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func rememberCommand(id int64) {
	if id < 1 {
		return
	}
	path := filepath.Join(stateDir, "command-ids")
	body, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	want := strconv.FormatInt(id, 10)
	lines = append(lines, want)
	if len(lines) > 1024 {
		lines = lines[len(lines)-1024:]
	}
	_ = os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600)
}

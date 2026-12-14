package install

import (
	"strconv"
	"strings"
)

func validSystemID(s string) bool {
	v, e := strconv.ParseUint(s, 10, 64)
	return e == nil && v != 0 && strconv.FormatUint(v, 10) == s
}
func controlSystemID(raw []byte) (string, error) {
	if len(raw) > 64<<10 {
		return "", ErrDrift
	}
	result := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "Database system identifier:"); ok {
			if result != "" {
				return "", ErrDrift
			}
			result = strings.TrimSpace(v)
		}
	}
	if !validSystemID(result) {
		return "", ErrDrift
	}
	return result, nil
}

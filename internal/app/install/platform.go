package install

import (
	"strconv"
	"strings"
)

func supportedUbuntu(id, version string) bool {
	parts := strings.Split(version, ".")
	if id != "ubuntu" || len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return false
	}
	for _, ch := range parts[0] + parts[1] {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	year, e := strconv.Atoi(parts[0])
	month, e2 := strconv.Atoi(parts[1])
	return e == nil && e2 == nil && month >= 1 && month <= 12 && (year > 22 || year == 22 && month >= 4)
}

func supportedRelease(id, version string) bool {
	if supportedUbuntu(id, version) {
		return true
	}
	return id == "debian" && (version == "12" || version == "13")
}

func supportedArch(arch string) bool {
	return arch == "x86_64" || arch == "aarch64"
}

func postgresMajor(raw string) (int, error) {
	n, e := strconv.Atoi(raw)
	if e != nil || n < 14 || n > 99 || strconv.Itoa(n) != raw {
		return 0, ErrUnsupported
	}
	return n, nil
}

func postgresBin(major int, name string) string {
	return "/usr/lib/postgresql/" + strconv.Itoa(major) + "/bin/" + name
}

func postgresUnitMajor(unit string) (int, error) {
	for _, line := range strings.Split(unit, "\n") {
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		rest, ok := strings.CutPrefix(line, "ExecStart=/usr/lib/postgresql/")
		if !ok {
			return 0, ErrDrift
		}
		majorText, suffix, ok := strings.Cut(rest, "/bin/postgres -D ")
		major, err := postgresMajor(majorText)
		if !ok || err != nil || suffix != postgresData+" --config-file="+configDirectory+"/postgresql.conf" {
			return 0, ErrDrift
		}
		return major, nil
	}
	return 0, ErrDrift
}

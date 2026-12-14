//go:build linux

package install

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"strings"
)

var postgresTools = map[tool]string{toolInitdb: "initdb", toolPostgres: "postgres", toolPGCtl: "pg_ctl", toolPGControl: "pg_controldata"}

func installedPostgresMajor() (int, error) {
	if _, e := os.Lstat(postgresData + "/PG_VERSION"); e == nil {
		pg, e := user.Lookup("postgres")
		if e != nil {
			return 0, ErrDependency
		}
		uid, _, e := numericIdentity(pg)
		if e != nil {
			return 0, e
		}
		raw, e := readPGFile("PG_VERSION", uid, 16)
		if e != nil {
			return 0, e
		}
		major, e := postgresMajor(strings.TrimSuffix(string(raw), "\n"))
		if e != nil {
			return 0, e
		}
		return major, verifyPostgresTools(major)
	} else if !errors.Is(e, os.ErrNotExist) {
		return 0, ErrDrift
	}

	fd, e := openParent("/usr/lib/postgresql/selection")
	if e != nil {
		return 0, ErrDependency
	}
	f := os.NewFile(uintptr(fd), "postgres-package-directory")
	defer f.Close()
	names, e := f.Readdirnames(-1)
	if e != nil {
		return 0, ErrDependency
	}
	selected := 0
	for _, name := range names {
		major, e := postgresMajor(name)
		if e == nil && major > selected && verifyPostgresTools(major) == nil {
			selected = major
		}
	}
	if selected == 0 {
		return 0, ErrDependency
	}
	return selected, nil
}

func verifyPostgresTools(major int) error {
	if _, e := postgresMajor(strconv.Itoa(major)); e != nil {
		return e
	}
	for _, name := range postgresTools {
		f, e := trustedExecutable(postgresBin(major, name))
		if e != nil {
			return e
		}
		f.Close()
	}
	return nil
}

func toolPath(t tool) (string, error) {
	if name, ok := postgresTools[t]; ok {
		major, e := installedPostgresMajor()
		if e != nil {
			return "", e
		}
		return postgresBin(major, name), nil
	}
	p, ok := toolPaths[t]
	if !ok {
		return "", ErrInvalid
	}
	return p, nil
}

func installedPackages(raw []byte, expected []string) bool {
	found := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		name, status, ok := strings.Cut(line, "\t")
		if !ok || found[name] || status != "install ok installed" {
			return false
		}
		found[name] = true
	}
	if len(found) != len(expected) {
		return false
	}
	for _, name := range expected {
		if !found[name] {
			return false
		}
	}
	return true
}

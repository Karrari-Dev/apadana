//go:build linux

package install

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type tool uint8

const (
	toolPackages tool = iota
	toolIP
	toolWG
	toolNFT
	toolSystemctl
	toolSystemdAnalyze
	toolUseradd
	toolGroupadd
	toolInitdb
	toolPostgres
	toolPGCtl
	toolPGControl
)

var toolPaths = map[tool]string{toolPackages: "/usr/bin/dpkg-query", toolIP: "/usr/bin/ip", toolWG: "/usr/bin/wg", toolNFT: "/usr/sbin/nft", toolSystemctl: "/usr/bin/systemctl", toolSystemdAnalyze: "/usr/bin/systemd-analyze", toolUseradd: "/usr/sbin/useradd", toolGroupadd: "/usr/sbin/groupadd"}

type boundedOutput struct {
	b        []byte
	max      int
	overflow bool
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	space := w.max - len(w.b)
	if space < 0 {
		space = 0
	}
	if len(p) > space {
		w.overflow = true
		p = p[:space]
	}
	w.b = append(w.b, p...)
	return n, nil
}
func trustedExecutable(p string) (*os.File, error) {
	parent, e := openParent(p)
	if e != nil {
		return nil, ErrDependency
	}
	defer unix.Close(parent)
	fd, e := unix.Openat(parent, filepathBase(p), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, ErrDependency
	}
	f := os.NewFile(uintptr(fd), "install-tool")
	var s unix.Stat_t
	var magic [4]byte
	if unix.Fstat(fd, &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFREG || s.Uid != 0 || s.Gid != 0 || s.Mode&06022 != 0 || s.Mode&0111 == 0 || s.Nlink < 1 || s.Size < 4 || s.Size > 256<<20 {
		f.Close()
		return nil, ErrDependency
	}
	if _, e = f.ReadAt(magic[:], 0); e != nil || magic != [4]byte{0x7f, 'E', 'L', 'F'} || !sameParent(p, parent) {
		f.Close()
		return nil, ErrDependency
	}
	return f, nil
}
func filepathBase(p string) string { at := strings.LastIndexByte(p, '/'); return p[at+1:] }

func runTool(ctx context.Context, t tool, args []string, stdin []byte, uid, gid uint32) ([]byte, error) {
	if e := checkContext(ctx); e != nil {
		return nil, e
	}
	p, pathErr := toolPath(t)
	if pathErr != nil {
		return nil, pathErr
	}
	if len(args) > 64 || len(stdin) > 1<<20 {
		return nil, ErrInvalid
	}
	for _, a := range args {
		if len(a) > 4096 || strings.IndexByte(a, 0) >= 0 {
			return nil, ErrInvalid
		}
	}
	f, e := trustedExecutable(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	bounded, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	executable := "/proc/self/fd/3"
	if uid != 0 {

		executable = p
	}
	cmd := exec.CommandContext(bounded, executable, args...)
	cmd.Args[0] = p
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin", "HOME=/nonexistent", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(stdin)
	out, errout := &boundedOutput{max: 4 << 20}, &boundedOutput{max: 4096}
	defer func() { clear(errout.b) }()
	cmd.Stdout = out
	cmd.Stderr = errout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if uid != 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}, NoSetGroups: false}
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		e := unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		if errors.Is(e, unix.ESRCH) {
			return os.ErrProcessDone
		}
		return e
	}
	cmd.WaitDelay = time.Second
	if uid != 0 {
		again, err := trustedExecutable(p)
		if err != nil {
			return nil, err
		}
		var original, current unix.Stat_t
		matched := unix.Fstat(int(f.Fd()), &original) == nil && unix.Fstat(int(again.Fd()), &current) == nil && fileIdentityOf(original) == fileIdentityOf(current)
		again.Close()
		if !matched {
			return nil, ErrDrift
		}
	}
	e = cmd.Run()
	if ctx.Err() != nil {
		clear(out.b)
		return nil, ctx.Err()
	}
	if e != nil || bounded.Err() != nil || out.overflow || errout.overflow {
		clear(out.b)
		return nil, ErrDependency
	}
	return out.b, nil
}
func runDiscard(ctx context.Context, t tool, args ...string) error {
	b, e := runTool(ctx, t, args, nil, 0, 0)
	clear(b)
	return e
}

type systemFacts struct {
	pgUID, pgGID   uint32
	apiUID, apiGID uint32
	pgMajor        int
	apiExists      bool
}

func numericIdentity(u *user.User) (uint32, uint32, error) {
	uid, e := strconv.ParseUint(u.Uid, 10, 32)
	if e != nil || uid == 0 || uid == uint64(^uint32(0)) {
		return 0, 0, ErrDependency
	}
	gid, e := strconv.ParseUint(u.Gid, 10, 32)
	if e != nil || gid == 0 || gid == uint64(^uint32(0)) {
		return 0, 0, ErrDependency
	}
	return uint32(uid), uint32(gid), nil
}
func dependencies(ctx context.Context) (systemFacts, error) {
	var f systemFacts
	if e := checkContext(ctx); e != nil {
		return f, e
	}
	if os.Geteuid() != 0 {
		return f, ErrDenied
	}
	var uts unix.Utsname
	if unix.Uname(&uts) != nil {
		return f, ErrDependency
	}
	arch := string(uts.Machine[:bytes.IndexByte(uts.Machine[:], 0)])
	if !supportedArch(arch) {
		return f, ErrUnsupported
	}
	b, e := os.ReadFile("/etc/os-release")
	if e != nil || len(b) > 4096 {
		return f, ErrDependency
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			values[k] = strings.Trim(v, "\"")
		}
	}
	if !supportedRelease(values["ID"], values["VERSION_ID"]) {
		return f, ErrUnsupported
	}
	f.pgMajor, e = installedPostgresMajor()
	if e != nil {
		return f, e
	}
	major := strconv.Itoa(f.pgMajor)
	packages := []string{"postgresql-" + major, "postgresql-client-" + major, "postgresql-common", "systemd", "wireguard-tools", "iproute2", "nftables", "passwd", "util-linux", "openvpn", "ocserv", "xl2tpd", "strongswan-starter", "libstrongswan-standard-plugins", "libcharon-extra-plugins"}
	args := append([]string{"-W", "-f=${Package}\t${Status}\n"}, packages...)
	status, e := runTool(ctx, toolPackages, args, nil, 0, 0)
	defer clear(status)
	if e != nil || !installedPackages(status, packages) {
		return f, ErrDependency
	}
	for _, p := range toolPaths {
		opened, e := trustedExecutable(p)
		if e != nil {
			return f, e
		}
		opened.Close()
	}

	for _, probe := range []struct {
		t    tool
		args []string
	}{
		{toolIP, []string{"-j", "link", "show", "dev", "lo"}},
		{toolNFT, []string{"-j", "list", "ruleset"}},
		{toolWG, []string{"--version"}},
		{toolSystemctl, []string{"--version"}},
		{toolSystemdAnalyze, []string{"--version"}},
	} {
		if e := runDiscard(ctx, probe.t, probe.args...); e != nil {
			return f, e
		}
	}
	for t := range postgresTools {
		raw, e := runTool(ctx, t, []string{"--version"}, nil, 0, 0)
		valid := e == nil && strings.Contains(string(raw), "(PostgreSQL) "+major+".")
		clear(raw)
		if !valid {
			return f, ErrDependency
		}
	}
	pg, e := user.Lookup("postgres")
	if e != nil {
		return f, ErrDependency
	}
	f.pgUID, f.pgGID, e = numericIdentity(pg)
	if e != nil {
		return f, e
	}
	api, e := user.Lookup("apadana")
	if e == nil {
		f.apiUID, f.apiGID, e = numericIdentity(api)
		if e != nil || f.apiUID == f.pgUID || f.apiGID == f.pgGID {
			return f, ErrConflict
		}
		f.apiExists = true
	} else {
		var unknown user.UnknownUserError
		if !errors.As(e, &unknown) {
			return f, ErrDependency
		}
	}
	return f, nil
}

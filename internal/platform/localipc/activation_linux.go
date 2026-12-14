//go:build linux

package localipc

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const activationName = "apadana-local-node"

func activationEnvironment() (present bool, valid bool) {
	values := make(map[string]string, 3)
	valid = true
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(key, "LISTEN_") {
			continue
		}
		present = true
		if key != "LISTEN_PID" && key != "LISTEN_FDS" && key != "LISTEN_FDNAMES" {
			valid = false
			continue
		}
		if _, duplicate := values[key]; duplicate {
			valid = false
		}
		values[key] = value
	}
	if !present {
		return false, true
	}
	return true, valid && len(values) == 3 && values["LISTEN_PID"] == strconv.Itoa(os.Getpid()) && values["LISTEN_FDS"] == "1" && values["LISTEN_FDNAMES"] == activationName
}

func activatedDescriptor(fd int, path string) (socketIdentity, error) {
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return socketIdentity{}, ErrDenied
	}
	domain, e1 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
	typeOf, e2 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	accept, e3 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	address, e4 := unix.Getsockname(fd)
	local, ok := address.(*unix.SockaddrUnix)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || domain != unix.AF_UNIX || typeOf != unix.SOCK_STREAM || accept != 1 || !ok || local.Name != path {
		return socketIdentity{}, ErrDenied
	}
	return socketIdentityOf(info), nil
}

func Activated(path string, apiUID, apiGID uint32) (*Listener, bool, error) {
	present, valid := activationEnvironment()
	if !present {
		return nil, false, nil
	}
	if !valid || !validSocketPath(path) || apiUID == 0 || apiUID == ^uint32(0) || apiGID == ^uint32(0) {
		return nil, true, ErrInvalid
	}
	if os.Geteuid() != 0 {
		return nil, true, ErrDenied
	}
	inherited, err := activatedDescriptor(3, path)
	if err != nil {
		return nil, true, err
	}
	parent, err := socketParent(path)
	if err != nil {
		return nil, true, err
	}
	adopted := false
	defer func() {
		if !adopted {
			_ = unix.Close(parent)
		}
	}()
	base := filepath.Base(path)
	before, err := socketStat(parent, base)
	if err != nil || !rootSocket(before) || before.Gid != apiGID {
		return nil, true, ErrDenied
	}
	identity := socketIdentityOf(before)
	if sameSocketParent(path, parent) != nil {
		return nil, true, ErrDenied
	}

	duplicate, err := unix.FcntlInt(uintptr(3), unix.F_DUPFD_CLOEXEC, 4)
	if err != nil {
		return nil, true, ErrIO
	}
	file := os.NewFile(uintptr(duplicate), "apadana-activated-listener")
	if file == nil {
		_ = unix.Close(duplicate)
		return nil, true, ErrIO
	}
	cloned, err := net.FileListener(file)
	_ = file.Close()
	if err != nil {
		return nil, true, ErrIO
	}
	listener, ok := cloned.(*net.UnixListener)
	if !ok {
		_ = cloned.Close()
		return nil, true, ErrDenied
	}
	listener.SetUnlinkOnClose(false)
	accepted := false
	defer func() {
		if !accepted {
			_ = listener.Close()
		}
	}()
	raw, err := listener.SyscallConn()
	if err != nil {
		return nil, true, ErrIO
	}
	var cloneIdentity socketIdentity
	var cloneErr error
	if err = raw.Control(func(fd uintptr) { cloneIdentity, cloneErr = activatedDescriptor(int(fd), path) }); err != nil || cloneErr != nil || cloneIdentity != inherited {
		return nil, true, ErrDenied
	}
	after, err := socketStat(parent, base)
	if err != nil || !rootSocket(after) || after.Gid != apiGID || socketIdentityOf(after) != identity || sameSocketParent(path, parent) != nil {
		return nil, true, ErrDenied
	}
	current, err := activatedDescriptor(3, path)
	if err != nil || current != inherited {
		return nil, true, ErrDenied
	}
	unix.CloseOnExec(3)
	flags, err := unix.FcntlInt(uintptr(3), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		return nil, true, ErrIO
	}
	adopted, accepted = true, true
	return &Listener{state: &listenerState{listener: listener, path: path, base: base, parent: parent, identity: identity, apiUID: apiUID, managerOwned: true}}, true, nil
}

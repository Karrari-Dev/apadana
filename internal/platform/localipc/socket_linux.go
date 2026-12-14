//go:build linux

package localipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type socketIdentity struct {
	dev, inode          uint64
	ctimeSec, ctimeNsec int64
	mode, uid, gid      uint32
}

func socketIdentityOf(s unix.Stat_t) socketIdentity {

	return socketIdentity{dev: uint64(s.Dev), inode: uint64(s.Ino), ctimeSec: s.Ctim.Sec, ctimeNsec: s.Ctim.Nsec, mode: s.Mode, uid: s.Uid, gid: s.Gid}
}

type Listener struct{ state *listenerState }
type listenerState struct {
	mu                sync.Mutex
	listener          *net.UnixListener
	path, base        string
	parent            int
	identity          socketIdentity
	apiUID            uint32
	closed, accepting bool
	managerOwned      bool
	once              sync.Once
	closeErr          error
}

func (Listener) String() string               { return "localipc.Listener[redacted]" }
func (l Listener) GoString() string           { return l.String() }
func (l Listener) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, l.String()) }

func validSocketPath(path string) bool {
	return len(path) > 1 && len(path) <= 100 && filepath.IsAbs(path) && filepath.Clean(path) == path && strings.IndexByte(path, 0) < 0 && filepath.Base(path) != "." && filepath.Base(path) != "/"
}
func rootDirectory(fd int) bool {
	var info unix.Stat_t
	return unix.Fstat(fd, &info) == nil && info.Mode&unix.S_IFMT == unix.S_IFDIR && info.Uid == 0 && info.Mode&022 == 0
}

func socketParent(path string) (int, error) {
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrDenied
	}
	if !rootDirectory(fd) {
		unix.Close(fd)
		return -1, ErrDenied
	}
	parent := filepath.Dir(path)
	if parent != "/" {
		for _, part := range strings.Split(strings.TrimPrefix(parent, "/"), "/") {
			next, err := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			unix.Close(fd)
			if err != nil {
				return -1, ErrDenied
			}
			fd = next
			if !rootDirectory(fd) {
				unix.Close(fd)
				return -1, ErrDenied
			}
		}
	}
	return fd, nil
}
func sameSocketParent(path string, original int) error {
	if !rootDirectory(original) {
		return ErrDenied
	}
	fresh, err := socketParent(path)
	if err != nil {
		return err
	}
	defer unix.Close(fresh)
	var old, current unix.Stat_t
	if unix.Fstat(original, &old) != nil || unix.Fstat(fresh, &current) != nil || old.Dev != current.Dev || old.Ino != current.Ino {
		return ErrDenied
	}
	return nil
}
func socketStat(parent int, base string) (unix.Stat_t, error) {
	var info unix.Stat_t
	err := unix.Fstatat(parent, base, &info, unix.AT_SYMLINK_NOFOLLOW)
	return info, err
}
func rootSocket(info unix.Stat_t) bool {
	return info.Mode&unix.S_IFMT == unix.S_IFSOCK && info.Uid == 0 && info.Mode&07777 == 0660 && info.Gid != ^uint32(0)
}
func refreshOwnedSocket(s *listenerState) error {
	info, err := socketStat(s.parent, s.base)
	if err != nil || info.Mode&unix.S_IFMT != unix.S_IFSOCK || info.Uid != 0 || socketIdentityOf(info) != s.identity {
		return ErrDenied
	}
	return nil
}

func chmodSocketViaProcFD(fd int) error {
	proc, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrIO
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return ErrDenied
	}
	if unix.Fchmodat(proc, strconv.Itoa(fd), 0660, 0) != nil {
		return ErrIO
	}
	return nil
}

func configureOwnedSocket(s *listenerState, gid uint32) error {
	fd, err := unix.Openat(s.parent, s.base, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrDenied
	}
	defer unix.Close(fd)
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFSOCK || info.Uid != 0 || socketIdentityOf(info) != s.identity {
		return ErrDenied
	}
	if unix.Fchownat(fd, "", 0, int(gid), unix.AT_EMPTY_PATH) != nil {
		return ErrIO
	}
	if unix.Fstat(fd, &info) != nil {
		return ErrIO
	}
	s.identity = socketIdentityOf(info)
	err = unix.Fchmodat(fd, "", 0660, unix.AT_EMPTY_PATH)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
		err = chmodSocketViaProcFD(fd)
	}
	if err != nil {
		return ErrIO
	}
	if unix.Fstat(fd, &info) != nil || !rootSocket(info) || info.Gid != gid {
		return ErrDenied
	}
	s.identity = socketIdentityOf(info)
	return refreshOwnedSocket(s)
}

func Listen(path string, apiUID, apiGID uint32) (*Listener, error) {
	if !validSocketPath(path) || apiUID == 0 || apiUID == ^uint32(0) || apiGID == ^uint32(0) {
		return nil, ErrInvalid
	}
	if os.Geteuid() != 0 {
		return nil, ErrDenied
	}
	parent, err := socketParent(path)
	if err != nil {
		return nil, err
	}
	adopted := false
	defer func() {
		if !adopted {
			_ = unix.Close(parent)
		}
	}()
	base := filepath.Base(path)
	if _, err := socketStat(parent, base); !errors.Is(err, unix.ENOENT) {
		return nil, ErrDenied
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
	if err != nil {
		return nil, ErrIO
	}

	listener.SetUnlinkOnClose(false)
	info, err := socketStat(parent, base)
	if err != nil || info.Mode&unix.S_IFMT != unix.S_IFSOCK || info.Uid != 0 {
		_ = listener.Close()
		return nil, ErrDenied
	}
	s := &listenerState{listener: listener, path: path, base: base, parent: parent, identity: socketIdentityOf(info), apiUID: apiUID}
	out := &Listener{state: s}
	adopted = true
	fail := func(err error) (*Listener, error) { _ = out.Close(); return nil, err }
	if err := sameSocketParent(path, parent); err != nil {
		return fail(err)
	}
	if err := configureOwnedSocket(s, apiGID); err != nil {
		return fail(err)
	}
	info, err = socketStat(parent, base)
	if err != nil || !rootSocket(info) || info.Gid != apiGID {
		return fail(ErrDenied)
	}
	if err := sameSocketParent(path, parent); err != nil {
		return fail(err)
	}
	return out, nil
}

func (l *Listener) Close() error {
	if l == nil || l.state == nil {
		return nil
	}
	s := l.state
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		if err := s.listener.Close(); err != nil {
			s.closeErr = ErrIO
		}
		defer unix.Close(s.parent)
		if s.managerOwned {
			return
		}
		if err := sameSocketParent(s.path, s.parent); err != nil {
			s.closeErr = err
			return
		}
		info, err := socketStat(s.parent, s.base)
		if errors.Is(err, unix.ENOENT) {
			return
		}
		if err != nil || info.Mode&unix.S_IFMT != unix.S_IFSOCK || info.Uid != 0 || socketIdentityOf(info) != s.identity {
			s.closeErr = ErrDenied
			return
		}
		if err := unix.Unlinkat(s.parent, s.base, 0); err != nil {
			s.closeErr = ErrIO
		}
	})
	return s.closeErr
}

func socketContextError(ctx context.Context, deadline time.Time, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return ErrIO
}

func (l *Listener) Accept(ctx context.Context) (out *Channel, err error) {
	if ctx == nil || l == nil || l.state == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := l.state
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrIO
	}
	if s.accepting {
		s.mu.Unlock()
		return nil, ErrBusy
	}
	s.accepting = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.accepting = false; s.mu.Unlock() }()
	op, cancel := context.WithTimeout(ctx, operationLimit)
	defer cancel()
	deadline, _ := op.Deadline()
	if err := s.listener.SetDeadline(deadline); err != nil {
		return nil, socketContextError(op, deadline, err)
	}
	callbackDone := make(chan struct{})
	stop := context.AfterFunc(op, func() { _ = s.listener.SetDeadline(time.Now()); close(callbackDone) })
	defer func() {
		if !stop() {
			<-callbackDone
		}
		if resetErr := s.listener.SetDeadline(time.Time{}); resetErr != nil && err == nil {
			if out != nil {
				_ = out.Close()
				out = nil
			}
			err = ErrIO
		}
	}()
	conn, err := s.listener.AcceptUnix()
	if err != nil {
		return nil, socketContextError(op, deadline, err)
	}
	if err := op.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	out, err = Wrap(conn, s.apiUID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed || op.Err() != nil {
		_ = out.Close()
		if op.Err() != nil {
			return nil, op.Err()
		}
		return nil, ErrIO
	}
	return out, nil
}

func Dial(ctx context.Context, path string) (*Channel, error) {
	if ctx == nil || !validSocketPath(path) {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	parent, err := socketParent(path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	before, err := socketStat(parent, filepath.Base(path))
	if err != nil || !rootSocket(before) {
		return nil, ErrDenied
	}
	op, cancel := context.WithTimeout(ctx, operationLimit)
	defer cancel()
	deadline, _ := op.Deadline()
	raw, err := (&net.Dialer{Timeout: operationLimit}).DialContext(op, "unix", path)
	if err != nil {
		return nil, socketContextError(op, deadline, err)
	}
	conn, ok := raw.(*net.UnixConn)
	if !ok {
		_ = raw.Close()
		return nil, ErrDenied
	}
	out, err := Wrap(conn, 0)
	if err != nil {
		return nil, err
	}
	if err := sameSocketParent(path, parent); err != nil {
		_ = out.Close()
		return nil, err
	}
	after, err := socketStat(parent, filepath.Base(path))
	if err != nil || !rootSocket(after) || socketIdentityOf(before) != socketIdentityOf(after) {
		_ = out.Close()
		return nil, ErrDenied
	}
	if err := op.Err(); err != nil {
		_ = out.Close()
		return nil, err
	}
	return out, nil
}

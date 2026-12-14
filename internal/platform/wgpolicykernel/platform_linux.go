//go:build linux

package wgpolicykernel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/nftmeta"
	"apadana.local/apadana/internal/platform/wgnative"
	"golang.org/x/sys/unix"
)

var toolPaths = map[string]string{"nft": "/usr/sbin/nft", "tc": "/usr/sbin/tc", "ip": "/usr/bin/ip"}

func bootNow() (int64, error) {
	var t unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &t) != nil || t.Sec < 0 || t.Sec > math.MaxInt64/1000000000 {
		return 0, ErrIdentity
	}
	return t.Sec*1e9 + t.Nsec, nil
}
func CaptureClock(now time.Time) (ClockSample, error) {
	if now.IsZero() || now.Unix() < 1 || now.Unix() > maxUnix {
		return ClockSample{}, ErrInvalid
	}
	ceil := now.Unix()
	if now.Nanosecond() != 0 {
		ceil++
	}
	if ceil > maxUnix {
		return ClockSample{}, ErrInvalid
	}
	boot, e := bootNow()
	if e != nil {
		return ClockSample{}, e
	}
	return ClockSample{ceil, boot}, nil
}
func securePath(path string, private bool, regular bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ErrStorage
	}
	for cur := path; ; cur = filepath.Dir(cur) {
		i, e := os.Lstat(cur)
		if e != nil || i.Mode()&os.ModeSymlink != 0 || i.Mode().Perm()&0022 != 0 {
			return ErrStorage
		}
		st, ok := i.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return ErrStorage
		}
		if cur == path {
			if regular {
				if !i.Mode().IsRegular() || st.Nlink != 1 {
					return ErrStorage
				}
			} else if !i.IsDir() {
				return ErrStorage
			}
			if private && i.Mode().Perm() != 0700 {
				return ErrStorage
			}
		} else if !i.IsDir() {
			return ErrStorage
		}
		if cur == "/" {
			break
		}
	}
	return nil
}
func safeTool(path string) error {
	if e := securePath(path, false, true); e != nil {
		return ErrUnsupported
	}
	i, e := os.Lstat(path)
	if e != nil || i.Mode().Perm()&0111 == 0 {
		return ErrUnsupported
	}
	return nil
}

const maxTCProfileBytes int64 = 64 << 20

func hashTCProfile(reader io.Reader) ([32]byte, int64, error) {
	if reader == nil {
		return [32]byte{}, 0, ErrUnsupported
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(reader, maxTCProfileBytes+1))
	if err != nil || n > maxTCProfileBytes {
		return [32]byte{}, n, ErrUnsupported
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, n, nil
}
func validTCProfileStat(s unix.Stat_t) bool {
	return s.Uid == 0 && s.Nlink == 1 && s.Mode&unix.S_IFMT == unix.S_IFREG && s.Mode&0022 == 0 && s.Mode&07000 == 0 && s.Mode&0111 != 0 && s.Size > 0 && s.Size <= maxTCProfileBytes
}
func sameTCProfileStat(a, b unix.Stat_t) bool {
	return validTCProfileStat(a) && validTCProfileStat(b) && a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
func New(ctx context.Context, cfg Config) (*Driver, error) {
	if ctx == nil || validateConfig(cfg) != nil {
		return nil, ErrInvalid
	}
	if os.Geteuid() != 0 {
		return nil, ErrUnsupported
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if e := securePath(cfg.OwnershipDirectory, true, false); e != nil {
		return nil, e
	}
	profiles, e := qualifyTools()
	if e != nil {
		return nil, e
	}
	if e := verifyPSched(); e != nil {
		return nil, e
	}
	native, e := wgnative.New()
	if e != nil {
		return nil, ErrUnsupported
	}
	if e = native.CheckIdentity(ctx, cfg.Native); e != nil {
		return nil, ErrIdentity
	}
	var ns unix.Stat_t
	if unix.Stat("/proc/self/ns/net", &ns) != nil {
		return nil, ErrIdentity
	}
	rootCtx, cancel := context.WithCancel(ctx)
	d := &Driver{cfg: cfg, names: derive(cfg), ctx: rootCtx, cancel: cancel, targets: map[uint16]persistedTarget{}, boot: bootNow}
	var keyChecked atomic.Int64
	d.identity = func(c context.Context) error {
		var current unix.Stat_t
		if unix.Stat("/proc/self/ns/net", &current) != nil || current.Ino != ns.Ino || current.Dev != ns.Dev {
			return ErrIdentity
		}
		if i, err := net.InterfaceByName(cfg.Native.Name); err != nil || i.Index != cfg.Native.Index {
			return ErrIdentity
		}
		if last := keyChecked.Load(); last == 0 || time.Since(time.Unix(0, last)) > time.Second {
			if native.CheckIdentity(c, cfg.Native) != nil {
				return ErrIdentity
			}
			keyChecked.Store(time.Now().UnixNano())
		}
		if index := d.ifbIndex.Load(); index != 0 {
			i, err := net.InterfaceByName(d.names.IFB)
			if err != nil || int64(i.Index) != index {
				return ErrIdentity
			}
			f, err := os.Open("/sys/class/net/" + d.names.IFB + "/ifalias")
			if err != nil {
				return ErrIdentity
			}
			alias, err := io.ReadAll(io.LimitReader(f, 128))
			_ = f.Close()
			if err != nil || strings.TrimSpace(string(alias)) != "apadana:"+d.marker.Owner {
				return ErrIdentity
			}
		}
		return nil
	}
	d.run = func(c context.Context, r execRequest, g wgnative.MutationGuard) ([]byte, error) {
		combined, stop := context.WithCancel(c)
		defer stop()
		done := context.AfterFunc(rootCtx, stop)
		defer done()
		profile, exists := profiles[r.tool]
		if !exists {
			return nil, ErrInvalid
		}
		return runToolProfile(combined, r, g, &profile)
	}

	d.classRead = d.readNativeTCClasses
	d.tableComment = nftmeta.TableComment

	dir := filepath.Join(cfg.OwnershipDirectory, cfg.InterfaceID+".kernel")
	if e = os.Mkdir(dir, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		cancel()
		return nil, ErrStorage
	}
	if securePath(dir, true, false) != nil {
		cancel()
		return nil, ErrStorage
	}
	fd, e := unix.Open(filepath.Join(dir, "owner.lock"), unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		cancel()
		return nil, ErrStorage
	}
	lock := os.NewFile(uintptr(fd), "policy-lock")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Nlink != 1 || st.Mode&07777 != 0600 || st.Mode&unix.S_IFMT != unix.S_IFREG || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = lock.Close()
		cancel()
		return nil, ErrConflict
	}
	d.release = func() error {
		e := unix.Flock(fd, unix.LOCK_UN)
		ce := lock.Close()
		if e != nil || ce != nil {
			return ErrStorage
		}
		return nil
	}
	ok := false
	defer func() {
		if !ok {
			cancel()
			_ = d.release()
		}
	}()
	cfgRaw, _ := json.Marshal(cfg)
	configHash := fmt.Sprintf("%x", sha256.Sum256(cfgRaw))
	ownerPath := filepath.Join(dir, "owner.json")
	raw, e := readPrivate(ownerPath, 4096)
	d.basePresent = e == nil
	if errors.Is(e, os.ErrNotExist) {
		var id [16]byte
		if _, e = rand.Read(id[:]); e != nil {
			return nil, ErrStorage
		}
		id[6] = id[6]&15 | 64
		id[8] = id[8]&63 | 128
		d.marker = marker{Version: 1, ConfigHash: configHash, Owner: fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])}
	} else if e != nil || strictJSON(raw, &d.marker) != nil || d.marker.Version != 1 || d.marker.ConfigHash != configHash || !command.ValidID(d.marker.Owner) || d.marker.IFBIndex < 0 {
		return nil, ErrStorage
	}
	d.saveBase = func(m marker) error { return writePrivate(dir, "owner.json", m, true) }
	d.saveTarget = func(n uint16, p persistedTarget) error {
		return writePrivate(dir, fmt.Sprintf("peer-%04x.json", n), p, true)
	}
	d.saveFast = func(n uint16, p persistedTarget) error {
		return writeFast(dir, fmt.Sprintf("peer-%04x.json", n), p)
	}
	d.flushDir = func() error { return syncPrivateDir(dir) }
	d.deleteTarget = func(n uint16) error {
		p := filepath.Join(dir, fmt.Sprintf("peer-%04x.json", n))
		if _, e := readPrivate(p, 16384); e != nil && !errors.Is(e, os.ErrNotExist) {
			return ErrStorage
		}
		if e := os.Remove(p); e != nil && !errors.Is(e, os.ErrNotExist) {
			return ErrStorage
		}
		f, e := os.Open(dir)
		if e != nil {
			return ErrStorage
		}
		defer f.Close()
		if f.Sync() != nil {
			return ErrStorage
		}
		return nil
	}
	f, e := os.Open(dir)
	if e != nil {
		return nil, ErrStorage
	}
	entries, e := f.ReadDir(maxPeers + 36)
	_ = f.Close()
	if e != nil && e != io.EOF || len(entries) > maxPeers+34 {
		return nil, ErrStorage
	}
	pendingCount := 0
	for _, entry := range entries {
		name := entry.Name()
		if name == "owner.lock" || name == "owner.json" {
			continue
		}
		if strings.HasPrefix(name, ".pending-") {
			pendingCount++
			if pendingCount > 32 || safePending(filepath.Join(dir, name)) != nil {
				return nil, ErrStorage
			}
			continue
		}
		if len(name) != 14 || !strings.HasPrefix(name, "peer-") || !strings.HasSuffix(name, ".json") {
			return nil, ErrStorage
		}
		n, er := strconv.ParseUint(name[5:9], 16, 16)
		if er != nil || n == 0 || n >= 65535 || fmt.Sprintf("peer-%04x.json", n) != name {
			return nil, ErrStorage
		}
		raw, er = readPrivate(filepath.Join(dir, name), 16384)
		var p persistedTarget
		if er != nil || strictJSON(raw, &p) != nil {
			if er != nil || !json.Valid(raw) {
				_ = os.Remove(filepath.Join(dir, name))
				continue
			}
			return nil, ErrStorage
		}
		if p.Removing && p.Prepared || p.Previous != nil && p.Previous.Previous != nil {
			return nil, ErrStorage
		}
		t, er := decodeRecord(p)
		if er != nil {
			return nil, ErrStorage
		}
		minor, er := d.target(t)
		if er != nil || uint16(n) != minor {
			return nil, ErrStorage
		}
		if p.Previous != nil {
			old, er := decodeRecord(*p.Previous)
			if er != nil {
				return nil, ErrStorage
			}
			oldMinor, er := d.target(old)
			if er != nil || oldMinor != minor {
				return nil, ErrStorage
			}
		}
		d.targets[minor] = p
	}
	if len(d.targets) > 0 && !d.basePresent {
		return nil, ErrStorage
	}
	d.ifbIndex.Store(int64(d.marker.IFBIndex))
	if e = d.publishTargets(); e != nil {
		return nil, e
	}

	d.ready.Store(false)
	ok = true
	return d, nil
}

func safePending(path string) error {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return ErrStorage
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Size < 0 || st.Size > 16384 {
		return ErrStorage
	}
	return nil
}

func strictJSON(raw []byte, out any) error {
	if len(raw) == 0 {
		return ErrStorage
	}
	if uniqueDocument(raw, 6) != nil {
		return ErrStorage
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return ErrStorage
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrStorage
	}
	canonical, err := json.Marshal(out)
	if err != nil {
		return ErrStorage
	}
	var original, encoded any
	if json.Unmarshal(raw, &original) != nil || json.Unmarshal(canonical, &encoded) != nil || !sameJSON(original, encoded) {
		return ErrStorage
	}
	return nil
}

func readPrivate(path string, limit int64) ([]byte, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		if errors.Is(e, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, ErrStorage
	}
	f := os.NewFile(uintptr(fd), "policy-state")
	defer f.Close()
	var a, b unix.Stat_t
	if unix.Fstat(fd, &a) != nil || a.Uid != 0 || a.Nlink != 1 || a.Mode&unix.S_IFMT != unix.S_IFREG || a.Mode&07777 != 0600 || a.Size < 1 || a.Size > limit {
		return nil, ErrStorage
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit || unix.Fstat(fd, &b) != nil || a.Dev != b.Dev || a.Ino != b.Ino || a.Size != b.Size || a.Mtim != b.Mtim || a.Ctim != b.Ctim {
		return nil, ErrStorage
	}
	return raw, nil
}
func syncPrivateDir(dir string) error {
	parent, e := os.Open(dir)
	if e != nil {
		return ErrStorage
	}
	defer parent.Close()
	if parent.Sync() != nil {
		return ErrStorage
	}
	return nil
}

func writePrivate(dir, name string, value any, syncParent bool) error {
	return writeDurable(dir, name, value, true, syncParent)
}

func writeFast(dir, name string, value any) error {
	return writeDurable(dir, name, value, false, false)
}

func writeDurable(dir, name string, value any, syncFile, syncParent bool) error {
	raw, e := json.Marshal(value)
	if e != nil || len(raw) > 16384 {
		return ErrStorage
	}
	dest := filepath.Join(dir, name)
	if _, e := readPrivate(dest, 16384); e != nil && !errors.Is(e, os.ErrNotExist) {
		return ErrStorage
	}
	f, e := os.CreateTemp(dir, ".pending-")
	if e != nil {
		return ErrStorage
	}
	temp := f.Name()
	defer os.Remove(temp)
	if f.Chmod(0600) != nil {
		f.Close()
		return ErrStorage
	}
	if _, e = f.Write(raw); e != nil {
		f.Close()
		return ErrStorage
	}
	if syncFile && f.Sync() != nil {
		f.Close()
		return ErrStorage
	}
	if f.Close() != nil || os.Rename(temp, dest) != nil {
		return ErrStorage
	}
	if !syncParent {
		return nil
	}
	return syncPrivateDir(dir)
}

type capture struct {
	data           []byte
	count, limit   int
	keep, overflow bool
	cancel         context.CancelFunc
}

func (b *capture) Write(p []byte) (int, error) {
	if b.count+len(p) > b.limit {
		b.overflow = true
		b.cancel()
		return 0, ErrOutputLimit
	}
	b.count += len(p)
	if b.keep {
		b.data = append(b.data, p...)
	}
	return len(p), nil
}
func runTool(ctx context.Context, r execRequest, g wgnative.MutationGuard) ([]byte, error) {
	return runToolProfile(ctx, r, g, nil)
}
func runToolProfile(ctx context.Context, r execRequest, g wgnative.MutationGuard, expected *toolProfile) ([]byte, error) {
	path, ok := toolPaths[r.tool]
	if !ok || ctx == nil || len(r.args) > 48 || len(r.input) > 64<<20 {
		return nil, ErrInvalid
	}
	if r.mutation && g == nil {
		return nil, ErrGuardDenied
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	tool, profile, e := openToolProfile(path, expected)
	if e != nil {
		return nil, e
	}
	defer tool.Close()
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	cmd := exec.CommandContext(bounded, "/proc/self/fd/3", r.args...)
	cmd.Args[0] = path
	cmd.ExtraFiles = []*os.File{tool}
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		e := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(e, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return e
	}
	out := &capture{limit: 64 << 20, keep: true, cancel: cancel}
	errout := &capture{limit: 4096, keep: true, cancel: cancel}
	cmd.Stdout, cmd.Stderr = out, errout
	if r.prepare != nil {
		var e error
		r.input, e = r.prepare()
		if e != nil {
			return nil, e
		}
		if len(r.input) > 64<<20 {
			return nil, ErrInvalid
		}
	}
	cmd.Stdin = bytes.NewReader(r.input)
	if e := bounded.Err(); e != nil {
		return nil, e
	}
	if r.mutation && g(bounded) != nil {
		return nil, ErrGuardDenied
	}
	if e := bounded.Err(); e != nil {
		return nil, e
	}
	var current unix.Stat_t
	if unix.Fstat(int(tool.Fd()), &current) != nil || !sameTCProfileStat(profile.stat, current) {
		return nil, ErrUnsupported
	}
	e = cmd.Start()
	if e == nil {
		e = cmd.Wait()
	}
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if out.overflow || errout.overflow {
		return nil, ErrOutputLimit
	}
	if errors.Is(bounded.Err(), context.DeadlineExceeded) {
		log.Printf("wireguard kernel policy %s %s timed out", r.tool, strings.Join(r.args, " "))
		return nil, ErrTimeout
	}
	if bounded.Err() != nil {
		return nil, context.Canceled
	}
	if e != nil {
		log.Printf("wireguard kernel policy %s %s failed: %v: %s", r.tool, strings.Join(r.args, " "), e, strings.TrimSpace(string(errout.data)))
		return nil, ErrNative
	}
	return out.data, nil
}

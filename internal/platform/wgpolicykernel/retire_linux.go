//go:build linux

package wgpolicykernel

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/wgnative"
	"golang.org/x/sys/unix"
)

func RetireBootOwnership(ctx context.Context, old Config, oldBootID, currentBootID string, guard wgnative.MutationGuard) error {
	if ctx == nil || validateConfig(old) != nil || !command.ValidID(oldBootID) || !command.ValidID(currentBootID) || oldBootID == currentBootID {
		return ErrInvalid
	}
	if guard == nil {
		return ErrGuardDenied
	}
	if os.Geteuid() != 0 {
		return ErrUnsupported
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if securePath(old.OwnershipDirectory, true, false) != nil {
		return ErrStorage
	}
	for _, tool := range []string{"ip", "nft"} {
		if safeTool(toolPaths[tool]) != nil {
			return ErrUnsupported
		}
	}
	var namespace unix.Stat_t
	if unix.Stat("/proc/self/ns/net", &namespace) != nil {
		return ErrIdentity
	}
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		var now unix.Stat_t
		if unix.Stat("/proc/self/ns/net", &now) != nil || now.Dev != namespace.Dev || now.Ino != namespace.Ino {
			return ErrIdentity
		}
		boot, e := retirementBootID()
		if e != nil || boot != currentBootID {
			return ErrIdentity
		}
		return retirementKernelAbsent(ctx, old, runTool)
	}
	if e := check(); e != nil {
		return e
	}
	return retireBootDirectory(ctx, old, oldBootID, guard, check)
}

func retirementBootID() (string, error) {
	fd, e := unix.Open("/proc/sys/kernel/random/boot_id", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return "", ErrIdentity
	}
	f := os.NewFile(uintptr(fd), "native boot identity")
	defer f.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return "", ErrIdentity
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65))
	if e != nil || len(raw) != 37 || raw[36] != '\n' || !command.ValidID(string(raw[:36])) {
		return "", ErrIdentity
	}
	return string(raw[:36]), nil
}

func retirementKernelAbsent(ctx context.Context, cfg Config, run runFunc) error {
	raw, e := run(ctx, execRequest{tool: "ip", args: []string{"-j", "-d", "link", "show"}}, nil)
	if e != nil {
		return e
	}
	links, e := tcList(raw)
	if e != nil || links == nil {
		return ErrVerify
	}
	names := derive(cfg)
	for _, link := range links {
		name, ok := link["ifname"].(string)
		if !ok || name == "" {
			return ErrVerify
		}
		if name == cfg.Native.Name || name == names.IFB {
			return ErrConflict
		}
	}
	raw, e = run(ctx, execRequest{tool: "nft", args: []string{"-j", "list", "tables"}}, nil)
	if e != nil {
		return e
	}
	objects, e := nftObjects(raw)
	if e != nil {
		return e
	}
	for _, entry := range objects {
		for kind, raw := range entry {
			if kind == "metainfo" {
				continue
			}
			if kind != "table" {
				return ErrVerify
			}
			var table struct {
				Family, Name string
				Handle       json.RawMessage
			}
			d := json.NewDecoder(strings.NewReader(string(raw)))
			d.DisallowUnknownFields()
			if d.Decode(&table) != nil || table.Family == "" || table.Name == "" {
				return ErrVerify
			}
			if table.Name == names.Table {
				return ErrConflict
			}
		}
	}
	return nil
}

func retireBootDirectory(ctx context.Context, cfg Config, oldBoot string, guard wgnative.MutationGuard, check func() error) error {
	parent, e := unix.Open(cfg.OwnershipDirectory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return ErrStorage
	}
	defer unix.Close(parent)
	source := cfg.InterfaceID + ".kernel"
	archive := source + ".retired-" + oldBoot
	var sourceStat, archiveStat unix.Stat_t
	sourceErr := unix.Fstatat(parent, source, &sourceStat, unix.AT_SYMLINK_NOFOLLOW)
	archiveErr := unix.Fstatat(parent, archive, &archiveStat, unix.AT_SYMLINK_NOFOLLOW)
	already := errors.Is(sourceErr, unix.ENOENT) && archiveErr == nil
	if sourceErr != nil && !already || archiveErr != nil && !errors.Is(archiveErr, unix.ENOENT) || sourceErr == nil && archiveErr == nil {
		return ErrConflict
	}
	name := source
	if already {
		name = archive
	}
	dir := filepath.Join(cfg.OwnershipDirectory, name)
	if securePath(dir, true, false) != nil {
		return ErrStorage
	}
	dirFD, e := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return ErrStorage
	}
	defer unix.Close(dirFD)
	var initial unix.Stat_t
	if unix.Fstat(dirFD, &initial) != nil {
		return ErrStorage
	}
	lockFD, e := unix.Openat(dirFD, "owner.lock", unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return ErrStorage
	}
	defer unix.Close(lockFD)
	var lockStat unix.Stat_t
	if unix.Fstat(lockFD, &lockStat) != nil || lockStat.Uid != 0 || lockStat.Nlink != 1 || lockStat.Mode&07777 != 0600 || lockStat.Mode&unix.S_IFMT != unix.S_IFREG || lockStat.Size != 0 {
		return ErrStorage
	}
	if unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrBusy
	}
	defer unix.Flock(lockFD, unix.LOCK_UN)
	digest, e := retirementInventory(ctx, cfg, dir)
	if e != nil {
		return e
	}
	if e = check(); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if guard(ctx) != nil {
		return ErrGuardDenied
	}

	again, e := retirementInventory(ctx, cfg, dir)
	var current unix.Stat_t
	if e != nil || again != digest || unix.Fstatat(parent, name, &current, unix.AT_SYMLINK_NOFOLLOW) != nil || current.Dev != initial.Dev || current.Ino != initial.Ino {
		return ErrStorage
	}
	if already {
		if unix.Fsync(parent) != nil {
			return ErrStorage
		}
		return nil
	}
	if e = check(); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if guard(ctx) != nil {
		return ErrGuardDenied
	}
	if unix.Renameat2(parent, source, parent, archive, unix.RENAME_NOREPLACE) != nil || unix.Fsync(parent) != nil {
		return ErrStorage
	}
	return nil
}

func retirementInventory(ctx context.Context, cfg Config, dir string) ([32]byte, error) {
	var zero [32]byte
	f, e := os.Open(dir)
	if e != nil {
		return zero, ErrStorage
	}
	entries, e := f.ReadDir(maxPeers + 36)
	f.Close()
	if e != nil && e != io.EOF || len(entries) > maxPeers+34 {
		return zero, ErrStorage
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	rawConfig, _ := json.Marshal(cfg)
	configHash := fmt.Sprintf("%x", sha256.Sum256(rawConfig))
	raw, e := retirementPrivate(filepath.Join(dir, "owner.json"), 4096, false)
	var owner marker
	if e != nil || strictJSON(raw, &owner) != nil || owner.Version != 1 || owner.ConfigHash != configHash || !command.ValidID(owner.Owner) || owner.IFBIndex < 0 || owner.IFBIndex > 2147483647 {
		return zero, ErrStorage
	}
	h := sha256.New()
	_, _ = h.Write([]byte("apadana.kernel.retired.inventory.v1\x00"))
	pending := 0
	d := &Driver{cfg: cfg}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return zero, e
		}
		name := entry.Name()
		if !entry.Type().IsRegular() {
			return zero, ErrStorage
		}
		if name == "owner.lock" {
			continue
		}
		if name == "owner.json" {
			raw, e = retirementPrivate(filepath.Join(dir, name), 4096, false)
		} else if strings.HasPrefix(name, ".pending-") {
			pending++
			if pending > 32 {
				return zero, ErrStorage
			}
			raw, e = retirementPrivate(filepath.Join(dir, name), 16384, true)
		} else {
			if len(name) != 14 || !strings.HasPrefix(name, "peer-") || !strings.HasSuffix(name, ".json") {
				return zero, ErrStorage
			}
			n, er := strconv.ParseUint(name[5:9], 16, 16)
			if er != nil || n == 0 || n >= 65535 || fmt.Sprintf("peer-%04x.json", n) != name {
				return zero, ErrStorage
			}
			raw, e = retirementPrivate(filepath.Join(dir, name), 16384, false)
			var record persistedTarget
			if e != nil || strictJSON(raw, &record) != nil || record.Removing && record.Prepared || record.Previous != nil && record.Previous.Previous != nil {
				return zero, ErrStorage
			}
			if t, er := decodeRecord(record); er != nil {
				return zero, ErrStorage
			} else if minor, er := d.target(t); er != nil || minor != uint16(n) {
				return zero, ErrStorage
			}
			if record.Previous != nil {
				t, er := decodeRecord(*record.Previous)
				if er != nil {
					return zero, ErrStorage
				}
				if minor, er := d.target(t); er != nil || minor != uint16(n) {
					return zero, ErrStorage
				}
			}
		}
		if e != nil {
			return zero, ErrStorage
		}
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(raw)))
		_, _ = h.Write([]byte(name + "\x00"))
		_, _ = h.Write(size[:])
		_, _ = h.Write(raw)
	}
	copy(zero[:], h.Sum(nil))
	return zero, nil
}

func retirementPrivate(path string, limit int64, empty bool) ([]byte, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrStorage
	}
	f := os.NewFile(uintptr(fd), "policy-pending")
	defer f.Close()
	var a, b unix.Stat_t
	if unix.Fstat(fd, &a) != nil || a.Uid != 0 || a.Nlink != 1 || a.Mode&07777 != 0600 || a.Mode&unix.S_IFMT != unix.S_IFREG || a.Size < 0 || a.Size > limit || !empty && a.Size == 0 {
		return nil, ErrStorage
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit || unix.Fstat(fd, &b) != nil || a.Dev != b.Dev || a.Ino != b.Ino || a.Size != b.Size || a.Mtim != b.Mtim || a.Ctim != b.Ctim {
		return nil, ErrStorage
	}
	return raw, nil
}

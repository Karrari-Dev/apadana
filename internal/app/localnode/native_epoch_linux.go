//go:build linux

package localnode

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log"
	"math"
	"net/netip"
	"os"
	"strings"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"golang.org/x/sys/unix"
)

const nativeBootPath = "/proc/sys/kernel/random/boot_id"

func parseNativeBoot(raw []byte) (string, error) {
	if len(raw) != 37 || raw[36] != '\n' {
		return "", ErrInterface
	}
	id := string(raw[:36])
	if !command.ValidID(id) || id != strings.ToLower(id) {
		return "", ErrInterface
	}
	return id, nil
}

func readNativeBoot() (string, error) {
	fd, err := unix.Open(nativeBootPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", ErrInterface
	}
	f := os.NewFile(uintptr(fd), "native boot identity")
	if f == nil {
		_ = unix.Close(fd)
		return "", ErrInterface
	}
	defer f.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return "", ErrInterface
	}
	raw, err := io.ReadAll(io.LimitReader(f, 38))
	if err != nil {
		return "", ErrInterface
	}
	return parseNativeBoot(raw)
}

func startupEpochID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrRuntime
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	var out [36]byte
	hex.Encode(out[:8], b[:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:], b[10:])
	return string(out[:]), nil
}

func bindNativeEpochs(ctx context.Context, node string, owned []wireguardexec.OwnedInterface, j *journal.Store, native *wgnative.Driver) error {
	if ctx == nil || j == nil || native == nil || !command.ValidID(node) || len(owned) == 0 || len(owned) > 64 {
		return ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := wireguardexec.NewStaticResolver(node, owned[0].NamespaceID, owned); err != nil {
		return ErrConfig
	}
	boot, err := readNativeBoot()
	if err != nil {
		return err
	}
	for i := range owned {
		short, cancel := context.WithTimeout(ctx, 10*time.Second)

		values, err := native.ReadCounters(short, owned[i].Native)
		if err == nil {
			err = bindObservedNativeEpoch(short, node, &owned[i], boot, values, j)
		}
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
	return ctx.Err()
}

func bindObservedNativeEpoch(ctx context.Context, node string, iface *wireguardexec.OwnedInterface, boot string, values []wgnative.PeerCounters, j *journal.Store) error {
	if ctx == nil || j == nil || iface == nil || !command.ValidID(boot) || boot != strings.ToLower(boot) {
		return ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stamp, err := wireguardexec.InterfaceIdentity(node, *iface)
	if err != nil {
		return ErrConfig
	}
	if len(values) > wgepoch.MaxRecoveryPeers {
		return ErrInterface
	}
	observed := make(map[[32]byte]wgnative.PeerCounters, len(values))
	for _, v := range values {
		if v.PublicKey == ([32]byte{}) || v.ReceiveBytes > math.MaxInt64 || v.TransmitBytes > math.MaxInt64 {
			return ErrInterface
		}
		if _, ok := observed[v.PublicKey]; ok {
			return ErrInterface
		}
		observed[v.PublicKey] = v
	}
	snapshot, err := j.ReadNativeRecovery(ctx, iface.ID)
	if err != nil {
		return startupEpochError(ctx, err)
	}
	if snapshot.Epoch == nil {
		if snapshot.State != "unknown" || len(snapshot.Resources) != 0 || len(values) != 0 {
			return ErrInterface
		}

		return bindFreshNativeEpoch(ctx, j, node, *iface, boot, stamp)
	}
	old := *snapshot.Epoch
	if old.NodeID != node || old.InterfaceID != iface.ID || old.InterfaceIdentity != stamp {
		if old.NodeID != node || old.InterfaceID != iface.ID || !adoptRecordedPool(node, iface, old.InterfaceIdentity) {
			return ErrInterface
		}
		stamp, err = wireguardexec.InterfaceIdentity(node, *iface)
		if err != nil || stamp != old.InterfaceIdentity {
			return ErrInterface
		}
	}
	if old.BootID == boot {
		if snapshot.State != "bound" || old.InterfaceIndex != int64(iface.Native.Index) {
			return ErrInterface
		}

		for key := range observed {
			retired, err := j.ObservedPeerRetired(ctx, iface.ID, key)
			if err != nil {
				return startupEpochError(ctx, err)
			}
			if retired {
				delete(observed, key)
			}
		}
		if err = checkSameBootCounters(snapshot, observed); err != nil {
			return err
		}

		if err = j.BindNativeEpoch(ctx, old); err != nil {
			return startupEpochError(ctx, err)
		}
		return ctx.Err()
	}
	if len(values) != 0 {
		return ErrInterface
	}
	if snapshot.State == "bound" {
		return continueNativeEpoch(ctx, j, node, *iface, boot, stamp)
	}
	if snapshot.State != "lost" {
		return ErrInterface
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return bindFreshNativeEpoch(ctx, j, node, *iface, boot, stamp)
}

func adoptRecordedPool(node string, iface *wireguardexec.OwnedInterface, want [32]byte) bool {
	configured := iface.Pool
	if iface.IdentityPool.IsValid() || !configured.IsValid() || configured.Bits() >= 30 {
		return false
	}
	found := netip.Prefix{}
	matches := 0
	for bits := configured.Bits() + 1; bits <= 30; bits++ {
		candidate := netip.PrefixFrom(iface.ServerAddress, bits).Masked()
		if candidate.Bits() != bits || !configured.Contains(candidate.Addr()) || !candidate.Contains(iface.ServerAddress) {
			continue
		}
		trial := *iface
		trial.Pool = candidate
		trial.IdentityPool = netip.Prefix{}
		stamp, err := wireguardexec.InterfaceIdentity(node, trial)
		if err != nil || stamp != want {
			continue
		}
		found = candidate
		matches++
	}
	if matches != 1 {
		return false
	}
	trial := *iface
	trial.IdentityPool = found
	stamp, err := wireguardexec.InterfaceIdentity(node, trial)
	if err != nil || stamp != want {
		return false
	}
	iface.IdentityPool = found
	return true
}

func checkSameBootCounters(snapshot journal.NativeRecoverySnapshot, observed map[[32]byte]wgnative.PeerCounters) error {
	known := make(map[[32]byte]bool, len(snapshot.Resources))
	for _, r := range snapshot.Resources {
		known[r.PublicKey] = true
		v, present := observed[r.PublicKey]
		if !present {
			continue
		}
		if r.Counter == nil {
			if r.PeerState == "reserved" {
				continue
			}
			return ErrInterface
		}
		if v.ReceiveBytes < uint64(r.Counter.Latest.UploadBytes) || v.TransmitBytes < uint64(r.Counter.Latest.DownloadBytes) {
			continue
		}
	}
	for key := range observed {
		if !known[key] {
			return ErrInterface
		}
	}
	return nil
}

func readStartupEpoch(j *journal.Store, iface string) *journal.NativeRecoverySnapshot {
	c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	v, err := j.ReadNativeRecovery(c, iface)
	if err != nil {
		return nil
	}
	return &v
}

func bindFreshNativeEpoch(ctx context.Context, j *journal.Store, node string, iface wireguardexec.OwnedInterface, boot string, stamp [32]byte) error {
	id, err := startupEpochID()
	if err != nil {
		return err
	}
	want := wgepoch.NativeEpoch{Version: 1, NodeID: node, InterfaceID: iface.ID, EpochID: id, BootID: boot, InterfaceIndex: int64(iface.Native.Index), InterfaceIdentity: stamp}
	if err = j.BindNativeEpoch(ctx, want); err != nil {
		confirmed := readStartupEpoch(j, iface.ID)
		if confirmed == nil || confirmed.State != "bound" || confirmed.Epoch == nil || *confirmed.Epoch != want {
			return startupEpochError(ctx, err)
		}
	}
	return ctx.Err()
}

func startupEpochError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err == context.Canceled || err == context.DeadlineExceeded {
		return err
	}
	return ErrInterface
}

func continueNativeEpoch(ctx context.Context, j *journal.Store, node string, iface wireguardexec.OwnedInterface, boot string, stamp [32]byte) error {
	id, err := startupEpochID()
	if err != nil {
		return err
	}
	next := wgepoch.NativeEpoch{Version: 1, NodeID: node, InterfaceID: iface.ID, EpochID: id, BootID: boot, InterfaceIndex: int64(iface.Native.Index), InterfaceIdentity: stamp}
	counters, err := j.ContinueNativeEpoch(ctx, next)
	if err != nil {
		return startupEpochError(ctx, err)
	}
	resumed := make([]wireguardexec.ResumedCounter, len(counters))
	for i, c := range counters {
		resumed[i] = wireguardexec.ResumedCounter{PublicKey: c.PublicKey, Lifetime: c.Lifetime, UploadBytes: c.UploadBytes, DownloadBytes: c.DownloadBytes}
	}
	if err = wireguardexec.SeedCounterContinuity(wireguardexec.CounterContinuityPath, iface.Native.Name, resumed); err != nil {
		return err
	}
	log.Printf("wireguard interface=%s continued on a new boot with %d peers", iface.ID, len(counters))
	return ctx.Err()
}

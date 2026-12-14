package wireguardexec

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sync"

	"apadana.local/apadana/internal/platform/wgnative"
)

var CounterContinuityPath string

type peerContinuity struct {
	Lifetime string `json:"lifetime,omitempty"`
	RawRx    uint64 `json:"raw_rx"`
	RawTx    uint64 `json:"raw_tx"`
	OffRx    uint64 `json:"off_rx"`
	OffTx    uint64 `json:"off_tx"`
}

type counterContinuity struct {
	sync.Mutex
	path  string
	peers map[string]peerContinuity
}

func newCounterContinuity(path string) *counterContinuity {
	return &counterContinuity{path: path, peers: loadContinuity(path)}
}

func (e *Executor) continuousCounters(ctx context.Context, reader nativeCounterReader, iface wgnative.Interface, lifetimes map[[32]byte]string) ([]wgnative.PeerCounters, error) {
	values, err := reader.ReadCounters(ctx, iface)
	if err != nil {
		return nil, err
	}
	return e.continuity.apply(iface.Name, values, lifetimes)
}

func (continuity *counterContinuity) apply(name string, values []wgnative.PeerCounters, lifetimes map[[32]byte]string) ([]wgnative.PeerCounters, error) {
	if continuity == nil {
		return values, nil
	}
	continuity.Lock()
	defer continuity.Unlock()
	changed := false
	out := make([]wgnative.PeerCounters, len(values))
	for i, v := range values {
		key := name + " " + hex.EncodeToString(v.PublicKey[:])
		st := continuity.peers[key]
		next := st
		if lifetime, known := lifetimes[v.PublicKey]; known && lifetime != st.Lifetime {
			next = peerContinuity{Lifetime: lifetime}
		}
		if v.ReceiveBytes < next.RawRx {
			next.OffRx += next.RawRx
		}
		if v.TransmitBytes < next.RawTx {
			next.OffTx += next.RawTx
		}
		next.RawRx, next.RawTx = v.ReceiveBytes, v.TransmitBytes
		if next.OffRx > math.MaxInt64 || next.OffTx > math.MaxInt64 || v.ReceiveBytes > math.MaxInt64-next.OffRx || v.TransmitBytes > math.MaxInt64-next.OffTx {
			return nil, ErrNative
		}
		if next != st {
			continuity.peers[key] = next
			changed = true
		}
		v.ReceiveBytes += next.OffRx
		v.TransmitBytes += next.OffTx
		out[i] = v
	}
	if changed {
		saveContinuity(continuity.path, continuity.peers)
	}
	return out, nil
}

func loadContinuity(path string) map[string]peerContinuity {
	peers := map[string]peerContinuity{}
	if path == "" {
		return peers
	}
	body, err := os.ReadFile(path)
	if err != nil || len(body) > 8<<20 {
		return peers
	}
	if json.Unmarshal(body, &peers) != nil || peers == nil {
		return map[string]peerContinuity{}
	}
	return peers
}

func saveContinuity(path string, peers map[string]peerContinuity) {
	if path == "" {
		return
	}
	body, err := json.Marshal(peers)
	if err != nil {
		return
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if os.WriteFile(tmp, body, 0o600) != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

type ResumedCounter struct {
	PublicKey                  [32]byte
	Lifetime                   string
	UploadBytes, DownloadBytes int64
}

func SeedCounterContinuity(path, name string, counters []ResumedCounter) error {
	if path == "" {
		return nil
	}
	if name == "" {
		return ErrInvalid
	}
	peers := loadContinuity(path)
	prefix := name + " "
	for key := range peers {
		if len(key) > len(prefix) && key[:len(prefix)] == prefix {
			delete(peers, key)
		}
	}
	for _, c := range counters {
		if c.UploadBytes < 0 || c.DownloadBytes < 0 || c.PublicKey == ([32]byte{}) || c.Lifetime == "" {
			return ErrInvalid
		}
		peers[prefix+hex.EncodeToString(c.PublicKey[:])] = peerContinuity{Lifetime: c.Lifetime, OffRx: uint64(c.UploadBytes), OffTx: uint64(c.DownloadBytes)}
	}
	body, err := json.Marshal(peers)
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(body); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

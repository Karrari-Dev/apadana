package wgpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/command"
)

const Version int64 = 1
const MaxEncodedSize = 4096
const maxUnix int64 = 253402300799

var ErrInvalid = errors.New("invalid wireguard policy")

type Spec struct {
	Version            int64  `json:"version"`
	UserID             string `json:"user_id"`
	NodeID             string `json:"node_id"`
	ResourceID         string `json:"resource_id"`
	Generation         int64  `json:"generation"`
	Revision           int64  `json:"revision"`
	Lifetime           string `json:"lifetime"`
	MeterEpoch         string `json:"meter_epoch"`
	SpeedKbps          *int64 `json:"speed_kbps"`
	VolumeBytes        *int64 `json:"volume_bytes"`
	KnownSpentUpload   int64  `json:"known_spent_upload"`
	KnownSpentDownload int64  `json:"known_spent_download"`
	MaxConnections     *int64 `json:"max_connections"`
	ConnectionMode     string `json:"connection_mode"`
	ExpiryMode         string `json:"expiry_mode"`
	DeadlineUnix       int64  `json:"deadline_unix"`
	FirstObservedUnix  int64  `json:"first_observed_unix"`
	FirstObservedDays  int64  `json:"first_observed_days"`
}
type Snapshot struct {
	spec      Spec
	canonical string
	digest    [32]byte
}

func (Snapshot) String() string               { return "wgpolicy.Snapshot[metadata]" }
func (p Snapshot) GoString() string           { return p.String() }
func (p Snapshot) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, p.String()) }
func clone(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func copySpec(s Spec) Spec {
	s.SpeedKbps = clone(s.SpeedKbps)
	s.VolumeBytes = clone(s.VolumeBytes)
	s.MaxConnections = clone(s.MaxConnections)
	return s
}
func New(in Spec) (Snapshot, error) {
	s := copySpec(in)
	if s.Version != Version || !command.ValidID(s.UserID) || !command.ValidID(s.NodeID) || !command.ValidID(s.ResourceID) || !command.ValidID(s.Lifetime) || !command.ValidID(s.MeterEpoch) || s.Generation < 1 || s.Revision < 1 || s.KnownSpentUpload < 0 || s.KnownSpentDownload < 0 {
		return Snapshot{}, ErrInvalid
	}
	if s.SpeedKbps != nil && (*s.SpeedKbps < 0 || *s.SpeedKbps > 100000000) || s.VolumeBytes != nil && *s.VolumeBytes < 0 || s.MaxConnections != nil && *s.MaxConnections < 1 {
		return Snapshot{}, ErrInvalid
	}
	if s.SpeedKbps != nil && *s.SpeedKbps == 0 {
		s.SpeedKbps = nil
	}
	if s.VolumeBytes != nil && *s.VolumeBytes == 0 {
		s.VolumeBytes = nil
	}
	if s.ConnectionMode != "strict" && s.ConnectionMode != "soft" && s.ConnectionMode != "unlimited" {
		return Snapshot{}, ErrInvalid
	}
	switch s.ExpiryMode {
	case "none":
		if s.DeadlineUnix != 0 || s.FirstObservedUnix != 0 || s.FirstObservedDays != 0 {
			return Snapshot{}, ErrInvalid
		}
	case "fixed", "duration_days":
		if s.DeadlineUnix < 1 || s.DeadlineUnix > maxUnix || s.FirstObservedUnix != 0 || s.FirstObservedDays != 0 {
			return Snapshot{}, ErrInvalid
		}
	case "first_connection":
		if s.FirstObservedDays < 1 || s.FirstObservedDays > 3650 || s.FirstObservedUnix < 0 || s.FirstObservedUnix > maxUnix {
			return Snapshot{}, ErrInvalid
		}
		if s.FirstObservedUnix == 0 {
			if s.DeadlineUnix != 0 {
				return Snapshot{}, ErrInvalid
			}
		} else {
			d, e := firstDeadline(s.FirstObservedUnix, s.FirstObservedDays)
			if e != nil || d != s.DeadlineUnix {
				return Snapshot{}, ErrInvalid
			}
		}
	default:
		return Snapshot{}, ErrInvalid
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > MaxEncodedSize {
		return Snapshot{}, ErrInvalid
	}
	sum := sha256.Sum256(append([]byte("apadana.wireguard.policy.v1\x00"), raw...))
	return Snapshot{s, string(raw), sum}, nil
}
func firstDeadline(first, days int64) (int64, error) {
	if first < 1 || first > maxUnix || days < 1 || days > 3650 || first > maxUnix-days*86400 {
		return 0, ErrInvalid
	}
	return first + days*86400, nil
}
func (p Snapshot) Valid() bool { return p.canonical != "" && p.digest != ([32]byte{}) }
func (p Snapshot) Spec() Spec  { return copySpec(p.spec) }
func (p Snapshot) Canonical() []byte {
	if !p.Valid() {
		return nil
	}
	return []byte(p.canonical)
}
func (p Snapshot) Digest() [32]byte { return p.digest }
func (p Snapshot) EffectiveDeadline(first int64) (int64, error) {
	if !p.Valid() {
		return 0, ErrInvalid
	}
	s := p.spec
	if s.ExpiryMode != "first_connection" {
		if first != 0 {
			return 0, ErrInvalid
		}
		return s.DeadlineUnix, nil
	}
	if s.FirstObservedUnix != 0 {
		if first != 0 && first != s.FirstObservedUnix {
			return 0, ErrInvalid
		}
		return s.DeadlineUnix, nil
	}
	if first == 0 {
		return 0, nil
	}
	return firstDeadline(first, s.FirstObservedDays)
}
func (p Snapshot) QuotaReached(up, down int64) (bool, error) {
	if !p.Valid() || up < 0 || down < 0 {
		return false, ErrInvalid
	}
	if p.spec.VolumeBytes == nil {
		return false, nil
	}
	limit := *p.spec.VolumeBytes
	return up >= limit || down >= limit-up, nil
}

const decodedLimit = 8192

var decoded struct {
	sync.Mutex
	items map[string]Snapshot
}

func Decode(raw []byte) (Snapshot, error) {
	decoded.Lock()
	p, ok := decoded.items[string(raw)]
	decoded.Unlock()
	if ok {
		return p, nil
	}
	p, err := decode(raw)
	if err != nil {
		return Snapshot{}, err
	}
	decoded.Lock()
	if decoded.items == nil || len(decoded.items) >= decodedLimit {
		decoded.items = make(map[string]Snapshot, 1024)
	}
	decoded.items[string(raw)] = p
	decoded.Unlock()
	return p, nil
}

func decode(raw []byte) (Snapshot, error) {
	if len(raw) == 0 || len(raw) > MaxEncodedSize || !utf8.Valid(raw) {
		return Snapshot{}, ErrInvalid
	}

	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return Snapshot{}, ErrInvalid
	}
	keys := map[string]bool{}
	for d.More() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok || keys[key] {
			return Snapshot{}, ErrInvalid
		}
		keys[key] = true
		var v json.RawMessage
		if d.Decode(&v) != nil || len(v) == 0 || v[0] == '{' || v[0] == '[' {
			return Snapshot{}, ErrInvalid
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim('}') {
		return Snapshot{}, ErrInvalid
	}
	if _, e = d.Token(); e != io.EOF {
		return Snapshot{}, ErrInvalid
	}
	expected := []string{"version", "user_id", "node_id", "resource_id", "generation", "revision", "lifetime", "meter_epoch", "speed_kbps", "volume_bytes", "known_spent_upload", "known_spent_download", "max_connections", "connection_mode", "expiry_mode", "deadline_unix", "first_observed_unix", "first_observed_days"}
	if len(keys) != len(expected) {
		return Snapshot{}, ErrInvalid
	}
	for _, k := range expected {
		if !keys[k] {
			return Snapshot{}, ErrInvalid
		}
	}
	var s Spec
	if json.Unmarshal(raw, &s) != nil {
		return Snapshot{}, ErrInvalid
	}

	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	for k, v := range fields {
		if bytes.Equal(v, []byte("null")) && k != "speed_kbps" && k != "volume_bytes" && k != "max_connections" {
			return Snapshot{}, ErrInvalid
		}
	}
	return New(s)
}

package wgepoch

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

const MaxLossEncodedSize = 8192
const MaxLossBatch = 4
const MaxRecoveryPeers = 65534

const KnownContinuityVersion int64 = 1

var ErrInvalid = errors.New("invalid wireguard native epoch metadata")

type NativeEpoch struct {
	Version           int64    `json:"version"`
	NodeID            string   `json:"node_id"`
	InterfaceID       string   `json:"interface_id"`
	EpochID           string   `json:"epoch_id"`
	BootID            string   `json:"boot_id"`
	InterfaceIndex    int64    `json:"interface_index"`
	InterfaceIdentity [32]byte `json:"interface_identity"`
}

func (e NativeEpoch) Valid() bool {
	return e.Version == 1 && command.ValidID(e.NodeID) && command.ValidID(e.InterfaceID) && command.ValidID(e.EpochID) && command.ValidID(e.BootID) && e.InterfaceIndex > 0 && e.InterfaceIndex <= 2147483647 && e.InterfaceIdentity != ([32]byte{})
}

type CommandProof struct {
	ID        string   `json:"id"`
	Revision  int64    `json:"revision"`
	Operation string   `json:"operation"`
	State     string   `json:"state"`
	Digest    [32]byte `json:"digest"`
}

type CounterEvidence struct {
	UserID       string             `json:"user_id"`
	Baseline     accounting.Sample  `json:"baseline"`
	Latest       accounting.Sample  `json:"latest"`
	Acknowledged accounting.Sample  `json:"acknowledged"`
	FrozenFlight *accounting.Sample `json:"frozen_flight"`
}

type PolicyProof struct {
	CommandID       string          `json:"command_id"`
	CommandRevision int64           `json:"command_revision"`
	CommandDigest   [32]byte        `json:"command_digest"`
	CanonicalPolicy json.RawMessage `json:"canonical_policy"`
}

type Resource struct {
	ResourceID         string                     `json:"resource_id"`
	Generation         int64                      `json:"generation"`
	PublicKey          [32]byte                   `json:"public_key"`
	AddressIPv4        string                     `json:"address_ipv4"`
	CredentialRevision int64                      `json:"credential_revision"`
	PSKRefID           string                     `json:"psk_ref_id"`
	PSKRefVersion      int64                      `json:"psk_ref_version"`
	PeerState          string                     `json:"peer_state"`
	Command            CommandProof               `json:"command"`
	Counter            *CounterEvidence           `json:"counter"`
	Policy             *PolicyProof               `json:"policy"`
	MeterEpoch         string                     `json:"meter_epoch"`
	FirstObservedUnix  int64                      `json:"first_observed_unix"`
	FirstUse           *wgpolicy.FirstUseEvidence `json:"first_use"`
	KnownUploadBytes   int64                      `json:"known_upload_bytes"`
	KnownDownloadBytes int64                      `json:"known_download_bytes"`
}

type EpochLoss struct {
	Version       int64       `json:"version"`
	RecoveryID    string      `json:"recovery_id"`
	OldEpoch      NativeEpoch `json:"old_epoch"`
	CurrentBootID string      `json:"current_boot_id"`
	Tail          string      `json:"tail"`
	Resource      Resource    `json:"resource"`
}

func (NativeEpoch) String() string               { return "wgepoch.NativeEpoch[metadata]" }
func (e NativeEpoch) GoString() string           { return e.String() }
func (e NativeEpoch) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, e.String()) }
func (EpochLoss) String() string                 { return "wgepoch.EpochLoss[metadata]" }
func (e EpochLoss) GoString() string             { return e.String() }
func (e EpochLoss) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, e.String()) }
func (Resource) String() string                  { return "wgepoch.Resource[metadata]" }
func (r Resource) GoString() string              { return r.String() }
func (r Resource) Format(s fmt.State, _ rune)    { _, _ = io.WriteString(s, r.String()) }

func validateResource(node string, r Resource) error {
	a, err := netip.ParsePrefix(r.AddressIPv4)
	c := r.Command
	if !command.ValidID(r.ResourceID) || r.Generation < 1 || r.PublicKey == ([32]byte{}) || err != nil || !a.Addr().Is4() || a.Bits() != 32 || a.String() != r.AddressIPv4 || r.CredentialRevision < 1 || (r.PSKRefID == "") != (r.PSKRefVersion == 0) || r.PSKRefID != "" && (!command.ValidID(r.PSKRefID) || r.PSKRefVersion < 1) || r.PeerState != "active" && r.PeerState != "reserved" || !command.ValidID(c.ID) || c.Revision < 1 || c.Operation != "ensure" && c.Operation != "remove" || c.State != "pending" && c.State != "completed" || c.Digest == ([32]byte{}) || r.KnownUploadBytes < 0 || r.KnownDownloadBytes < 0 || r.FirstObservedUnix < 0 || r.FirstObservedUnix > 253402300799 {
		return ErrInvalid
	}
	if r.Counter != nil {
		v := r.Counter
		if !command.ValidID(v.UserID) || v.UserID == r.ResourceID || !command.ValidID(v.Baseline.Lifetime) || v.Baseline.Sequence != 1 || v.Baseline.Terminal || v.Latest.Terminal || v.Acknowledged.Terminal {
			return ErrInvalid
		}
		if next, err := accounting.Advance(&v.Baseline, v.Acknowledged); err != nil || next.Stale {
			return ErrInvalid
		}
		if next, err := accounting.Advance(&v.Acknowledged, v.Latest); err != nil || next.Stale {
			return ErrInvalid
		}
		if r.KnownUploadBytes < v.Latest.UploadBytes-v.Baseline.UploadBytes || r.KnownDownloadBytes < v.Latest.DownloadBytes-v.Baseline.DownloadBytes {
			return ErrInvalid
		}
		if v.FrozenFlight != nil {
			f := v.FrozenFlight
			if f.Terminal || f.Sequence <= v.Acknowledged.Sequence || f.Sequence > v.Latest.Sequence {
				return ErrInvalid
			}
			if next, err := accounting.Advance(&v.Acknowledged, *f); err != nil || next.Stale {
				return ErrInvalid
			}
			if next, err := accounting.Advance(f, v.Latest); err != nil || next.Stale {
				return ErrInvalid
			}
		}
	}
	if r.Policy == nil {
		if r.MeterEpoch != "" || r.FirstObservedUnix != 0 || r.FirstUse != nil {
			return ErrInvalid
		}
		return nil
	}
	p := r.Policy
	snapshot, err := wgpolicy.Decode(p.CanonicalPolicy)
	if err != nil || !bytes.Equal(snapshot.Canonical(), p.CanonicalPolicy) || !command.ValidID(p.CommandID) || p.CommandRevision < 1 || p.CommandRevision > c.Revision || p.CommandDigest == ([32]byte{}) || p.CommandID == c.ID && (p.CommandRevision != c.Revision || p.CommandDigest != c.Digest) || p.CommandRevision == c.Revision && p.CommandID != c.ID || r.Counter == nil {
		return ErrInvalid
	}
	s := snapshot.Spec()
	if s.NodeID != node || s.ResourceID != r.ResourceID || s.Generation != r.Generation || s.UserID != r.Counter.UserID || s.Lifetime != r.Counter.Baseline.Lifetime || s.MeterEpoch != r.MeterEpoch || r.KnownUploadBytes < s.KnownSpentUpload || r.KnownDownloadBytes < s.KnownSpentDownload {
		return ErrInvalid
	}
	if r.FirstObservedUnix == 0 {
		if r.FirstUse != nil {
			return ErrInvalid
		}
	} else {
		if r.FirstUse == nil {
			return ErrInvalid
		}
		f := *r.FirstUse
		if _, _, err := wgpolicy.CanonicalFirstUse(f); err != nil || f.NodeID != node || f.UserID != s.UserID || f.MeterEpoch != s.MeterEpoch || f.ObservedUnix != r.FirstObservedUnix {
			return ErrInvalid
		}
	}
	if s.FirstObservedUnix != 0 && s.FirstObservedUnix != r.FirstObservedUnix {
		return ErrInvalid
	}
	return nil
}

func CanonicalResource(node string, r Resource) ([]byte, error) {
	if !command.ValidID(node) || validateResource(node, r) != nil {
		return nil, ErrInvalid
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > MaxLossEncodedSize-1024 {
		return nil, ErrInvalid
	}
	return raw, nil
}

func CanonicalLoss(e EpochLoss) ([]byte, [32]byte, error) {
	if e.Version != 1 || !command.ValidID(e.RecoveryID) || !e.OldEpoch.Valid() || !command.ValidID(e.CurrentBootID) || e.CurrentBootID == e.OldEpoch.BootID || e.Tail != "unknown" || validateResource(e.OldEpoch.NodeID, e.Resource) != nil {
		return nil, [32]byte{}, ErrInvalid
	}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > MaxLossEncodedSize {
		return nil, [32]byte{}, ErrInvalid
	}
	h := sha256.New()
	_, _ = h.Write([]byte("apadana.wireguard.epoch-loss.v1\x00"))
	_, _ = h.Write(raw)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return raw, sum, nil
}

func DecodeLoss(raw []byte) (EpochLoss, error) {
	var e EpochLoss
	if len(raw) == 0 || len(raw) > MaxLossEncodedSize || json.Unmarshal(raw, &e) != nil {
		return e, ErrInvalid
	}
	canonical, _, err := CanonicalLoss(e)
	if err != nil || !bytes.Equal(raw, canonical) {
		return EpochLoss{}, ErrInvalid
	}
	return e, nil
}

func (e EpochLoss) ResolutionCause() string {
	if _, _, err := CanonicalLoss(e); err != nil {
		return "invalid_evidence"
	}
	if e.Resource.Policy == nil {
		return "policy_unknown"
	}
	p, _ := wgpolicy.Decode(e.Resource.Policy.CanonicalPolicy)
	s := p.Spec()
	if s.VolumeBytes != nil {
		return "finite_quota_tail_unknown"
	}
	if s.ExpiryMode == "first_connection" && e.Resource.FirstObservedUnix == 0 {
		return "first_use_unknown"
	}
	return ""
}

func (e EpochLoss) ContinuityBlockReason(version int64) string {
	if version != KnownContinuityVersion {
		return "continuity_policy_unknown"
	}
	if _, _, err := CanonicalLoss(e); err != nil {
		return "invalid_evidence"
	}
	if e.Resource.Policy == nil || e.Resource.Counter == nil {
		return "policy_unknown"
	}
	return ""
}

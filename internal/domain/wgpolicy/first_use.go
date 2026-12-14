package wgpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
)

type FirstUseEvidence struct {
	Version         int64             `json:"version"`
	NodeID          string            `json:"node_id"`
	CommandID       string            `json:"command_id"`
	UserID          string            `json:"user_id"`
	ResourceID      string            `json:"resource_id"`
	MeterEpoch      string            `json:"meter_epoch"`
	Lifetime        string            `json:"lifetime"`
	CommandRevision int64             `json:"command_revision"`
	Generation      int64             `json:"generation"`
	PolicyRevision  int64             `json:"policy_revision"`
	ObservedUnix    int64             `json:"observed_unix"`
	CommandDigest   [32]byte          `json:"command_digest"`
	PolicyDigest    [32]byte          `json:"policy_digest"`
	Sample          accounting.Sample `json:"sample"`
}

const MaxFirstUseBatch = 32
const MaxFirstUseEncodedSize = 4096

func (FirstUseEvidence) String() string               { return "wgpolicy.FirstUseEvidence[metadata]" }
func (e FirstUseEvidence) GoString() string           { return e.String() }
func (e FirstUseEvidence) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, e.String()) }

func CanonicalFirstUse(e FirstUseEvidence) ([]byte, [32]byte, error) {
	if e.Version != 1 || !command.ValidID(e.NodeID) || !command.ValidID(e.CommandID) || !command.ValidID(e.UserID) || !command.ValidID(e.ResourceID) || e.UserID == e.ResourceID || !command.ValidID(e.MeterEpoch) || !command.ValidID(e.Lifetime) || e.CommandRevision < 1 || e.Generation < 1 || e.PolicyRevision < 1 || e.ObservedUnix < 1 || e.ObservedUnix > maxUnix || e.CommandDigest == ([32]byte{}) || e.PolicyDigest == ([32]byte{}) || e.Sample.Lifetime != e.Lifetime || e.Sample.Sequence <= 1 || e.Sample.UploadBytes < 0 || e.Sample.DownloadBytes < 0 || e.Sample.UploadBytes == 0 && e.Sample.DownloadBytes == 0 {
		return nil, [32]byte{}, ErrInvalid
	}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > MaxFirstUseEncodedSize {
		return nil, [32]byte{}, ErrInvalid
	}
	h := sha256.New()
	_, _ = h.Write([]byte("apadana.wireguard.first-use.v1\x00"))
	_, _ = h.Write(raw)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return raw, digest, nil
}

func DecodeFirstUse(raw []byte) (FirstUseEvidence, error) {
	var e FirstUseEvidence
	if len(raw) == 0 || len(raw) > MaxFirstUseEncodedSize || json.Unmarshal(raw, &e) != nil {
		return FirstUseEvidence{}, ErrInvalid
	}
	canonical, _, err := CanonicalFirstUse(e)
	if err != nil || !bytes.Equal(raw, canonical) {
		return FirstUseEvidence{}, ErrInvalid
	}
	return e, nil
}

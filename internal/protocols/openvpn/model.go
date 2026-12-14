package openvpn

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"apadana.local/apadana/internal/domain/command"
)

const ClientKind = "openvpn.client.v1"

var ErrInvalid = errors.New("invalid openvpn client command")

const redacted = "openvpn.Client[REDACTED]"

type SecretRef struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
}

type ClientSpec struct {
	CertificateRef SecretRef
	PasswordRef    SecretRef
}

func (ClientSpec) String() string                 { return redacted }
func (ClientSpec) GoString() string               { return redacted }
func (ClientSpec) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

type DecodedCommand struct {
	Envelope command.Command
	Digest   [sha256.Size]byte
	Client   ClientSpec
}

func (DecodedCommand) String() string                 { return redacted }
func (DecodedCommand) GoString() string               { return redacted }
func (DecodedCommand) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

type clientPayload struct {
	Kind           string          `json:"kind"`
	CertificateRef json.RawMessage `json:"certificate_ref"`
	PasswordRef    json.RawMessage `json:"password_ref"`
}

func DecodeClientCommand(incoming command.Command) (DecodedCommand, error) {
	canonical, digest, err := command.Canonicalize(incoming)
	if err != nil {
		return DecodedCommand{}, ErrInvalid
	}
	fields, ok := exactObject(canonical.Payload, []string{"kind", "certificate_ref", "password_ref"}, "")
	if !ok {
		return DecodedCommand{}, ErrInvalid
	}
	var wire clientPayload
	if json.Unmarshal(canonical.Payload, &wire) != nil || wire.Kind != ClientKind {
		return DecodedCommand{}, ErrInvalid
	}
	certificate, ok := decodeRef(fields["certificate_ref"])
	if !ok {
		return DecodedCommand{}, ErrInvalid
	}
	password, ok := decodeRef(fields["password_ref"])
	if !ok || password.ID == certificate.ID {
		return DecodedCommand{}, ErrInvalid
	}
	var sum [sha256.Size]byte
	copy(sum[:], digest)
	return DecodedCommand{Envelope: canonical, Digest: sum, Client: ClientSpec{CertificateRef: certificate, PasswordRef: password}}, nil
}

func decodeRef(raw json.RawMessage) (SecretRef, bool) {
	if _, ok := exactObject(raw, []string{"id", "version"}, ""); !ok {
		return SecretRef{}, false
	}
	var ref SecretRef
	if json.Unmarshal(raw, &ref) != nil || !command.ValidID(ref.ID) || ref.Version <= 0 {
		return SecretRef{}, false
	}
	return ref, true
}

func exactObject(raw []byte, required []string, optional string) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	for key := range fields {
		allowed := optional != "" && key == optional
		for _, name := range required {
			allowed = allowed || key == name
		}
		if !allowed {
			return nil, false
		}
	}
	for _, key := range required {
		if _, exists := fields[key]; !exists {
			return nil, false
		}
	}
	return fields, true
}

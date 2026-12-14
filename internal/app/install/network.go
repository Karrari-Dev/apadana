package install

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
)

type networkState struct {
	Version                                         int `json:"version"`
	NodeID, InterfaceID, BootID, RequestHash, Phase string
	Index                                           int
	ForwardWasEnabled                               bool
	PreviousBootID                                  string `json:"previous_boot_id,omitempty"`
	PreviousIndex                                   int    `json:"previous_index,omitempty"`
}

func natNames(n networkDisk) (string, string) {
	h := sha256.Sum256([]byte(n.NodeID + "/" + n.InterfaceID))
	suffix := hexBytes(h[:8])
	return "apdn_" + suffix, "apadana-net:" + suffix
}

func (networkState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.NetworkState[metadata]")
}
func validNetworkState(n networkState) bool {
	base := uuid(n.NodeID) && uuid(n.InterfaceID) && uuid(n.BootID) && hexLower(n.RequestHash, 64) && n.Index >= 0 && n.Index <= 2147483647
	phase := n.Phase == "planned" && n.Index == 0 || n.Phase == "created" && n.Index > 0 || n.Phase == "ready" && n.Index > 0
	if n.Version == 1 {
		return base && phase && n.PreviousBootID == "" && n.PreviousIndex == 0
	}
	return n.Version == 2 && base && uuid(n.PreviousBootID) && n.PreviousBootID != n.BootID && n.PreviousIndex > 0 && n.PreviousIndex <= 2147483647 && (phase || n.Phase == "retiring" && n.Index == 0)
}
func sealNetworkState(n networkState, seed [32]byte) ([]byte, error) {
	if !validNetworkState(n) {
		return nil, ErrInvalid
	}
	raw, e := json.Marshal(n)
	if e != nil {
		return nil, ErrStorage
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	sig := ed25519.Sign(key, append([]byte("apadana.install.network.v1\x00"), raw...))
	return json.Marshal(signedOwnership{base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(sig)})
}
func openNetworkState(raw []byte, seed [32]byte) (networkState, error) {
	var signed signedOwnership
	var n networkState
	if decodeStrict(raw, 8192, &signed) != nil {
		return n, ErrDrift
	}
	body, e := base64.StdEncoding.Strict().DecodeString(signed.Body)
	if e != nil || base64.StdEncoding.EncodeToString(body) != signed.Body {
		return n, ErrDrift
	}
	sig, e := base64.StdEncoding.Strict().DecodeString(signed.Signature)
	if e != nil || len(sig) != 64 {
		return n, ErrDrift
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), append([]byte("apadana.install.network.v1\x00"), body...), sig) || decodeStrict(body, 4096, &n) != nil || !validNetworkState(n) || !bytes.Equal(body, mustJSON(n)) {
		return networkState{}, ErrDrift
	}
	return n, nil
}
func natProgram(s WireGuardSpec, table, owner string) []byte {
	return []byte("add table ip " + table + " { comment \"" + owner + "\"; }\nadd chain ip " + table + " postrouting { type nat hook postrouting priority 100; policy accept; }\nadd rule ip " + table + " postrouting iifname \"" + interfaceNameOwned + "\" oifname \"" + s.EgressInterface + "\" ip saddr " + s.Pool.String() + " masquerade comment \"" + owner + "\"\n")
}

func nativeFields(raw []byte, names ...string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return false
	}
	allowed := map[string]bool{}
	for _, n := range names {
		allowed[n] = true
	}
	for k := range object {
		if !allowed[k] {
			return false
		}
	}
	return true
}

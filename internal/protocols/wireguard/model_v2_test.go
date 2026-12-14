package wireguard

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

func policyCodecFixture(t *testing.T, operation, purpose string, revision int64) (command.Command, PeerSpec, wgpolicy.Snapshot) {
	t.Helper()
	v := modelCommand(t, payload())
	v.Operation = operation
	v.Revision = revision
	d, e := DecodePeerCommand(modelCommand(t, payload()))
	if e != nil {
		t.Fatal(e)
	}
	p := d.Peer
	if operation == "remove" {
		p.PresharedKeyRef = nil
	}
	lifetime := v.ID
	if revision > 1 {
		lifetime = "55555555-5555-4555-8555-555555555555"
	}
	policy, e := wgpolicy.New(wgpolicy.Spec{Version: 1, UserID: "66666666-6666-4666-8666-666666666666", NodeID: v.NodeID, ResourceID: v.ResourceID, Generation: v.Generation, Revision: 1, Lifetime: lifetime, MeterEpoch: "77777777-7777-4777-8777-777777777777", ConnectionMode: "unlimited", ExpiryMode: "none"})
	if e != nil {
		t.Fatal(e)
	}
	v.Payload = nil
	return v, p, policy
}
func TestPeerV2StrictSnapshotAndOriginalLifetime(t *testing.T) {
	for _, tc := range []struct {
		op, purpose string
		rev         int64
	}{{"ensure", "peer", 1}, {"ensure", "policy", 2}, {"remove", "peer", 3}} {
		t.Run(tc.op+tc.purpose, func(t *testing.T) {
			c, p, s := policyCodecFixture(t, tc.op, tc.purpose, tc.rev)
			d, e := NewPeerCommandV2(c, p, tc.purpose, s)
			if e != nil || d.Purpose != tc.purpose || d.Policy.Digest() != s.Digest() {
				t.Fatal("valid v2 policy envelope rejected")
			}
			again, e := DecodePeerCommand(d.Envelope)
			if e != nil || again.Digest != d.Digest || again.Policy.Digest() != s.Digest() {
				t.Fatal("v2 canonical replay changed")
			}
			for _, edit := range []func(map[string]json.RawMessage){func(m map[string]json.RawMessage) { delete(m, "policy") }, func(m map[string]json.RawMessage) { m["purpose"] = json.RawMessage(`"unknown"`) }, func(m map[string]json.RawMessage) { m["policy"] = json.RawMessage(`null`) }, func(m map[string]json.RawMessage) { m["Policy"] = m["policy"]; delete(m, "policy") }, func(m map[string]json.RawMessage) { m["extra"] = json.RawMessage(`true`) }} {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(d.Envelope.Payload, &fields)
				edit(fields)
				bad := d.Envelope
				bad.Payload, _ = json.Marshal(fields)
				if _, e := DecodePeerCommand(bad); e != ErrInvalid {
					t.Fatal("ambiguous v2 payload accepted")
				}
			}
		})
	}
}
func TestPeerV2BindingAndPurposeReject(t *testing.T) {
	c, p, s := policyCodecFixture(t, "ensure", "peer", 1)
	for _, tc := range []struct {
		name string
		edit func(*command.Command, *PeerSpec, *wgpolicy.Spec, *string)
	}{
		{"node", func(c *command.Command, _ *PeerSpec, _ *wgpolicy.Spec, _ *string) {
			c.NodeID = "99999999-9999-4999-8999-999999999999"
		}},
		{"resource", func(c *command.Command, _ *PeerSpec, _ *wgpolicy.Spec, _ *string) {
			c.ResourceID = "99999999-9999-4999-8999-999999999999"
		}},
		{"generation", func(c *command.Command, _ *PeerSpec, _ *wgpolicy.Spec, _ *string) { c.Generation++ }},
		{"initial-lifetime", func(_ *command.Command, _ *PeerSpec, s *wgpolicy.Spec, _ *string) {
			s.Lifetime = "99999999-9999-4999-8999-999999999999"
		}},
		{"policy-rev1", func(_ *command.Command, _ *PeerSpec, _ *wgpolicy.Spec, purpose *string) { *purpose = "policy" }},
		{"peer-rev2", func(c *command.Command, _ *PeerSpec, _ *wgpolicy.Spec, _ *string) { c.Revision = 2 }},
		{"remove-psk", func(c *command.Command, _ *PeerSpec, _ *wgpolicy.Spec, _ *string) {
			c.Operation = "remove"
			c.Revision = 2
		}},
		{"user-peer", func(_ *command.Command, _ *PeerSpec, s *wgpolicy.Spec, _ *string) { s.UserID = s.ResourceID }},
		{"ignored-payload", func(c *command.Command, _ *PeerSpec, _ *wgpolicy.Spec, _ *string) { c.Payload = json.RawMessage(`{}`) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc, pp, sp, purpose := c, p, s.Spec(), "peer"
			tc.edit(&cc, &pp, &sp, &purpose)
			ss, e := wgpolicy.New(sp)
			if e != nil {
				t.Fatal("invalid fixture")
			}
			if _, e := NewPeerCommandV2(cc, pp, purpose, ss); e != ErrInvalid {
				t.Fatal("invalid policy binding/purpose accepted")
			}
		})
	}
}
func TestPeerV2DoesNotChangeV1(t *testing.T) {
	c := modelCommand(t, payload())
	after, e := DecodePeerCommand(c)

	const digest = "9b16cc60f08a63b9ed707b18663e30497e01ae8075100e0856fcb510310427c1"
	const canonical = `{"address_ipv4":"10.41.0.2/32","credential_revision":1,"interface_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","kind":"wireguard.peer.v1","preshared_key_ref":{"id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","version":1},"public_key":"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`
	if e != nil || after.Purpose != "" || after.Policy.Valid() || hex.EncodeToString(after.Digest[:]) != digest || !bytes.Equal([]byte(canonical), after.Envelope.Payload) {
		t.Fatal("legacy v1 bytes or semantics changed")
	}
	bad := payload()
	bad["purpose"] = "policy"
	bad["policy"] = map[string]any{}
	if _, e := DecodePeerCommand(modelCommand(t, bad)); e != ErrInvalid {
		t.Fatal("v1 silently adopted policy fields")
	}
}

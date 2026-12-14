package wgservice

import (
	"bytes"
	"testing"
)

func TestSharedVolumeAddsEveryProtocolAndNode(t *testing.T) {
	up, down, err := sharedVolume(100, 80, 0, 0, 0, 0)
	if err != nil || up != 100 || down != 80 {
		t.Fatalf("wireguard only = %d %d %v", up, down, err)
	}
	up, down, err = sharedVolume(100, 80, 0, 0, 25, 15)
	if err != nil || up != 125 || down != 95 {
		t.Fatalf("live openvpn = %d %d %v", up, down, err)
	}
	up, down, err = sharedVolume(140, 90, 40, 10, 40, 10)
	if err != nil || up != 140 || down != 90 {
		t.Fatalf("committed openvpn = %d %d %v", up, down, err)
	}
	if _, _, err = sharedVolume(10, 10, 11, 0, 0, 0); err == nil {
		t.Fatal("stored openvpn above the user total")
	}
	if _, _, err = sharedVolume(-1, 0, 0, 0, 0, 0); err == nil {
		t.Fatal("negative total")
	}
}

func TestQuotaAndExpiryCloseTheSession(t *testing.T) {
	limit := int64(100)
	closed, err := quotaClosed(&limit, 40, 60)
	if err != nil || !closed {
		t.Fatal("usage at the limit stayed open")
	}
	closed, err = quotaClosed(&limit, 100, 0)
	if err != nil || !closed {
		t.Fatal("upload at the limit stayed open")
	}
	closed, err = quotaClosed(&limit, 99, 0)
	if err != nil || closed {
		t.Fatal("usage under the limit closed")
	}
	closed, err = quotaClosed(nil, 1000, 1000)
	if err != nil || closed {
		t.Fatal("unlimited volume closed")
	}
	zero := int64(0)
	closed, err = quotaClosed(&zero, 1, 0)
	if err != nil || closed {
		t.Fatal("zero volume closed")
	}
	if _, err = quotaClosed(&limit, -1, 0); err == nil {
		t.Fatal("negative usage was accepted")
	}
	if !expiryClosed(100, 100) || expiryClosed(0, 100) || expiryClosed(101, 100) {
		t.Fatal("expiry boundary changed")
	}
}

func TestHoldControlCarriesNoAdminPatch(t *testing.T) {
	control := actionControl{OperationID: "11111111-1111-4111-8111-111111111111", Kind: "hold", UserID: 1, ExpectedRevision: 3}
	raw, err := encodeControl(control)
	if err != nil || !bytes.Contains(raw, []byte(`"kind":"hold"`)) {
		t.Fatal("hold control rejected")
	}
	control.PatchDigest = "ab"
	if _, err = encodeControl(control); err != ErrInvalid {
		t.Fatal("hold accepted an admin patch")
	}
}

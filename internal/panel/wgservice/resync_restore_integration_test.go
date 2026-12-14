package wgservice

import "testing"

func TestResyncOnTheMainNodeRestoresOnlyThatUsersPeers(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	peer := f.peer(t, a, wgServicePGNodeOne)
	f.service.TakeWireGuardRestore()
	f.service.TakeWireGuardRestorePeers()
	if _, err := f.service.ResyncNode(f.ctx, f.token, a.ID, 1); err != nil {
		t.Fatal(err)
	}
	if f.service.TakeWireGuardRestore() {
		t.Fatal("a single-user resync asked for a full WireGuard restore")
	}
	keys := f.service.TakeWireGuardRestorePeers()
	if len(keys) != 1 || !keys[peer.PublicKey] {
		t.Fatal("the restore did not name exactly the user's current peer", len(keys))
	}
	if f.service.TakeWireGuardRestorePeers() != nil {
		t.Fatal("the restore keys were not consumed")
	}
}

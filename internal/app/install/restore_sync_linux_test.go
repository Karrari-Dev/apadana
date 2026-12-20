//go:build linux

package install

import "testing"

func TestIsOwnedDummyInterface(t *testing.T) {
	if !isOwnedDummyInterface("apdi5f2a9f4bb8") || !isOwnedDummyInterface("apdide1234") {
		t.Fatal("expected apdi* dummy interfaces to match")
	}
	if isOwnedDummyInterface("eth0") || isOwnedDummyInterface("apdwg0") || isOwnedDummyInterface("lo") {
		t.Fatal("unexpected match for non-dummy interface")
	}
}

func TestIsOwnedNFTTable(t *testing.T) {
	if !isOwnedNFTTable("ip", "apdn_82f268eda0f58178") || !isOwnedNFTTable("inet", "apd_5f2a9f4bb855667d") || !isOwnedNFTTable("ip", "apadana_wg_1") {
		t.Fatal("expected owned apdn_/apd_/apadana_wg_ tables to match")
	}
	if isOwnedNFTTable("ip", "apadana_transit") || isOwnedNFTTable("inet", "filter") || isOwnedNFTTable("ip", "nat") {
		t.Fatal("unexpected match for non-owned nft table")
	}
}

func TestRemapOwnershipIDsAcrossHostRebuild(t *testing.T) {
	own := ownership{
		APIUID:      999,
		APIGID:      999,
		PostgresUID: 114,
		PostgresGID: 120,
		Files: []ownedFile{
			{Path: "/etc/apadana/panel-api.json", UID: 999, GID: 999},
			{Path: "/etc/apadana/postgresql.conf", UID: 114, GID: 120},
			{Path: "/etc/apadana/network.json", UID: 0, GID: 0},
		},
		Directories: []ownedDirectory{
			{Path: "/var/lib/apadana/api", UID: 999, GID: 999},
			{Path: "/var/lib/apadana/postgresql", UID: 114, GID: 120},
		},
	}
	if !remapOwnershipIDs(&own, own.APIUID, own.APIGID, 995, 995) {
		t.Fatal("expected API UID/GID remap")
	}
	own.APIUID, own.APIGID = 995, 995
	if !remapOwnershipIDs(&own, own.PostgresUID, own.PostgresGID, 111, 117) {
		t.Fatal("expected Postgres UID/GID remap")
	}
	own.PostgresUID, own.PostgresGID = 111, 117
	if own.Files[0].UID != 995 || own.Files[0].GID != 995 {
		t.Fatalf("panel-api.json owner = %d:%d, want 995:995", own.Files[0].UID, own.Files[0].GID)
	}
	if own.Files[1].UID != 111 || own.Files[1].GID != 117 {
		t.Fatalf("postgresql.conf owner = %d:%d, want 111:117", own.Files[1].UID, own.Files[1].GID)
	}
	if own.Files[2].UID != 0 || own.Files[2].GID != 0 {
		t.Fatalf("network.json owner changed: %d:%d", own.Files[2].UID, own.Files[2].GID)
	}
	if own.Directories[0].UID != 995 || own.Directories[1].UID != 111 {
		t.Fatalf("directories owner mismatch: %+v", own.Directories)
	}
}

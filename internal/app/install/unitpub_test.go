package install

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const (
	localNodeUnitPath = unitDirectory + "apadana-local-node.service"
	postgresUnitPath  = unitDirectory + "apadana-postgresql.service"
)

func nodeUnitFixture(t *testing.T, refreshed bool) (ownership, [32]byte) {
	t.Helper()
	o, seed := maintainedOwnershipFixture(t)
	for _, path := range []string{localNodeUnitPath, postgresUnitPath} {
		if _, ok := upgradeOwned(o, path); ok {
			continue
		}
		if addOwnedFile(&o, path, []byte("old-unit "+path), 0644, 0, 0) != nil {
			t.Fatal("unit fixture")
		}
	}
	if !refreshed {
		if !validOwnership(o) {
			t.Fatal("unit fixture before refresh")
		}
		return o, seed
	}
	r := ReleaseRefreshRequest{OperationID: "99999999-9999-4999-8999-999999999999", ExpectedReceiptRevision: o.Revision, ExpectedCurrentSHA256: o.Release.SHA256, ReleaseProofFile: "/root/next-release.json"}
	planned, err := beginReleaseRefresh(o, r, nextReleaseFixture(o, '2', '3'), strings.Repeat("7", 64))
	if err != nil {
		t.Fatal("unit refresh fixture")
	}
	o, err = completeReleaseRefresh(planned)
	if err != nil || !validOwnership(o) {
		t.Fatal("unit refresh fixture")
	}
	return o, seed
}

func renderedUnit(t *testing.T, path string) []byte {
	t.Helper()
	_, bodies, ok := renderedUnitPaths(14)
	if !ok || bodies[path] == "" {
		t.Fatal("rendered unit")
	}
	return []byte(bodies[path])
}

func refreshAfter(t *testing.T, o ownership, n byte) ownership {
	t.Helper()
	request := ReleaseRefreshRequest{OperationID: "1212121" + string('0'+n) + "-1212-4212-8212-121212121212", ExpectedReceiptRevision: o.Revision, ExpectedCurrentSHA256: o.Release.SHA256, ReleaseProofFile: "/root/after-unit.json"}
	next := o.Release
	next.SHA256 = strings.Repeat(string('a'+n), 64)
	next.Commit = strings.Repeat(string('a'+n), 40)
	planned, err := beginReleaseRefresh(o, request, next, strings.Repeat("8", 64))
	if err != nil || !validOwnership(planned) {
		t.Fatal("planned refresh after publication")
	}
	done, err := completeReleaseRefresh(planned)
	if err != nil || !validOwnership(done) || done.Revision != o.Revision+2 || done.Release != next {
		t.Fatal("completed refresh after publication")
	}
	return done
}

func TestUnitPublicationKeepsTheReceipt(t *testing.T) {
	o, seed := nodeUnitFixture(t, true)
	defer clear(seed[:])
	beforeFiles := append([]ownedFile(nil), o.Files...)
	published := o
	for i, path := range []string{localNodeUnitPath, postgresUnitPath} {
		next, err := publishUnit(published, path, renderedUnit(t, path))
		if err != nil || !validOwnership(next) || next.Revision != o.Revision+int64(i)+1 || len(next.UnitPublications) != i+1 {
			t.Fatalf("publication %d rejected: %v", i, err)
		}
		again, err := publishUnit(next, path, renderedUnit(t, path))
		if err != nil || !reflect.DeepEqual(again, next) {
			t.Fatal("same unit was published twice")
		}
		published = next
	}
	for _, f := range beforeFiles {
		got, _ := upgradeOwned(published, f.Path)
		changed := f.Path == localNodeUnitPath || f.Path == postgresUnitPath
		if changed == (got == f) {
			t.Fatalf("owned file %s", f.Path)
		}
	}
	raw, err := signOwnership(published, seed)
	if err != nil {
		t.Fatal("signed publication")
	}
	got, err := readOwnership(raw, seed)
	if err != nil || !reflect.DeepEqual(got, published) {
		t.Fatal("publication signature roundtrip")
	}
	if base := unitPublicationBase(published); !reflect.DeepEqual(base.Files, o.Files) {
		t.Fatal("base files are not the files before publication")
	}
	defer clear(seed[:])
}

func TestRefreshesAndPublicationsInterleave(t *testing.T) {
	o, seed := nodeUnitFixture(t, true)
	defer clear(seed[:])
	local, pg := renderedUnit(t, localNodeUnitPath), renderedUnit(t, postgresUnitPath)
	p, err := publishUnit(o, localNodeUnitPath, local)
	if err != nil {
		t.Fatal(err)
	}
	if p, err = publishUnit(p, postgresUnitPath, pg); err != nil {
		t.Fatal(err)
	}
	r := refreshAfter(t, p, 1)
	other := append(append([]byte(nil), local...), []byte("Environment=X=1\n")...)
	if r, err = publishUnit(r, localNodeUnitPath, other); err != nil || !validOwnership(r) {
		t.Fatal("publication after a refresh")
	}
	r = refreshAfter(t, r, 2)
	r = refreshAfter(t, r, 3)
	if r, err = publishUnit(r, localNodeUnitPath, local); err != nil || !validOwnership(r) || len(r.UnitPublications) != 4 {
		t.Fatal("unit back to an earlier body")
	}
	raw, err := signOwnership(r, seed)
	if err != nil {
		t.Fatal("sign")
	}
	if _, err = readOwnership(raw, seed); err != nil {
		t.Fatal("interleaved receipt did not verify")
	}
	tampered := r
	tampered.Files = append([]ownedFile(nil), r.Files...)
	for i := range tampered.Files {
		if tampered.Files[i].Path == postgresUnitPath {
			tampered.Files[i].SHA256 = strings.Repeat("c", 64)
		}
	}
	if validOwnership(tampered) {
		t.Fatal("unit hash outside its publication was accepted")
	}
	skipped := r
	skipped.Revision++
	if validOwnership(skipped) {
		t.Fatal("revision without a publication was accepted")
	}
}

func TestUnitPublicationNeedsARefreshAndAUnitPath(t *testing.T) {
	o, seed := nodeUnitFixture(t, false)
	defer clear(seed[:])
	if _, err := publishUnit(o, localNodeUnitPath, renderedUnit(t, localNodeUnitPath)); !errors.Is(err, ErrInvalid) {
		t.Fatal("publication without a release refresh")
	}
	r, seed2 := nodeUnitFixture(t, true)
	defer clear(seed2[:])
	if _, err := publishUnit(r, productBinary, []byte("x")); !errors.Is(err, ErrInvalid) {
		t.Fatal("binary published as a unit")
	}
	if _, err := publishUnit(r, configDirectory+"/panel-api.json", []byte("x")); !errors.Is(err, ErrInvalid) {
		t.Fatal("config published as a unit")
	}
}

func TestRoleStopLeavesThePanelOnlyWhenAsked(t *testing.T) {
	if !roleMustStop("local-node", false) || !roleMustStop("local-node", true) {
		t.Fatal("local-node must stop")
	}
	if !roleMustStop("serve", false) || roleMustStop("serve", true) {
		t.Fatal("serve stop flag")
	}
	if roleMustStop("version", false) || roleMustStop("version", true) {
		t.Fatal("unrelated role stopped")
	}
}

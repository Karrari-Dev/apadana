package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func refreshFixture(t *testing.T) (ownership, [32]byte, ReleaseRefreshRequest, releaseInput) {
	t.Helper()
	o, seed := maintainedOwnershipFixture(t)
	r := ReleaseRefreshRequest{OperationID: "99999999-9999-4999-8999-999999999999", ExpectedReceiptRevision: o.Revision, ExpectedCurrentSHA256: o.Release.SHA256, ReleaseProofFile: "/root/next-release.json"}
	return o, seed, r, nextReleaseFixture(o, '2', '3')
}

func TestReleaseRefreshStrictRequest(t *testing.T) {
	o, seed, r, _ := refreshFixture(t)
	_ = o
	defer clear(seed[:])
	for _, c := range []struct {
		name  string
		raw   []byte
		valid bool
	}{
		{"valid", mustJSON(r), true},
		{"unknown", append([]byte(`{"extra":1,`), mustJSON(r)[1:]...), false},
		{"duplicate", append([]byte(`{"operation_id":"x",`), mustJSON(r)[1:]...), false},
		{"missing", []byte(`{}`), false},
		{"trailing", append(mustJSON(r), []byte(` {}`)...), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseReleaseRefreshRequest(c.raw)
			if (err == nil) != c.valid {
				t.Fatal("strict refresh request")
			}
		})
	}
}

func TestReleaseRefreshSignedHistory(t *testing.T) {
	for _, name := range []string{"fresh-install"} {
		t.Run(name, func(t *testing.T) {
			o, seed, r, release := refreshFixture(t)
			defer clear(seed[:])
			before := mustJSON(o)
			planned, err := beginReleaseRefresh(o, r, release, strings.Repeat("7", 64))
			if err != nil || !bytes.Equal(before, mustJSON(o)) || !validOwnership(planned) {
				t.Fatal("planned refresh rejected or mutated input")
			}
			complete, err := completeReleaseRefresh(planned)
			if err != nil || !validOwnership(complete) || complete.Release != release || complete.Revision != o.Revision+2 {
				t.Fatal("completed refresh")
			}
			for i, f := range o.Files {
				if f.Path != productBinary && f != complete.Files[i] {
					t.Fatal("nonbinary owned file changed")
				}
			}
			raw, err := signOwnership(complete, seed)
			if err != nil {
				t.Fatal("signed refresh")
			}
			got, err := readOwnership(raw, seed)
			if err != nil || !reflect.DeepEqual(got, complete) {
				t.Fatal("refresh signature roundtrip")
			}
			second := r
			second.OperationID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			second.ExpectedReceiptRevision = complete.Revision
			second.ExpectedCurrentSHA256 = release.SHA256
			nextRelease := release
			nextRelease.SHA256 = strings.Repeat("4", 64)
			again, err := beginReleaseRefresh(complete, second, nextRelease, strings.Repeat("6", 64))
			if err != nil {
				t.Fatal("successive refresh rejected")
			}
			again, err = completeReleaseRefresh(again)
			if err != nil || !validOwnership(again) || len(again.ReleaseRefreshes) != 2 {
				t.Fatal("successive history invalid")
			}
			if _, err = signOwnership(again, seed); err != nil {
				t.Fatal("successive signed history")
			}
		})
	}
}

func TestReleaseRefreshRejectsChangedProof(t *testing.T) {
	for _, name := range []string{"stale-revision", "stale-hash", "same-release", "historical-release", "install-operation", "duplicate-operation", "pending-prior", "foreign-path", "changed-owner", "changed-mode", "changed-before", "changed-release", "changed-identity", "changed-nonbinary", "changed-revision", "broken-link"} {
		t.Run(name, func(t *testing.T) {
			o, seed, r, release := refreshFixture(t)
			defer clear(seed[:])
			if name == "stale-revision" {
				r.ExpectedReceiptRevision--
			}
			if name == "stale-hash" {
				r.ExpectedCurrentSHA256 = strings.Repeat("5", 64)
			}
			if name == "same-release" {
				release = o.Release
			}
			if name == "historical-release" {
				first, err := beginReleaseRefresh(o, r, release, strings.Repeat("7", 64))
				if err != nil {
					t.Fatal("historical fixture plan")
				}
				if first, err = completeReleaseRefresh(first); err != nil {
					t.Fatal("historical fixture completion")
				}
				r.OperationID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
				r.ExpectedReceiptRevision = first.Revision
				r.ExpectedCurrentSHA256 = first.Release.SHA256
				o, release = first, o.Release
			}
			if name == "install-operation" {
				r.OperationID = o.OperationID
			}
			planned, err := beginReleaseRefresh(o, r, release, strings.Repeat("7", 64))
			if name == "stale-revision" || name == "stale-hash" || name == "same-release" || name == "historical-release" || name == "install-operation" {
				if err == nil {
					t.Fatal("invalid new intent accepted")
				}
				return
			}
			if err != nil {
				t.Fatal("fixture plan")
			}
			if name == "pending-prior" {
				r.ExpectedReceiptRevision = planned.Revision
				if _, err = beginReleaseRefresh(planned, r, release, strings.Repeat("8", 64)); err == nil {
					t.Fatal("pending transition replaced")
				}
				return
			}
			complete, err := completeReleaseRefresh(planned)
			if err != nil {
				t.Fatal("fixture completion")
			}
			if name == "duplicate-operation" {
				r.ExpectedReceiptRevision = complete.Revision
				r.ExpectedCurrentSHA256 = complete.Release.SHA256
				release.SHA256 = strings.Repeat("5", 64)
				if _, err = beginReleaseRefresh(complete, r, release, strings.Repeat("8", 64)); err == nil {
					t.Fatal("operation reused")
				}
				return
			}
			x := complete
			x.ReleaseRefreshes = append([]releaseRefresh(nil), complete.ReleaseRefreshes...)
			x.Files = append([]ownedFile(nil), complete.Files...)
			switch name {
			case "foreign-path":
				x.ReleaseRefreshes[0].Before.Path = "/etc/ssh/sshd_config"
			case "changed-owner":
				x.ReleaseRefreshes[0].Before.UID = 123
			case "changed-mode":
				x.ReleaseRefreshes[0].Before.Mode = 0777
			case "changed-before":
				x.ReleaseRefreshes[0].Before.SHA256 = strings.Repeat("5", 64)
			case "changed-release":
				x.ReleaseRefreshes[0].ReplacementRelease.Commit = strings.Repeat("5", 40)
			case "changed-identity":
				x.NodeID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
			case "changed-nonbinary":
				x.Files[0].SHA256 = strings.Repeat("5", 64)
			case "changed-revision":
				x.Revision++
			case "broken-link":
				second := r
				second.OperationID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
				second.ExpectedReceiptRevision = complete.Revision
				second.ExpectedCurrentSHA256 = complete.Release.SHA256
				release.SHA256 = strings.Repeat("5", 64)
				x, err = beginReleaseRefresh(complete, second, release, strings.Repeat("6", 64))
				if err != nil {
					t.Fatal("second link fixture")
				}
				x, err = completeReleaseRefresh(x)
				if err != nil {
					t.Fatal("second completion fixture")
				}
				x.ReleaseRefreshes[1].OriginalRelease.BuildID = strings.Repeat("1", 64)
			}
			if validOwnership(x) {
				t.Fatal("altered signed history accepted")
			}
		})
	}
}

func TestReleaseRefreshCapacityNeverPrunesHistory(t *testing.T) {
	o, seed, r, release := refreshFixture(t)
	defer clear(seed[:])
	for i := 0; i < maxReleaseRefreshes; i++ {
		r.OperationID = fmt.Sprintf("%08x-1111-4111-8111-111111111111", i+1)
		r.ExpectedReceiptRevision = o.Revision
		r.ExpectedCurrentSHA256 = o.Release.SHA256
		release.SHA256 = fmt.Sprintf("%064x", i+1)
		var err error
		o, err = beginReleaseRefresh(o, r, release, strings.Repeat("7", 64))
		if err != nil {
			t.Fatal("bounded chain fixture")
		}
		o, err = completeReleaseRefresh(o)
		if err != nil {
			t.Fatal("bounded chain completion")
		}
	}
	before := mustJSON(o)
	var parsed ownership
	if len(before) > maxOwnershipBytes || decodeStrictBudget(before, maxOwnershipBytes, ownershipDecodeBudget, &parsed) != nil || len(parsed.ReleaseRefreshes) != maxReleaseRefreshes {
		t.Fatal("kept refresh history exceeds the receipt")
	}
	r.OperationID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	r.ExpectedReceiptRevision = o.Revision
	r.ExpectedCurrentSHA256 = o.Release.SHA256
	release.SHA256 = strings.Repeat("6", 64)
	if _, err := beginReleaseRefresh(o, r, release, strings.Repeat("7", 64)); err == nil || !bytes.Equal(before, mustJSON(o)) {
		t.Fatal("capacity overflow accepted or history pruned")
	}
}

func TestReleaseRefreshContextAndFormatting(t *testing.T) {
	_, seed, r, _ := refreshFixture(t)
	defer clear(seed[:])
	for _, c := range []struct {
		name     string
		ctx      context.Context
		expected error
	}{{"nil", nil, ErrInvalid}, {"cancelled", cancelledRefreshContext(), context.Canceled}} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := RefreshExisting(c.ctx, r); !errors.Is(err, c.expected) {
				t.Fatal("context not checked before filesystem")
			}
		})
	}
	t.Run("formatting", func(t *testing.T) {
		if strings.Contains(fmt.Sprintf("%+v %#v", r, r), r.ReleaseProofFile) {
			t.Fatal("request formatting leaked")
		}
	})
}
func cancelledRefreshContext() context.Context {
	c, cancel := context.WithCancel(context.Background())
	cancel()
	return c
}

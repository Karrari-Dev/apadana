package install

import (
	"strings"
	"testing"
)

func maintainedOwnershipFixture(t *testing.T) (ownership, [32]byte) {
	t.Helper()
	o, seed := syntheticOwnership(t)
	o.Revision = 47
	o.PostgresSystemID = "7654321"
	o.Steps = nil
	for _, name := range []string{"accounts", "directories", "files", "postgres-init", "postgres-start", "database", "network", "units", "ready"} {
		o.Steps = append(o.Steps, step{name, o.RequestSHA256, "complete"})
	}
	for _, path := range []string{productBinary, stateDirectory + "/material.json", configDirectory + "/panel-api.json", configDirectory + "/local-node.json"} {
		old := []byte("old-owned-" + path)
		if path == configDirectory+"/local-node.json" {
			old = []byte("synthetic")
		}
		mode, uid, gid := uint32(0600), uint32(0), uint32(0)
		if path == productBinary {
			mode = 0755
			o.Release.SHA256 = hexBytesHash(old)
		}
		if path == configDirectory+"/panel-api.json" {
			uid, gid = o.APIUID, o.APIGID
		}
		if addOwnedFile(&o, path, old, mode, uid, gid) != nil {
			t.Fatal("maintained ownership fixture")
		}
	}
	return o, seed
}

func nextReleaseFixture(o ownership, sha, commit byte) releaseInput {
	next := o.Release
	next.SHA256 = strings.Repeat(string(sha), 64)
	next.Commit = strings.Repeat(string(commit), 40)
	return next
}

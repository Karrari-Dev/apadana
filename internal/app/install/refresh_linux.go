//go:build linux

package install

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"time"
)

func RefreshExisting(ctx context.Context, r ReleaseRefreshRequest) (ReleaseRefreshResult, error) {
	return refreshRelease(ctx, r, false)
}

func RefreshLocalNode(ctx context.Context, r ReleaseRefreshRequest) (ReleaseRefreshResult, error) {
	return refreshRelease(ctx, r, true)
}

func refreshRelease(ctx context.Context, r ReleaseRefreshRequest, allowServe bool) (ReleaseRefreshResult, error) {
	if err := checkContext(ctx); err != nil {
		return ReleaseRefreshResult{}, err
	}
	if os.Geteuid() != 0 {
		return ReleaseRefreshResult{}, ErrDenied
	}
	if err := validateReleaseRefreshRequest(r); err != nil {
		return ReleaseRefreshResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	unlock, err := installLock("/run/apadana-install.lock")
	if err != nil {
		return ReleaseRefreshResult{}, err
	}
	defer unlock()
	if err = productRolesStopped(ctx, allowServe); err != nil {
		return ReleaseRefreshResult{}, err
	}
	raw, err := privateInput(r.ReleaseProofFile, 4096)
	defer clear(raw)
	if err != nil {
		return ReleaseRefreshResult{}, err
	}
	release, err := parseRelease(raw)
	if err != nil {
		return ReleaseRefreshResult{}, err
	}
	binary, err := upgradeRunningBinary()
	defer clear(binary)
	if err != nil || hexBytesHash(binary) != release.SHA256 {
		return ReleaseRefreshResult{}, ErrDrift
	}
	s, err := readUpgradeState()
	if err != nil {
		return ReleaseRefreshResult{}, err
	}
	defer s.clear()
	if err = verifyReleaseRefreshMaterial(s.own); err != nil {
		return ReleaseRefreshResult{}, err
	}
	replay := false
	for i, p := range s.own.ReleaseRefreshes {
		if p.Request.OperationID == r.OperationID {
			if i != len(s.own.ReleaseRefreshes)-1 || p.Request != r || p.ReplacementRelease != release {
				return ReleaseRefreshResult{}, ErrConflict
			}
			replay = true
		}
	}
	if err = verifyReleaseRefreshFiles(ctx, &s); err != nil {
		return ReleaseRefreshResult{}, err
	}
	if replay && s.own.ReleaseRefreshes[len(s.own.ReleaseRefreshes)-1].State == "complete" {
		last := s.own.ReleaseRefreshes[len(s.own.ReleaseRefreshes)-1]
		after := last.after()
		if err = confirmCompletedUpgradeFile(ctx, productBinary, upgradeFile{Before: last.Before, After: &after}); err != nil {
			return ReleaseRefreshResult{}, err
		}
		return ReleaseRefreshResult{s.own.Revision, true}, nil
	}
	if !replay {
		next, e := beginReleaseRefresh(s.own, r, release, s.receiptSHA())
		if e != nil {
			return ReleaseRefreshResult{}, e
		}
		if err = publishUpgradeOwnership(ctx, &s, next); err != nil {
			return ReleaseRefreshResult{}, err
		}
	}
	last := s.own.ReleaseRefreshes[len(s.own.ReleaseRefreshes)-1]
	after := last.after()
	if err = productRolesStopped(ctx, allowServe); err != nil {
		return ReleaseRefreshResult{}, err
	}
	if err = verifyReleaseRefreshFiles(ctx, &s); err != nil {
		return ReleaseRefreshResult{}, err
	}
	if err = applyUpgradeFile(ctx, productBinary, upgradeFile{Before: last.Before, After: &after}, binary); err != nil {
		return ReleaseRefreshResult{}, err
	}
	next, err := completeReleaseRefresh(s.own)
	if err != nil {
		return ReleaseRefreshResult{}, err
	}
	if err = publishUpgradeOwnership(ctx, &s, next); err != nil {
		return ReleaseRefreshResult{}, err
	}
	if err = verifyReleaseRefreshFiles(ctx, &s); err != nil {
		return ReleaseRefreshResult{}, err
	}
	return ReleaseRefreshResult{s.own.Revision, replay}, nil
}

func verifyReleaseRefreshMaterial(o ownership) error {
	raw, err := readUpgradeOwned(o, stateDirectory+"/material.json", 8192)
	defer clear(raw)
	if err != nil {
		return err
	}
	m, err := parseMaterial(raw)
	if err != nil {
		return ErrDrift
	}
	defer m.clear()
	if m.Schema != 2 || m.NodeID != o.NodeID || m.InterfaceID != o.InterfaceID || m.NamespaceID != o.NamespaceID || base64.StdEncoding.EncodeToString(m.WGPublic[:]) != o.WGPublicKey {
		return ErrDrift
	}
	for _, path := range []string{configDirectory + "/panel-api.json", configDirectory + "/local-node.json"} {
		body, e := readUpgradeOwned(o, path, maxInputBytes)
		if e != nil {
			return e
		}
		var header struct {
			SchemaVersion int `json:"schema_version"`
		}
		e = json.Unmarshal(body, &header)
		clear(body)
		if e != nil || header.SchemaVersion != 2 {
			return ErrDrift
		}
	}
	protocol, err := readUpgradeOwned(o, configDirectory+"/protocol-keyring.json", 8192)
	defer clear(protocol)
	if err != nil {
		return err
	}
	expected, err := protocolKeyring(m)
	defer clear(expected)
	if err != nil || !bytes.Equal(protocol, expected) {
		return ErrDrift
	}
	wg, err := readUpgradeOwned(o, configDirectory+"/wireguard-server.key", 128)
	defer clear(wg)
	if err != nil || string(wg) != base64.StdEncoding.EncodeToString(m.WGPrivate[:])+"\n" {
		return ErrDrift
	}
	return nil
}

func verifyReleaseRefreshFiles(ctx context.Context, s *upgradeState) error {
	view, err := persistentUpgradeOwnership(ctx, &s.installState)
	if err != nil {
		return err
	}
	if n := len(s.own.ReleaseRefreshes); n > 0 {
		r := s.own.ReleaseRefreshes[n-1]
		actual, err := verifyReleaseRefreshBinary(ctx, productBinary, r.Before, r.after(), r.State == "planned")
		if err != nil {
			return err
		}
		for i := range view.Files {
			if view.Files[i].Path == productBinary {
				view.Files[i] = actual
			}
		}
	}
	return verifyUpgradeFiles(ctx, view)
}

func verifyReleaseRefreshBinary(ctx context.Context, path string, before, after ownedFile, planned bool) (ownedFile, error) {
	if err := checkContext(ctx); err != nil {
		return ownedFile{}, err
	}
	if before.Path != path || after.Path != path || before.Mode != 0755 || before.UID != 0 || before.GID != 0 || after.Mode != before.Mode || after.UID != before.UID || after.GID != before.GID || !hexLower(before.SHA256, 64) || !hexLower(after.SHA256, 64) || before.SHA256 == after.SHA256 {
		return ownedFile{}, ErrInvalid
	}
	h, _, err := hashRegular(path, 0, 0, 0755, 64<<20)
	if err != nil {
		return ownedFile{}, err
	}
	if sum := hexBytes(h[:]); sum == after.SHA256 {
		return after, nil
	} else if planned && sum == before.SHA256 {
		return before, nil
	}
	return ownedFile{}, ErrDrift
}

//go:build linux

package nodeagent

import (
	"bytes"
	"context"
	"path/filepath"
	"sort"
	"strings"

	"apadana.local/apadana/internal/domain/clientprofile"
	"apadana.local/apadana/internal/protocols/l2tp"
)

func l2tpProfile(account desiredAccount, address, secret string) postedConfig {
	return postedConfig{
		Username: account.Username, Protocol: "l2tp",
		Filename: clientprofile.StorageName(account.Username, clientprofile.L2TPExtension),
		Content:  l2tpClientFile(address, account.Username), Secret: account.L2TPPassword, Extra: secret,
	}
}

func l2tpRotationProfiles(held map[string]desiredAccount, ready bool, address, expected string, read func() ([]byte, error)) ([]postedConfig, error) {
	if !ready {
		return nil, errString("node client profiles are not ready")
	}
	rows := make([]postedConfig, 0)
	address = strings.TrimSpace(address)
	for _, account := range held {
		if !has(account.Protocols, "l2tp") {
			continue
		}
		if !publishClientFiles(address) || strings.ContainsAny(address, " \t\r\n/\\") {
			return nil, errString("node client profiles are not ready")
		}
		row := l2tpProfile(account, address, "")
		if row.Filename == "" {
			return nil, errString("node client profiles are not ready")
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	body, err := read()
	defer clear(body)
	key := bytes.TrimSpace(body)
	if err != nil || !l2tp.HostPSKAccepted(key) || string(key) != expected {
		return nil, errString("node could not confirm the applied IPsec key")
	}
	for i := range rows {
		rows[i].Extra = string(key)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Username < rows[j].Username })
	return rows, nil
}

func publishL2TPRotation(ctx context.Context, cfg Config, address string) error {
	held, ready := snapshotHeldState()
	rows, err := l2tpRotationProfiles(held, ready, address, cfg.L2TPPSK, func() ([]byte, error) {
		return readRegular(filepath.Join(stateDir, "l2tp", "ipsec.secret"))
	})
	if err != nil {
		return err
	}
	if err = postConfigs(ctx, cfg, rows); err != nil {
		return errString("node could not publish the updated IPsec profiles")
	}
	return nil
}

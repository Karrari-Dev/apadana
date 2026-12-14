//go:build linux

package nodeagent

import (
	"context"
	"os/exec"
	"time"
)

func applyFast(ctx context.Context, limits []desiredAccount) {
	applyFastWith(ctx, nil, limits, false)
}

func applyFastWith(ctx context.Context, reads *toolReads, limits []desiredAccount, partial bool) {
	if runtimeClosed() {
		if dropHeld != nil {
			dropHeld(ctx)
		}
		return
	}
	if limits == nil {
		return
	}
	if partial && len(limits) == 0 {
		_ = shapeHeldWith(ctx, reads)
		return
	}
	lockBehindCommands()
	defer configLock.Unlock()
	held := snapshotHeld()
	changed := false
	for _, limit := range limits {
		if limit.Username == "" {
			continue
		}
		previous, known := held[limit.Username]
		wasOpen := known && previous.Open
		wasClosed := accessClosed(known, previous)
		merged := mergeLimit(previous, limit)
		held[limit.Username] = merged
		closed := accessClosed(true, merged)
		if closed != wasClosed {
			changed = true
		}
		if closed {
			_ = killAccount(ctx, merged.Username)
			continue
		}
		if !wasOpen {
			restoreWireGuard(ctx, merged.Username, doorCap(merged.ConnectionMode, merged.MaxConnections) > 0)
		}
		for _, protocol := range droppedProtocols(previous.Protocols, merged.Protocols) {
			_ = killSession(ctx, protocol, merged.Username, "")
		}
		door := doorCap(merged.ConnectionMode, merged.MaxConnections)
		_ = writeAccountCap(merged.Username, door, merged.SessionsElsewhere)
		room := door
		if room > 0 && merged.SessionsElsewhere >= room {
			room = 0
		}
		_ = writeOcservCap(merged.Username, room, door)
		trimAccount(ctx, merged)
	}
	storeHeld(held)
	if changed {
		if cfg, err := loadConfig(); err == nil {
			_ = syncHeld(ctx, &cfg)
		}
	}
	list := make([]desiredAccount, 0, len(held))
	for _, account := range held {
		list = append(list, account)
	}
	_ = shapeRatesWith(ctx, reads, list)
}

func expiryPassed(unix int64) bool {
	return unix > 0 && time.Now().Unix() >= unix
}

func restoreWireGuard(ctx context.Context, username string, capped bool) {
	peers, err := loadPeers()
	if err != nil {
		return
	}
	clearWireGuardUser(username, peers)
	for _, peer := range peers {
		if peer.User != username || peer.Public == "" || peer.Address == "" {
			continue
		}
		allowed := peer.Address + "/32"
		if capped {
			allowed = ""
		}
		_ = exec.CommandContext(ctx, "wg", "set", "apnode0", "peer", peer.Public, "allowed-ips", allowed).Run()
	}
}

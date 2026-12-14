package install

import (
	"encoding/json"

	"apadana.local/apadana/internal/platform/journal"
)

func validateNoOwnedNAT(raw []byte, cfg networkDisk) error {
	var doc struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if decodeStrict(raw, 1<<20, &doc) != nil || doc.NFTables == nil {
		return ErrNetwork
	}
	table, _ := natNames(cfg)
	for _, item := range doc.NFTables {
		if len(item) != 1 {
			return ErrNetwork
		}
		for kind, body := range item {
			if kind == "metainfo" {
				continue
			}
			var metadata struct{ Family, Name string }
			if kind != "table" || json.Unmarshal(body, &metadata) != nil || metadata.Family == "" || metadata.Name == "" {
				return ErrNetwork
			}
			if metadata.Name == table {
				return ErrConflict
			}
		}
	}
	return nil
}

func reconstructionIntent(old networkState, currentBoot string) (networkState, error) {
	if !validNetworkState(old) || !uuid(currentBoot) || old.BootID == currentBoot || (old.Phase != "ready" && old.Phase != "created") || old.Index < 1 {
		return networkState{}, ErrPartial
	}
	next := old
	next.Version = 2
	next.PreviousBootID, next.PreviousIndex = old.BootID, old.Index
	next.BootID, next.Phase, next.Index = currentBoot, "retiring", 0
	return next, nil
}

func recoveryJournalAssociation(snapshot journal.NativeRecoverySnapshot, state networkState, node string, identity [32]byte) error {
	if !validNetworkState(state) || state.Version != 2 || state.Phase != "retiring" || node != state.NodeID || identity == ([32]byte{}) {
		return ErrPartial
	}
	if snapshot.Epoch == nil {

		return ErrPartial
	}
	epoch := snapshot.Epoch
	if !epoch.Valid() || epoch.NodeID != node || epoch.InterfaceID != state.InterfaceID || epoch.BootID != state.PreviousBootID || epoch.InterfaceIndex != int64(state.PreviousIndex) || epoch.InterfaceIdentity != identity || (snapshot.State != "bound" && snapshot.State != "lost") || snapshot.State == "lost" && len(snapshot.Resources) != 0 {
		return ErrPartial
	}
	return nil
}

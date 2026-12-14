package nodeagent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

type batchState struct {
	revision int64
	cursor   int64
	items    []desiredAccount
}

func (b *batchState) add(result beatResult) (ready []desiredAccount, done bool) {
	if result.Unchanged || result.Accounts == nil {
		*b = batchState{}
		return nil, false
	}
	if b.revision != result.Revision {
		b.revision = result.Revision
		b.cursor = 0
		b.items = nil
	}
	b.items = append(b.items, result.Accounts...)
	b.cursor = result.Cursor
	if !result.Complete {
		return nil, false
	}
	ready = append([]desiredAccount(nil), b.items...)
	return ready, true
}

func (b *batchState) commit() { *b = batchState{} }

func materialize(list []desiredAccount, held map[string]desiredAccount) ([]desiredAccount, error) {
	out := make([]desiredAccount, 0, len(list))
	for _, item := range list {
		if item.Username == "" || strings.ContainsAny(item.Username, " \t\r\n:/") {
			continue
		}
		if item.Unchanged {
			saved, ok := held[item.Username]
			if !ok {
				return nil, errString("node apply failed")
			}
			saved.Unchanged = false
			out = append(out, saved)
			continue
		}
		item.Unchanged = false
		out = append(out, item)
	}
	return out, nil
}

func accountsByName(list []desiredAccount) map[string]desiredAccount {
	out := make(map[string]desiredAccount, len(list))
	for _, item := range list {
		if item.Username != "" {
			item.Unchanged = false
			out[item.Username] = item
		}
	}
	return out
}

func loadHeld() map[string]desiredAccount {
	held, _ := loadHeldState()
	return held
}

func loadHeldState() (map[string]desiredAccount, bool) {
	body, err := os.ReadFile(filepath.Join(stateDir, "held.json"))
	if err != nil || len(body) == 0 {
		return map[string]desiredAccount{}, false
	}
	var list []desiredAccount
	if json.Unmarshal(body, &list) != nil {
		return map[string]desiredAccount{}, false
	}
	return accountsByName(list), true
}

func saveHeld(list []desiredAccount) error {
	body, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stateDir, "held.json"), body, 0600)
}

func loadApplied() int64 {
	body, err := os.ReadFile(filepath.Join(stateDir, "applied.json"))
	if err != nil {
		return 0
	}
	var stored struct {
		Revision int64 `json:"revision"`
	}
	if json.Unmarshal(body, &stored) != nil || stored.Revision < 0 {
		return 0
	}
	return stored.Revision
}

func saveApplied(revision int64) error {
	body, err := json.Marshal(map[string]int64{"revision": revision})
	if err != nil {
		return err
	}
	if err = os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stateDir, "applied.json"), body, 0600)
}

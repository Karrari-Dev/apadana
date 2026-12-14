package wgipc

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
)

type RestoreSnapshot struct {
	path string
	mu   sync.Mutex
}

type snapshotItem struct {
	Command command.Command        `json:"command"`
	Binding journal.CounterBinding `json:"binding"`
	PSK     []byte                 `json:"psk"`
}

func OpenRestoreSnapshot(path string) *RestoreSnapshot {
	return &RestoreSnapshot{path: path}
}

func (r *RestoreSnapshot) load() map[string]snapshotItem {
	out := map[string]snapshotItem{}
	body, err := os.ReadFile(r.path)
	if err != nil || len(body) == 0 {
		return out
	}
	var list []snapshotItem
	if json.Unmarshal(body, &list) != nil {
		return out
	}
	clear(body)
	for _, item := range list {
		if command.ValidID(item.Command.ResourceID) && len(item.PSK) == 32 {
			out[item.Command.ResourceID] = item
		}
	}
	return out
}

func (r *RestoreSnapshot) save(items map[string]snapshotItem) error {
	list := make([]snapshotItem, 0, len(items))
	for _, item := range items {
		list = append(list, item)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Command.ResourceID < list[j].Command.ResourceID })
	body, err := json.Marshal(list)
	if err != nil {
		return err
	}
	defer clear(body)
	dir := filepath.Dir(r.path)
	f, err := os.CreateTemp(dir, ".restore-")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err = f.Chmod(0o600); err == nil {
		if _, err = f.Write(body); err == nil {
			err = f.Sync()
		}
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(temp, r.path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func (r *RestoreSnapshot) record(items []snapshotItem) {
	if r == nil || len(items) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	current := r.load()
	for _, item := range items {
		if old, ok := current[item.Command.ResourceID]; ok && (old.Command.Generation > item.Command.Generation || old.Command.Generation == item.Command.Generation && old.Command.Revision > item.Command.Revision) {
			continue
		}
		current[item.Command.ResourceID] = item
	}
	_ = r.save(current)
}

func (r *RestoreSnapshot) drop(resource string, generation int64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	current := r.load()
	if old, ok := current[resource]; !ok || old.Command.Generation > generation {
		return
	}
	delete(current, resource)
	_ = r.save(current)
}

func (s *Server) SetRestoreSnapshot(r *RestoreSnapshot) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.snapshot = r
	s.mu.Unlock()
}

func (s *Server) restoreSnapshot() *RestoreSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot
}

func (s *Server) RestoreFromSnapshot(ctx context.Context) (int, error) {
	r := s.restoreSnapshot()
	if r == nil {
		return 0, nil
	}
	r.mu.Lock()
	items := r.load()
	r.mu.Unlock()
	if len(items) == 0 {
		return 0, nil
	}
	started := time.Now()
	caller, done, err := s.authority.BootSession(ctx)
	if err != nil {
		return 0, err
	}
	defer done()
	list := make([]snapshotItem, 0, len(items))
	for _, item := range items {
		list = append(list, item)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Command.ResourceID < list[j].Command.ResourceID })
	ready := 0
	for start := 0; start < len(list); start += wireguardexec.MaxRestoreBatch {
		end := min(start+wireguardexec.MaxRestoreBatch, len(list))
		fresh := make([]wireguardexec.FreshEnsure, 0, end-start)
		releases := make([]func(), 0, end-start)
		for _, item := range list[start:end] {
			var key [32]byte
			copy(key[:], item.PSK)
			release, putErr := s.material.Put(ctx, item.Command, key)
			clear(key[:])
			if putErr != nil {
				continue
			}
			releases = append(releases, release)
			fresh = append(fresh, wireguardexec.FreshEnsure{Command: item.Command, Binding: item.Binding})
		}
		if len(fresh) > 0 {
			outcomes, batchErr := s.executor.RestoreBatch(ctx, caller, fresh)
			if batchErr == nil {
				for _, o := range outcomes {
					if o.OK {
						ready++
					}
				}
			}
		}
		for _, release := range releases {
			release()
		}
	}
	for i := range list {
		clear(list[i].PSK)
	}
	log.Printf("wireguard boot restore from local snapshot peers=%d ready=%d took=%s", len(list), ready, time.Since(started).Round(time.Millisecond))
	return ready, nil
}

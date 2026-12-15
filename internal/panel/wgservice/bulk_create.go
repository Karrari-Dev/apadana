package wgservice

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/users"
)

type BulkFailure struct {
	Username string
	Message  string
}

type BulkOutcome struct {
	Created []CreateResult
	Skipped []string
	Failed  []BulkFailure
	Since   time.Time
}

func (s *Service) TakeProtocolWake() bool {
	if s == nil {
		return false
	}
	s.batchMu.Lock()
	wake := s.wantReload
	s.wantReload = false
	s.batchMu.Unlock()
	return wake
}

func (s *Service) NoteWireGuardRestore() {
	if s == nil {
		return
	}
	s.batchMu.Lock()
	s.wantWireGuardRestore = true
	s.batchMu.Unlock()
}

func (s *Service) NoteWireGuardRestorePeers(keys map[[32]byte]bool) {
	if s == nil || len(keys) == 0 {
		return
	}
	s.batchMu.Lock()
	if s.wireGuardRestoreKeys == nil {
		s.wireGuardRestoreKeys = map[[32]byte]bool{}
	}
	for key := range keys {
		s.wireGuardRestoreKeys[key] = true
	}
	s.batchMu.Unlock()
}

func (s *Service) TakeWireGuardRestorePeers() map[[32]byte]bool {
	if s == nil {
		return nil
	}
	s.batchMu.Lock()
	keys := s.wireGuardRestoreKeys
	s.wireGuardRestoreKeys = nil
	s.batchMu.Unlock()
	return keys
}

func (s *Service) TakeWireGuardRestore() bool {
	if s == nil {
		return false
	}
	s.batchMu.Lock()
	wake := s.wantWireGuardRestore
	s.wantWireGuardRestore = false
	s.batchMu.Unlock()
	return wake
}

func (s *Service) BatchHeld() bool {
	if s == nil {
		return false
	}
	s.batchMu.Lock()
	held := s.batchHeld
	s.batchMu.Unlock()
	return held
}

func (s *Service) beginBatch() error {
	s.batchMu.Lock()
	defer s.batchMu.Unlock()
	if s.batchHeld {
		return ErrBusy
	}
	s.batchHeld = true
	return nil
}

func (s *Service) endBatch() {
	if s == nil {
		return
	}
	s.batchMu.Lock()
	s.batchHeld = false
	s.batchMu.Unlock()
	s.reloadMu.Lock()
	wake := s.reloadWake
	s.reloadWake = false
	s.reloadMu.Unlock()
	if wake {
		s.batchMu.Lock()
		s.wantReload = true
		s.batchMu.Unlock()
	}
}

func (s *Service) NoteProtocolReload(name string) {
	if s == nil || name == "" {
		return
	}
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if s.reloaded == nil {
		s.reloaded = map[string]time.Time{}
	}
	s.reloaded[name] = time.Now()
}

func (s *Service) PlannedReloads(name string) int {
	if s == nil {
		return 0
	}
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	return s.planned[name]
}

func (s *Service) notePlanned(policy users.Policy) {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if s.planned == nil {
		s.planned = map[string]int{}
	}
	if policy.WireGuardEnabled {
		s.planned["wireguard"]++
	}
	if policy.OpenVPNEnabled {
		s.planned["openvpn"]++
	}
	if policy.AnyConnectEnabled {
		s.planned["anyconnect"]++
	}
	if policy.L2TPEnabled {
		s.planned["l2tp"]++
	}
	s.reloadWake = true
}

func (s *Service) reloadTimes() map[string]time.Time {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	out := make(map[string]time.Time, len(s.reloaded))
	for name, at := range s.reloaded {
		out[name] = at
	}
	return out
}

func reservedUsername(name string) bool {
	switch name {
	case "test", "hard", "shayan1", "123", "mamad":
		return true
	default:
		return false
	}
}

func BulkNames(prefix string, start, count int) ([]string, error) {
	if count < 1 || count > 500 || start < 0 || start > 1000000000 {
		return nil, ErrInvalid
	}
	end := start + count - 1
	if end < start || end > 1000000000 {
		return nil, ErrInvalid
	}
	width := len(strconv.Itoa(start))
	if n := len(strconv.Itoa(end)); n > width {
		width = n
	}
	out := make([]string, count)
	seen := map[string]bool{}
	for i := 0; i < count; i++ {
		n := strconv.Itoa(start + i)
		if len(n) < width {
			n = strings.Repeat("0", width-len(n)) + n
		}
		name := prefix + n
		if seen[name] {
			return nil, ErrInvalid
		}
		seen[name] = true
		out[i] = name
	}
	return out, nil
}

func (s *Service) CreateBatch(ctx context.Context, tokenHash [32]byte, names []string, template CreateInput) (BulkOutcome, error) {
	if s == nil || len(names) < 1 || len(names) > 500 {
		return BulkOutcome{}, ErrInvalid
	}
	if err := s.beginBatch(); err != nil {
		return BulkOutcome{}, err
	}
	defer s.endBatch()
	seen := map[string]bool{}
	var out BulkOutcome
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if seen[name] {
			out.Failed = append(out.Failed, BulkFailure{Username: name, Message: "duplicate username"})
			continue
		}
		seen[name] = true
		if reservedUsername(name) {
			out.Failed = append(out.Failed, BulkFailure{Username: name, Message: "username is reserved"})
			continue
		}
		input := copyInput(template)
		input.Username = name
		operationID, err := randomUUID()
		if err != nil {
			out.Failed = append(out.Failed, BulkFailure{Username: name, Message: "username was not created"})
			continue
		}
		result, err := s.Create(ctx, tokenHash, operationID, input)
		if err != nil {
			if errors.Is(err, ErrExhausted) {
				out.Failed = append(out.Failed, BulkFailure{Username: name, Message: "address pool exhausted"})
				for _, rest := range names[i+1:] {
					if seen[rest] {
						out.Failed = append(out.Failed, BulkFailure{Username: rest, Message: "duplicate username"})
						continue
					}
					seen[rest] = true
					out.Failed = append(out.Failed, BulkFailure{Username: rest, Message: "address pool exhausted"})
				}
				break
			}
			if errors.Is(err, ErrConflict) {
				out.Skipped = append(out.Skipped, name)
				continue
			}
			out.Failed = append(out.Failed, BulkFailure{Username: name, Message: bulkFailureText(err)})
			continue
		}
		out.Created = append(out.Created, result)
	}
	if len(out.Created) > 0 {
		s.notePlanned(template.Policy)
	}
	out.Since = time.Now()
	return out, nil
}

func bulkFailureText(err error) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid username"
	case errors.Is(err, ErrUnsupportedPolicy):
		return "unsupported policy"
	case errors.Is(err, ErrResellerLimit):
		return "reseller limit reached"
	case errors.Is(err, ErrNotReady):
		return "node is not ready"
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrForbidden):
		return "not allowed"
	default:
		return "username was not created"
	}
}

func wireGuardConfigured(sync []WireGuardSync) bool {
	if len(sync) == 0 {
		return false
	}
	for _, row := range sync {
		if row.State != "configured" {
			return false
		}
	}
	return true
}

func protocolReloaded(name string, on bool, reloaded map[string]time.Time, since time.Time) bool {
	if !on {
		return true
	}
	at, ok := reloaded[name]
	return ok && at.After(since)
}

func userBatchReady(syncOK bool, policy users.Policy, reloaded map[string]time.Time, since time.Time) bool {
	if !policy.WireGuardEnabled && !policy.OpenVPNEnabled && !policy.AnyConnectEnabled && !policy.L2TPEnabled {
		return false
	}
	if policy.WireGuardEnabled && !syncOK {
		return false
	}
	return protocolReloaded("openvpn", policy.OpenVPNEnabled, reloaded, since) &&
		protocolReloaded("anyconnect", policy.AnyConnectEnabled, reloaded, since) &&
		protocolReloaded("l2tp", policy.L2TPEnabled, reloaded, since)
}

func (s *Service) locationsApplied(ctx context.Context, userID int64) bool {
	if s == nil || s.pool == nil {
		return false
	}
	var pending int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM remote_assignments a JOIN remote_nodes n ON n.id=a.node_id WHERE a.user_id=$1 AND n.applied_revision < a.revision`, userID).Scan(&pending)
	return err == nil && pending == 0
}

func (s *Service) BulkReady(ctx context.Context, tokenHash [32]byte, ids []int64, since time.Time, policy users.Policy) ([]int64, error) {
	if s == nil || len(ids) < 1 || len(ids) > 500 {
		return nil, ErrInvalid
	}
	reloaded := s.reloadTimes()
	ready := make([]int64, 0, len(ids))
	for start := 0; start < len(ids); start += 200 {
		end := start + 200
		if end > len(ids) {
			end = len(ids)
		}
		projected, err := s.ProjectUsers(ctx, tokenHash, ids[start:end])
		if err != nil {
			return nil, err
		}
		for _, id := range ids[start:end] {
			item, ok := projected[id]
			if !ok {
				continue
			}
			syncOK := !policy.WireGuardEnabled || wireGuardConfigured(item.Sync)
			if userBatchReady(syncOK, policy, reloaded, since) && s.locationsApplied(ctx, id) {
				ready = append(ready, id)
			}
		}
	}
	return ready, nil
}

func (s *Service) BulkCanObserveAcknowledgment(ctx context.Context, input CreateInput) bool {
	if !input.Policy.WireGuardEnabled {
		return true
	}
	locations, err := s.lookupLocations(ctx, input.NodeIDs)
	if err != nil {
		return true
	}
	for _, location := range locations {
		if _, ok := s.interfaces[location.NodeID]; ok {
			return true
		}
	}
	return len(locations) == 0
}

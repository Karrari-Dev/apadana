package nodeagent

import "apadana.local/apadana/internal/protocols/sessioncount"

type wireCapacityState struct {
	room    map[string]int
	waiting map[string]string
}

func (s *wireCapacityState) recover(peers, slots []sessioncount.Peer, raw map[string]sessioncount.Sample, others map[string]int, blocked map[string]bool, now int64) ([]sessioncount.Peer, map[string]bool) {
	room := wireCapacityRoom(peers, others)
	growth := map[string]bool{}
	for user, next := range room {
		if previous, known := s.room[user]; known && next > previous {
			growth[user] = true
		}
	}
	s.room = room
	if len(growth) == 0 || len(s.waiting) == 0 {
		return slots, nil
	}
	selected := map[string]bool{}
	used := map[string]int{}
	for _, p := range slots {
		selected[p.Key] = true
		used[p.User]++
	}
	retry := map[string]bool{}
	for _, p := range peers {
		sample := raw[p.Key]
		if !growth[p.User] || s.waiting[p.Key] != p.User || !wireCapacityEligible(p, sample, blocked, now) {
			continue
		}
		if !selected[p.Key] {
			if used[p.User] >= room[p.User] {
				continue
			}
			p.Handshake = sample.Handshake
			slots = append(slots, p)
			selected[p.Key] = true
			used[p.User]++
		}
		retry[p.Key] = true
	}
	return slots, retry
}

func (s *wireCapacityState) remember(peers, holds []sessioncount.Peer, raw map[string]sessioncount.Sample, blocked, denied map[string]bool, now int64) {
	held := map[string]bool{}
	for _, p := range holds {
		held[p.Key] = true
	}
	next := map[string]string{}
	for _, p := range peers {
		if held[p.Key] || !wireCapacityEligible(p, raw[p.Key], blocked, now) {
			continue
		}
		if denied[p.Key] || s.waiting[p.Key] == p.User {
			next[p.Key] = p.User
		}
	}
	s.waiting = next
}

func wireCapacityRoom(peers []sessioncount.Peer, others map[string]int) map[string]int {
	room := map[string]int{}
	for _, p := range peers {
		if p.Cap > 0 {
			number := max(p.Cap-others[p.User], 0)
			if previous, exists := room[p.User]; !exists || number < previous {
				room[p.User] = number
			}
		}
	}
	return room
}

func wireCapacityEligible(p sessioncount.Peer, raw sessioncount.Sample, blocked map[string]bool, now int64) bool {
	return p.Key != "" && p.User != "" && p.Cap > 0 && !blocked[p.Key] && raw.Endpoint && freshHandshake(raw.Handshake, now)
}

func seatWireGuardCandidate(peer sessioncount.Peer, held, retry bool, reserve func(sessioncount.Peer) int) bool {
	return (!held || retry) && reserve(peer) == 0
}

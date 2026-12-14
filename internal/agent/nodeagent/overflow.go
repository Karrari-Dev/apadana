package nodeagent

import "sort"

type seat struct {
	Protocol  string
	ID        string
	Connected int64
}

func overflowSeats(mode string, room int, seats []seat) []seat {
	if room < 0 {
		room = 0
	}
	if len(seats) <= room {
		return nil
	}
	ordered := append([]seat(nil), seats...)
	sort.Slice(ordered, func(i, j int) bool {
		if seatOrder(ordered[i]) != seatOrder(ordered[j]) {
			return seatOrder(ordered[i]) < seatOrder(ordered[j])
		}
		if ordered[i].Protocol != ordered[j].Protocol {
			return ordered[i].Protocol < ordered[j].Protocol
		}
		return ordered[i].ID < ordered[j].ID
	})
	extra := ordered[room:]
	if mode != "soft" {
		return extra
	}
	var out []seat
	for _, item := range extra {
		if item.Protocol == "l2tp" || item.Protocol == "l2tp_ipsec" {
			continue
		}
		out = append(out, item)
	}
	return out
}

func seatOrder(item seat) int64 {
	if item.Connected <= 0 {
		return 1 << 62
	}
	return item.Connected
}

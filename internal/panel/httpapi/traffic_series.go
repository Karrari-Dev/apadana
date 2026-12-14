package httpapi

import (
	"math"
	"math/big"
	"sort"
	"time"
	"unicode/utf8"

	"apadana.local/apadana/internal/panel/wgservice"
)

type trafficPair struct {
	rx int64
	tx int64
}

type trafficSummary struct {
	TotalUsers          int64             `json:"total_users"`
	ActiveUsers         int64             `json:"active_users"`
	TotalActiveSessions int64             `json:"total_active_sessions"`
	TotalBytes          int64             `json:"total_bytes"`
	TotalRX             int64             `json:"total_rx_bytes"`
	TotalTX             int64             `json:"total_tx_bytes"`
	TrafficToday        int64             `json:"traffic_today"`
	TrafficTodayDown    int64             `json:"traffic_today_down"`
	TrafficTodayUp      int64             `json:"traffic_today_up"`
	TrafficMonth        int64             `json:"traffic_month"`
	LiveSessionBytes    int64             `json:"live_session_bytes"`
	LiveByProtocol      []trafficProtocol `json:"live_by_protocol"`
}

type trafficProtocol struct {
	Protocol string `json:"protocol"`
	RX       int64  `json:"rx_bytes"`
	TX       int64  `json:"tx_bytes"`
	Total    int64  `json:"total_bytes"`
}

type trafficRank struct {
	ID    int64  `json:"id"`
	Label string `json:"label"`
	RX    int64  `json:"rx_bytes"`
	TX    int64  `json:"tx_bytes"`
	Total int64  `json:"total_bytes"`
}

type trafficPoint struct {
	Start string `json:"period_start"`
	Up    int64  `json:"bytes_up"`
	Down  int64  `json:"bytes_down"`
	Total int64  `json:"bytes_total"`
}

type trafficAnalytics struct {
	PeriodTotals       *trafficPeriodTotals `json:"period_totals,omitempty"`
	PanelHistorySeries []trafficPoint       `json:"panel_history_series,omitempty"`
	Summary            trafficSummary       `json:"summary"`
	Series             []trafficPoint       `json:"series"`
	TopUsers           []trafficRank        `json:"top_users"`
	TopNodes           []trafficRank        `json:"top_nodes"`
	ByProtocol         []trafficProtocol    `json:"by_protocol"`
	UnattributedRX     int64                `json:"unattributed_rx_bytes,omitempty"`
	UnattributedTX     int64                `json:"unattributed_tx_bytes,omitempty"`
}

type trafficNodePart struct {
	id    int64
	label string
	rx    int64
	tx    int64
}

var trafficProtocolOrder = []string{"openvpn", "wireguard", "anyconnect", "l2tp_ipsec"}

func addTraffic(a, b int64) (int64, error) {
	if a < 0 || b < 0 || a > math.MaxInt64-b {
		return 0, errTrafficRange
	}
	return a + b, nil
}

func utcDay(now time.Time) time.Time {
	year, month, day := now.UTC().Date()
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}

func dateKey(day time.Time) string {
	year, month, dayOfMonth := day.Date()
	return sprintfDate(year, int(month), dayOfMonth)
}

func sprintfDate(year, month, day int) string {
	return pad4(year) + "-" + pad2(month) + "-" + pad2(day)
}

func pad2(value int) string {
	if value < 10 {
		return "0" + itoa(value)
	}
	return itoa(value)
}

func pad4(value int) string {
	text := itoa(value)
	for len(text) < 4 {
		text = "0" + text
	}
	return text
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buf[i:])
}

func monthStart(day time.Time) time.Time {
	year, month, _ := day.UTC().Date()
	return time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
}

func seriesStart(span string, today time.Time) time.Time {
	switch span {
	case "weekly":
		return today.AddDate(0, 0, -27)
	case "monthly":
		return monthStart(today).AddDate(0, -5, 0)
	default:
		return today.AddDate(0, 0, -6)
	}
}

func buildSeries(span string, today time.Time, days map[string]trafficPair) ([]trafficPoint, error) {
	switch span {
	case "weekly":
		return weeklySeries(today, days)
	case "monthly":
		return monthlySeries(today, days)
	default:
		return dailySeries(today, days)
	}
}

func dailySeries(today time.Time, days map[string]trafficPair) ([]trafficPoint, error) {
	out := make([]trafficPoint, 0, 7)
	for offset := 6; offset >= 0; offset-- {
		point, err := pointAt(today.AddDate(0, 0, -offset), days)
		if err != nil {
			return nil, err
		}
		out = append(out, point)
	}
	return out, nil
}

func weeklySeries(today time.Time, days map[string]trafficPair) ([]trafficPoint, error) {
	out := make([]trafficPoint, 0, 4)
	for week := 3; week >= 0; week-- {
		end := today.AddDate(0, 0, -week*7)
		start := end.AddDate(0, 0, -6)
		pair, err := sumDays(days, start, end)
		if err != nil {
			return nil, err
		}
		point, err := pairPoint(start, pair)
		if err != nil {
			return nil, err
		}
		out = append(out, point)
	}
	return out, nil
}

func monthlySeries(today time.Time, days map[string]trafficPair) ([]trafficPoint, error) {
	out := make([]trafficPoint, 0, 6)
	startMonth := monthStart(today)
	for ago := 5; ago >= 0; ago-- {
		start := startMonth.AddDate(0, -ago, 0)
		end := today
		if ago != 0 {
			end = start.AddDate(0, 1, -1)
		}
		pair, err := sumDays(days, start, end)
		if err != nil {
			return nil, err
		}
		point, err := pairPoint(start, pair)
		if err != nil {
			return nil, err
		}
		out = append(out, point)
	}
	return out, nil
}

func pointAt(day time.Time, days map[string]trafficPair) (trafficPoint, error) {
	return pairPoint(day, days[dateKey(day)])
}

func pairPoint(day time.Time, pair trafficPair) (trafficPoint, error) {
	total, err := addTraffic(pair.rx, pair.tx)
	if err != nil {
		return trafficPoint{}, err
	}
	return trafficPoint{Start: dateKey(day), Up: pair.tx, Down: pair.rx, Total: total}, nil
}

func sumDays(days map[string]trafficPair, from, to time.Time) (trafficPair, error) {
	start, end := dateKey(from), dateKey(to)
	var out trafficPair
	for key, pair := range days {
		if key < start || key > end {
			continue
		}
		var err error
		if out.rx, err = addTraffic(out.rx, pair.rx); err != nil {
			return trafficPair{}, err
		}
		if out.tx, err = addTraffic(out.tx, pair.tx); err != nil {
			return trafficPair{}, err
		}
	}
	return out, nil
}

func canonicalTrafficProtocol(name string) string {
	switch name {
	case "ocserv":
		return "anyconnect"
	case "l2tp":
		return "l2tp_ipsec"
	default:
		return name
	}
}

func allTrafficProtocols(raw map[string]trafficPair) ([]trafficProtocol, error) {
	found, err := trafficProtocols(raw)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, item := range found {
		have[item.Protocol] = true
	}
	out := make([]trafficProtocol, 0, len(found)+len(trafficProtocolOrder))
	at := 0
	for _, name := range trafficProtocolOrder {
		if have[name] {
			out = append(out, found[at])
			at++
			continue
		}
		out = append(out, trafficProtocol{Protocol: name})
	}
	return append(out, found[at:]...), nil
}

func trafficProtocols(raw map[string]trafficPair) ([]trafficProtocol, error) {
	merged := map[string]trafficPair{}
	for name, pair := range raw {
		if pair.rx == 0 && pair.tx == 0 {
			continue
		}
		key := canonicalTrafficProtocol(name)
		current := merged[key]
		var err error
		if current.rx, err = addTraffic(current.rx, pair.rx); err != nil {
			return nil, err
		}
		if current.tx, err = addTraffic(current.tx, pair.tx); err != nil {
			return nil, err
		}
		merged[key] = current
	}
	out := []trafficProtocol{}
	used := map[string]bool{}
	for _, name := range trafficProtocolOrder {
		pair, ok := merged[name]
		if !ok {
			continue
		}
		used[name] = true
		item, err := protocolItem(name, pair)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	extra := make([]string, 0)
	for name := range merged {
		if !used[name] {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		item, err := protocolItem(name, merged[name])
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func protocolItem(name string, pair trafficPair) (trafficProtocol, error) {
	total, err := addTraffic(pair.rx, pair.tx)
	if err != nil {
		return trafficProtocol{}, err
	}
	return trafficProtocol{Protocol: name, RX: pair.rx, TX: pair.tx, Total: total}, nil
}

func liveTraffic(rows []wgservice.LiveObserved, allowed map[string]struct{}) (int64, int64, []trafficProtocol, error) {
	var count, bytes int64
	raw := map[string]trafficPair{}
	for _, row := range rows {
		if _, ok := allowed[row.Subject]; !ok || row.Up < 0 || row.Down < 0 {
			continue
		}
		var err error
		if count, err = addTraffic(count, 1); err != nil {
			return 0, 0, nil, err
		}
		if bytes, err = addTraffic(bytes, row.Up); err != nil {
			return 0, 0, nil, err
		}
		if bytes, err = addTraffic(bytes, row.Down); err != nil {
			return 0, 0, nil, err
		}
		pair := raw[row.Protocol]
		if pair.tx, err = addTraffic(pair.tx, row.Up); err != nil {
			return 0, 0, nil, err
		}
		if pair.rx, err = addTraffic(pair.rx, row.Down); err != nil {
			return 0, 0, nil, err
		}
		raw[row.Protocol] = pair
	}
	by, err := trafficProtocols(raw)
	if err != nil {
		return 0, 0, nil, err
	}
	return count, bytes, by, nil
}

func assignNodeTraffic(local map[string]trafficPair, parts, remote map[string][]trafficNodePart, mainID int64, mainLabel string) ([]trafficRank, error) {
	totals := map[int64]*trafficRank{}
	add := func(id int64, label string, rx, tx int64) error {
		if rx == 0 && tx == 0 {
			return nil
		}
		row := totals[id]
		if row == nil {
			row = &trafficRank{ID: id, Label: trafficLabel(label, id)}
			totals[id] = row
		}
		var err error
		if row.RX, err = addTraffic(row.RX, rx); err != nil {
			return err
		}
		if row.TX, err = addTraffic(row.TX, tx); err != nil {
			return err
		}
		row.Total, err = addTraffic(row.RX, row.TX)
		return err
	}
	users := map[string]struct{}{}
	for id := range local {
		users[id] = struct{}{}
	}
	for id := range remote {
		users[id] = struct{}{}
	}
	for id := range users {
		shares, err := splitLocal(local[id], parts[id])
		if err != nil {
			return nil, err
		}
		if len(shares) == 0 {
			if err = add(mainID, mainLabel, local[id].rx, local[id].tx); err != nil {
				return nil, err
			}
		}
		for _, share := range shares {
			if err = add(share.id, share.label, share.rx, share.tx); err != nil {
				return nil, err
			}
		}
		for _, share := range remote[id] {
			if err = add(share.id, share.label, share.rx, share.tx); err != nil {
				return nil, err
			}
		}
	}
	out := make([]trafficRank, 0, len(totals))
	for _, row := range totals {
		if row.Total > 0 {
			out = append(out, *row)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > 8 {
		out = out[:8]
	}
	return out, nil
}

func splitLocal(total trafficPair, parts []trafficNodePart) ([]trafficNodePart, error) {
	if total.rx == 0 && total.tx == 0 {
		return nil, nil
	}
	var weight int64
	for _, part := range parts {
		var err error
		if weight, err = addTraffic(weight, part.rx); err != nil {
			return nil, err
		}
		if weight, err = addTraffic(weight, part.tx); err != nil {
			return nil, err
		}
	}
	if weight == 0 {
		return nil, nil
	}
	out := make([]trafficNodePart, len(parts))
	var given trafficPair
	maxAt := 0
	var maxWeight int64
	for i, part := range parts {
		partWeight, err := addTraffic(part.rx, part.tx)
		if err != nil {
			return nil, err
		}
		if partWeight > maxWeight {
			maxWeight = partWeight
			maxAt = i
		}
		out[i] = trafficNodePart{id: part.id, label: part.label, rx: mulDiv(total.rx, partWeight, weight), tx: mulDiv(total.tx, partWeight, weight)}
		if given.rx, err = addTraffic(given.rx, out[i].rx); err != nil {
			return nil, err
		}
		if given.tx, err = addTraffic(given.tx, out[i].tx); err != nil {
			return nil, err
		}
	}
	if given.rx > total.rx || given.tx > total.tx {
		return nil, errTrafficRange
	}
	var err error
	if out[maxAt].rx, err = addTraffic(out[maxAt].rx, total.rx-given.rx); err != nil {
		return nil, err
	}
	if out[maxAt].tx, err = addTraffic(out[maxAt].tx, total.tx-given.tx); err != nil {
		return nil, err
	}
	return out, nil
}

func mulDiv(total, weight, sum int64) int64 {
	if total <= 0 || weight <= 0 || sum <= 0 {
		return 0
	}
	var value, part, whole, quote big.Int
	value.SetInt64(total)
	part.SetInt64(weight)
	whole.SetInt64(sum)
	quote.Mul(&value, &part)
	quote.Quo(&quote, &whole)
	if !quote.IsInt64() {
		return 0
	}
	return quote.Int64()
}

func trafficLabel(name string, id int64) string {
	if name == "" {
		return "node-" + itoa(int(id))
	}
	if utf8.RuneCountInString(name) <= 128 {
		return name
	}
	count := 0
	for i := range name {
		if count == 128 {
			return name[:i]
		}
		count++
	}
	return name
}

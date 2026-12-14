package httpapi

import (
	"context"
	"time"
)

type trafficVolume struct {
	Up    int64 `json:"bytes_up"`
	Down  int64 `json:"bytes_down"`
	Total int64 `json:"bytes_total"`
}

type trafficPeriodTotals struct {
	PanelHistory    trafficVolume `json:"panel_history"`
	CurrentAccounts trafficVolume `json:"current_accounts"`
}

func trafficVolumeFromPair(pair trafficPair) (trafficVolume, error) {
	total, err := addTraffic(pair.rx, pair.tx)
	return trafficVolume{Up: pair.tx, Down: pair.rx, Total: total}, err
}

func (h *trafficHandler) loadPanelHistory(ctx context.Context, out *trafficAnalytics, span string, today time.Time) error {
	start := seriesStart(span, today)
	rows, err := h.queryer().Query(ctx, `SELECT bucket_date,SUM(rx_bytes)::bigint,SUM(tx_bytes)::bigint
 FROM (
  SELECT bucket_date,rx_bytes,tx_bytes FROM accounting_history_days WHERE bucket_date BETWEEN $1 AND $2
  UNION ALL
  SELECT bucket_date,rx_bytes,tx_bytes FROM accounting_history_erased_days WHERE bucket_date BETWEEN $1 AND $2
 ) history GROUP BY bucket_date`, start, today)
	if err != nil {
		return err
	}
	defer rows.Close()
	days := map[string]trafficPair{}
	for rows.Next() {
		var day time.Time
		var pair trafficPair
		if err = rows.Scan(&day, &pair.rx, &pair.tx); err != nil {
			return err
		}
		days[dateKey(day)] = pair
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if out.PanelHistorySeries, err = buildSeries(span, today, days); err != nil {
		return err
	}
	pair, err := sumDays(days, start, today)
	if err != nil {
		return err
	}
	volume, err := trafficVolumeFromPair(pair)
	if err != nil {
		return err
	}
	out.PeriodTotals = &trafficPeriodTotals{PanelHistory: volume}
	return nil
}

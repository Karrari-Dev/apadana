package panelapi

import (
	"context"
	"encoding/json"

	"apadana.local/apadana/internal/hostmetrics"
	"apadana.local/apadana/internal/panel/panellog"
	"apadana.local/apadana/internal/panel/protocolsettings"
	"github.com/jackc/pgx/v5/pgxpool"
)

func reconcileOpenProblems(ctx context.Context, pool *pgxpool.Pool, logs *panellog.Store) {
	if pool == nil || logs == nil || ctx.Err() != nil {
		return
	}
	picture := panellog.Picture{Host: hostFacts()}
	rows, err := pool.Query(ctx, `SELECT n.id, l.name, n.status, COALESCE(n.report, '{}'::jsonb) FROM remote_nodes n JOIN user_locations l ON l.id = n.id`)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var name, status string
		var report []byte
		if rows.Scan(&id, &name, &status, &report) != nil {
			continue
		}
		picture.Nodes = append(picture.Nodes, nodeFact(id, name, status, report))
	}
	_ = rows.Err()
	applies, err := pool.Query(ctx, `SELECT n.id, l.name, a.username, COALESCE(n.sync_error, '') FROM remote_assignments a JOIN remote_nodes n ON n.id = a.node_id JOIN user_locations l ON l.id = n.id WHERE n.status = 'active' AND n.sync_error IS NOT NULL AND a.revision > n.applied_revision ORDER BY a.username LIMIT 20`)
	if err == nil {
		defer applies.Close()
		for applies.Next() {
			var item panellog.ApplyFact
			if applies.Scan(&item.NodeID, &item.NodeName, &item.Username, &item.Detail) == nil {
				picture.Applies = append(picture.Applies, item)
			}
		}
	}
	problems := panellog.Collect(picture)
	names := make([]string, 0, len(problems))
	for _, item := range problems {
		if logs.OpenError(ctx, item) == nil {
			names = append(names, panellog.OpenName(item.Key))
		}
	}
	_ = logs.ClearStale(ctx, names)
}

func hostFacts() []panellog.Fact {
	list := make([]panellog.Fact, 0, 8)
	local := "inactive"
	for _, item := range hostmetrics.PanelServices() {
		if item.ID == "openvpn" || item.ID == "wireguard" || item.ID == "anyconnect" || item.ID == "l2tp" {
			continue
		}
		fact := panellog.Fact{ID: item.ID, Status: item.Status, Detail: serviceDetail(item.ID, item.Status)}
		list = append(list, fact)
		if item.ID == "local-node" {
			local = item.Status
		}
	}
	if local != "active" {
		return list
	}
	for _, id := range []string{"openvpn", "wireguard", "anyconnect", "l2tp"} {
		if !protocolsettings.ListenerPresent(id) {
			continue
		}
		switch protocolsettings.ListenerAlive(id) {
		case "yes":
			list = append(list, panellog.Fact{ID: id, Status: "active"})
		case "no":
			list = append(list, panellog.Fact{ID: id, Status: "inactive", Detail: serviceDetail(id, "inactive")})
		case "failed":
			list = append(list, panellog.Fact{ID: id, Status: "failed", Detail: serviceDetail(id, "failed")})
		}
	}
	return list
}

func serviceDetail(id, status string) string {
	if status != "failed" && status != "inactive" {
		return ""
	}
	_, lines, _ := protocolsettings.HostJournal(id)
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

func nodeFact(id int64, name, status string, report []byte) panellog.NodeFact {
	node := panellog.NodeFact{ID: id, Name: name, Status: status}
	var stored struct {
		Services []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"services"`
		Journal map[string]struct {
			Lines []string `json:"lines"`
		} `json:"journal"`
	}
	if json.Unmarshal(report, &stored) != nil {
		return node
	}
	for _, item := range stored.Services {
		if item.ID == "ipsec" {
			continue
		}
		detail := ""
		if lines := stored.Journal[item.ID].Lines; len(lines) > 0 {
			detail = lines[len(lines)-1]
		}
		node.Services = append(node.Services, panellog.Fact{ID: item.ID, Status: item.Status, Detail: detail})
	}
	return node
}

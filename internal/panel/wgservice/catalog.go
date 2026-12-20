package wgservice

import (
	"context"
	"errors"

	"apadana.local/apadana"
	"github.com/jackc/pgx/v5"
)

type PublicNode struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Main      bool     `json:"is_main"`
	Protocols []string `json:"protocols"`
}

type Capabilities struct {
	Version               string       `json:"version"`
	Protocols             []string     `json:"protocols"`
	ManagedPolicies       bool         `json:"managed_policies"`
	DeviceConnectionLimit bool         `json:"device_connection_limit"`
	Sessions              bool         `json:"sessions"`
	Subscription          bool         `json:"subscription"`
	Bulk                  bool         `json:"bulk"`
	Nodes                 []PublicNode `json:"nodes"`
}

func baseCapabilities() Capabilities {
	return Capabilities{Version: apadana.ReleaseVersion(), Protocols: []string{"wireguard"}, ManagedPolicies: true, Bulk: true, Nodes: []PublicNode{}}
}

func (s *Service) Catalog(ctx context.Context, hash [32]byte, userID int64) (Capabilities, error) {
	if e := s.ready(ctx, hash); e != nil {
		return Capabilities{}, e
	}
	if userID < 0 || userID != 0 && !publicID(userID) {
		return Capabilities{}, ErrInvalid
	}
	c := baseCapabilities()
	e := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, e := s.actorTx(ctx, tx, hash)
		if e != nil {
			return e
		}
		if actor.Role == "reseller" {
			return s.resellerCatalog(ctx, tx, actor.ID, userID, &c)
		}
		location, e := s.users.GetLocationTx(ctx, tx, 1)
		if e != nil {
			return e
		}
		iface, configured := s.interfaces[location.NodeID]
		if !location.Main || !configured {
			return ErrNotReady
		}
		if _, e = s.wg.GetInterfaceTx(ctx, tx, location.NodeID, iface); e != nil {
			return e
		}
		include := true
		if userID != 0 {
			a, e := s.users.GetTx(ctx, tx, userID)
			if e != nil {
				return e
			}
			if a.Deleted {
				return ErrNotFound
			}
			include = contains(a.NodeIDs, location.NodeID)
		}
		if include {
			c.Nodes = append(c.Nodes, PublicNode{location.ID, location.Name, true, []string{"wireguard"}})
		}
		if userID != 0 {
			rows, err := tx.Query(ctx, `SELECT l.id, l.name, n.protocols FROM remote_nodes n JOIN user_locations l ON l.id=n.id WHERE EXISTS (SELECT 1 FROM user_accounts u JOIN user_assignments a ON a.resource_id=u.resource_id AND a.desired AND a.node_id=l.node_id WHERE u.id=$1 AND NOT u.deleted) ORDER BY l.id`, userID)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id int64
				var name string
				var protocols []string
				if err = rows.Scan(&id, &name, &protocols); err != nil {
					return err
				}
				c.Nodes = append(c.Nodes, PublicNode{id, name, false, protocols})
			}
			if err = rows.Err(); err != nil {
				return err
			}
		}
		return ctx.Err()
	})
	if e != nil {
		return Capabilities{}, serviceError(ctx, e)
	}
	return c, nil
}

func (s *Service) resellerCatalog(ctx context.Context, tx pgx.Tx, owner, userID int64, c *Capabilities) error {
	var protocols []string
	var allowed []int64
	err := tx.QueryRow(ctx, `SELECT allowed_protocols, allowed_node_ids FROM resellers WHERE id=$1`, owner).Scan(&protocols, &allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	if protocols == nil {
		protocols = []string{}
	}
	c.Protocols = append([]string{}, protocols...)
	permit := map[int64]bool{}
	for _, id := range allowed {
		if id > 0 {
			permit[id] = true
		}
	}
	restrict := len(permit) > 0
	var assigned map[string]bool
	if userID != 0 {
		account, err := s.users.GetTx(ctx, tx, userID)
		if err != nil {
			return err
		}
		if account.Deleted || account.OwnerID != owner {
			return ErrNotFound
		}
		assigned = map[string]bool{}
		for _, id := range account.NodeIDs {
			assigned[id] = true
		}
	}
	visible := func(id int64, nodeID string) bool {
		if restrict && !permit[id] {
			return false
		}
		return assigned == nil || assigned[nodeID]
	}
	if location, err := s.users.GetLocationTx(ctx, tx, 1); err == nil && location.Main && visible(location.ID, location.NodeID) {
		c.Nodes = append(c.Nodes, PublicNode{location.ID, location.Name, true, append([]string{}, protocols...)})
	}
	rows, err := tx.Query(ctx, `SELECT l.id, l.name, l.node_id::text, n.protocols FROM remote_nodes n JOIN user_locations l ON l.id=n.id ORDER BY l.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var name, nodeID string
		var installed []string
		if err = rows.Scan(&id, &name, &nodeID, &installed); err != nil {
			return err
		}
		if !visible(id, nodeID) {
			continue
		}
		c.Nodes = append(c.Nodes, PublicNode{id, name, false, shopProtocols(protocols, installed)})
	}
	return rows.Err()
}

func shopProtocols(allowed, installed []string) []string {
	if len(installed) == 0 {
		return append([]string{}, allowed...)
	}
	permit := map[string]bool{}
	for _, name := range allowed {
		permit[canonicalProtocol(name)] = true
	}
	out := make([]string, 0, len(installed))
	seen := map[string]bool{}
	for _, name := range installed {
		key := canonicalProtocol(name)
		if permit[key] && !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func canonicalProtocol(name string) string {
	if name == "l2tp_ipsec" {
		return "l2tp"
	}
	return name
}

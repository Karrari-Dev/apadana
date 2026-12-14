package wgservice

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedPGCreatesUpToTenWireGuardProfilesOnOneNode(t *testing.T) {
	for _, limit := range []int64{8, 9, 10} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			f := wgServicePGSetupWithMainPool(t, netip.MustParsePrefix("10.91.0.0/24"))
			input := wgServicePGInput()
			input.Policy.ConnectionMode = "strict"
			input.Policy.MaxConnections = &limit
			created, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
			if err != nil {
				t.Fatalf("full WireGuard Create with %d devices failed: %v", limit, err)
			}
			if created.Account.Policy.WireGuardDevices != limit || created.Account.Policy.MaxConnections == nil || *created.Account.Policy.MaxConnections != limit {
				t.Fatal("account policy lost the requested limit")
			}
			var bound, placed int64
			err = f.pool.QueryRow(f.ctx, `SELECT count(*),count(DISTINCT p.address_ipv4)
FROM user_wireguard_bindings b JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id
WHERE b.user_resource_id=$1 AND b.node_id=$2 AND b.is_current AND p.state='pending'`,
				created.Account.ResourceID, wgServicePGNodeOne).Scan(&bound, &placed)
			if err != nil || bound != limit || placed != limit {
				t.Fatalf("want %d bound peers and distinct addresses, got %d and %d (%v)", limit, bound, placed, err)
			}
			if limit == 10 {
				_, err = f.pool.Exec(f.ctx, `INSERT INTO user_wireguard_bindings(user_resource_id,node_id,peer_resource_id,is_current)
VALUES($1,$2,gen_random_uuid(),true)`, created.Account.ResourceID, wgServicePGNodeOne)
				var serverErr *pgconn.PgError
				if !errors.As(err, &serverErr) || serverErr.Code != "23514" || serverErr.Message != "user peer profile cap exceeded" {
					t.Fatalf("the database did not keep its independent ten-profile guard: %v", err)
				}
			}
		})
	}
}

package resellersvc

import (
	"errors"
	"strings"
	"testing"
)

func TestShopGateFollowsTheActorAndOnlyStopsResellerReenables(t *testing.T) {
	pool, _, ctx := closeDatabase(t)
	hash := "$argon2id$v=19$m=65536,t=3,p=4$" + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43)
	if _, err := pool.Exec(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES
		('expiredshop', $1, 'reseller', 1, true, false), ('disabledshop', $1, 'reseller', 1, false, false), ('fullshop', $1, 'reseller', 1, true, false)`, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO resellers(id, traffic_pool_bytes, used_bytes, allocated_bytes, cap_allocation, expires_at, allowed_protocols)
		SELECT id, 1000, CASE username WHEN 'fullshop' THEN 1000 ELSE 0 END, 500, true,
		CASE username WHEN 'expiredshop' THEN clock_timestamp() - interval '1 hour' END, '{openvpn}'
		FROM identity_admins`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
		SELECT gen_random_uuid(), 'u_'||a.username, a.id, '{}', '{"volume_bytes":500}', false, false, 1, '\x01', sha256(a.username::bytea)
		FROM identity_admins a`); err != nil {
		t.Fatal(err)
	}
	store, err := Open(pool, "https://panel.example.test")
	if err != nil {
		t.Fatal(err)
	}
	vol := func(n int64) *int64 { return &n }
	allocated := func(id int64) int64 {
		var out int64
		if err := pool.QueryRow(ctx, `SELECT allocated_bytes FROM resellers WHERE id=$1`, id).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, shop := range []string{"expiredshop", "disabledshop", "fullshop"} {
		var id int64
		if err := pool.QueryRow(ctx, `SELECT id FROM identity_admins WHERE username=$1`, shop).Scan(&id); err != nil {
			t.Fatal(err)
		}
		edits := []struct {
			name string
			use  Use
			want error
		}{
			{"admin volume down", Use{Volume: vol(400), Previous: vol(500), VolumeSet: true}, nil},
			{"admin protocol off", Use{Volume: vol(400), Previous: vol(400)}, nil},
			{"admin rename", Use{Volume: vol(400), Previous: vol(400)}, nil},
			{"admin re-enable", Use{Volume: vol(400), Previous: vol(400), Activating: true}, nil},
			{"reseller re-enable", Use{Volume: vol(400), Previous: vol(400), Activating: true, Reseller: true}, ErrLimit},
			{"reseller volume down", Use{Volume: vol(300), Previous: vol(400), VolumeSet: true, Reseller: true}, nil},
			{"reseller rename", Use{Volume: vol(300), Previous: vol(300), Reseller: true}, nil},
			{"reseller volume over pool", Use{Volume: vol(1200), Previous: vol(300), VolumeSet: true, Reseller: true}, ErrLimit},
			{"reseller unlimited", Use{Previous: vol(300), VolumeSet: true, Reseller: true}, ErrLimit},
		}
		for _, edit := range edits {
			edit.use.Owner = id
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			err = store.Admit(ctx, tx, edit.use)
			if err == nil {
				err = tx.Commit(ctx)
			} else {
				_ = tx.Rollback(ctx)
			}
			if !errors.Is(err, edit.want) || err != nil && edit.want == nil {
				t.Fatalf("%s %s: %v", shop, edit.name, err)
			}
		}
		if got := allocated(id); got != 300 {
			t.Fatalf("%s allocation became %d", shop, got)
		}
	}
}

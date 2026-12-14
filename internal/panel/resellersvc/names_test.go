package resellersvc

import (
	"crypto/sha256"
	"errors"
	"testing"
)

func TestResellerNameOfAVPNUserIsTaken(t *testing.T) {
	pool, ctx := resellerDatabase(t)
	store, err := Open(pool, "http://127.0.0.1:18443")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := HashPassword(ctx, "ShopPass99")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := store.Create(ctx, hash, Record{Username: "shopowner", Password: "ShopPass99", Protocols: []string{"l2tp"}, PanelPort: port(18102), SubPort: port(18103)})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("{}"))
	if _, err = pool.Exec(ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest) VALUES('6f1c1d1e-1111-4222-8333-944455556666','shoptwin',$1,'{}','{}',true,false,1,'{}',$2)`, owner.ID, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Create(ctx, hash, Record{Username: "shoptwin", Password: "ShopPass99", Protocols: []string{"l2tp"}, PanelPort: port(18104), SubPort: port(18105)}); !errors.Is(err, ErrExists) {
		t.Fatal("a reseller took a VPN user name", err)
	}
	if _, err = store.Create(ctx, hash, Record{Username: "ShopTwin", Password: "ShopPass99", Protocols: []string{"l2tp"}, PanelPort: port(18106), SubPort: port(18107)}); err != nil {
		t.Fatal("a name that differs from a VPN user only in case was refused", err)
	}
	if _, err = store.Create(ctx, hash, Record{Username: "ShopOwner", Password: "ShopPass99", Protocols: []string{"l2tp"}, PanelPort: port(18108), SubPort: port(18109)}); err != nil {
		t.Fatal("a reseller name that differs from another only in case was refused", err)
	}
	if _, err = store.Create(ctx, hash, Record{Username: "shopowner", Password: "ShopPass99", Protocols: []string{"l2tp"}, PanelPort: port(18110), SubPort: port(18111)}); !errors.Is(err, ErrExists) {
		t.Fatal("an exact reseller name was reused", err)
	}
}

func port(v int) *int { return &v }

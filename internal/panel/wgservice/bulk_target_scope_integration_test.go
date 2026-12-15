package wgservice

import (
	"errors"
	"testing"
)

func TestBulkSelectedRequiresEveryAccountToBeEligible(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	made, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
	if err != nil {
		t.Fatal(err)
	}
	var otherOwner int64
	if err := f.pool.QueryRow(f.ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled)
SELECT 'FixtureOtherOwner',password_hash,'reseller',1,true,false FROM identity_admins WHERE id=$1 RETURNING id`, f.adminID).Scan(&otherOwner); err != nil {
		t.Fatal(err)
	}
	var otherAccount int64
	if err := f.pool.QueryRow(f.ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
SELECT gen_random_uuid(),'fixture-other-user',$1,tags,policy,false,false,1,create_input,create_digest
FROM user_accounts WHERE id=$2 RETURNING id`, otherOwner, made.Account.ID).Scan(&otherAccount); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []int64{otherAccount, otherAccount + 2000} {
		started, err := f.service.StartBulkAction(f.ctx, f.token, BulkRequest{
			Action: "disable", Scope: "selected", UserIDs: []int64{made.Account.ID, candidate},
		})
		if started.JobID != "" || !errors.Is(err, ErrConflict) {
			t.Fatal("ineligible selection received a different result or started a partial job")
		}
	}
	f.counts(t, map[string]int{"user_bulk_jobs": 0})
}

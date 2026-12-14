package ovpnaccess

import (
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/protocols/openvpn"
)

func TestOtherProtocolsFillTheSameVolume(t *testing.T) {
	volume := int64(100)
	closed, err := openvpn.LimitClosed(openvpn.Limit{Volume: &volume, OtherUpload: 40, OtherDownload: 10}, 60, 0)
	if err != nil || !closed {
		t.Fatalf("shared volume closed=%v err=%v", closed, err)
	}
	closed, err = openvpn.LimitClosed(openvpn.Limit{Volume: &volume, OtherUpload: 40, OtherDownload: 10}, 49, 0)
	if err != nil || closed {
		t.Fatalf("under the shared volume closed=%v err=%v", closed, err)
	}
}

func TestClosedUsesTheSharedLimit(t *testing.T) {
	volume := int64(1000)
	zero := int64(0)
	cutoff := int64(900)
	late := int64(50)
	if closed, err := Closed(openvpn.Limit{Volume: &volume, Now: 100}, 1000, 0); err != nil || !closed {
		t.Fatal("volume did not close the account")
	}
	if closed, err := Closed(openvpn.Limit{Volume: &volume, Now: 100}, 999, 0); err != nil || closed {
		t.Fatal("usage under the volume closed the account")
	}
	if closed, err := Closed(openvpn.Limit{Volume: &zero, Now: 100}, 5000, 5000); err != nil || closed {
		t.Fatal("a zero volume was treated as a limit")
	}
	if closed, err := Closed(openvpn.Limit{Now: 50, Deadline: 50}, 0, 0); err != nil || !closed {
		t.Fatal("the deadline second stayed open")
	}
	if closed, err := Closed(openvpn.Limit{Now: 49, Deadline: 50}, 0, 0); err != nil || closed {
		t.Fatal("a future deadline closed the account")
	}
	if closed, err := Closed(openvpn.Limit{Volume: &volume, Now: 100, CutoffUpload: &cutoff, CutoffDownload: &zero, LateUpload: &late, LateDownload: &zero}, 1000, 0); err != nil || closed {
		t.Fatal("reset usage was counted again")
	}
	if _, err := Closed(openvpn.Limit{Volume: &volume, Now: 100, CutoffUpload: &cutoff}, 1000, 0); err == nil {
		t.Fatal("a partial reset fence became zero")
	}
	if closed, err := Closed(openvpn.Limit{Volume: &volume, Now: 100, CutoffUpload: &volume, CutoffDownload: &zero, LateUpload: &volume, LateDownload: &zero}, 1000, 0); err != nil || closed {
		t.Fatal("a fence larger than the account total closed the account")
	}
	negative := int64(-1)
	if _, err := Closed(openvpn.Limit{Volume: &negative, Now: 1}, 0, 0); err == nil {
		t.Fatal("a negative volume was accepted")
	}
}

func TestEnforceSkipsASuspendedAccount(t *testing.T) {
	session := &fakeSession{}
	name := "11111111-1111-4111-8111-111111111111"
	other := "22222222-2222-4222-8222-222222222222"
	volume := int64(1)
	now := int64(100)
	err := Enforce(t.Context(), session, []Account{
		{Name: other, Enabled: true, Active: false, Limit: openvpn.Limit{Volume: &volume, Now: now, Deadline: now}},
		{Name: name, Enabled: false, Active: true, Limit: openvpn.Limit{Now: now, Deadline: now}},
		{Name: name, Enabled: true, Active: true, Deleted: true, Limit: openvpn.Limit{Now: now, Deadline: now}},
		{Name: name, Enabled: true, Active: true, Limit: openvpn.Limit{Volume: &volume, Now: now}},
	})
	if err != nil || len(session.names) != 1 || session.names[0] != name {
		t.Fatal("a suspended or disabled account was enforced")
	}
	if Enforce(t.Context(), nil, []Account{{Name: name, Enabled: true, Active: true}}) == nil {
		t.Fatal("a missing service invented a result")
	}
	if Enforce(t.Context(), nil, nil) != nil {
		t.Fatal("an empty account list required a service")
	}
}

func TestParseAccountKeepsTheSharedDeadline(t *testing.T) {
	created := time.Unix(1_700_000_000, 0).UTC()
	account, err := parseAccount("11111111-1111-4111-8111-111111111111", "1000", "64", "duration_days", "2", "", created, created.Unix(), "", "", "", "", 40, 10)
	if err != nil || !account.Active || !account.Enabled || account.Limit.Deadline != created.Unix()+2*86400 || account.Limit.Volume == nil || *account.Limit.Volume != 1000 || account.Speed == nil || *account.Speed != 64 || account.Limit.OtherUpload != 40 || account.Limit.OtherDownload != 10 {
		t.Fatal("duration was not the shared deadline")
	}
	fixed := created.Add(time.Hour).Format(time.RFC3339Nano)
	account, err = parseAccount("11111111-1111-4111-8111-111111111111", "", "0", "fixed", "", fixed, created, created.Unix(), "4", "5", "6", "7", 0, 0)
	if err != nil || account.Limit.Deadline != created.Add(time.Hour).Round(time.Microsecond).Unix() || account.Limit.CutoffUpload == nil || *account.Limit.LateDownload != 7 || account.Speed != nil {
		t.Fatal("fixed expiry or the reset fence was dropped")
	}
	account, err = parseAccount("11111111-1111-4111-8111-111111111111", "0", "", "first_connection", "3", "", created, created.Unix(), "1", "", "", "", 0, 0)
	if err != nil || account.Limit.Deadline != 0 || account.Limit.CutoffDownload != nil || account.Speed != nil {
		t.Fatal("a partial fence or an unstarted expiry was rewritten")
	}
	if _, err = parseAccount("11111111-1111-4111-8111-111111111111", "10", "", "none", "1", "", created, created.Unix(), "", "", "", "", 0, 0); err == nil {
		t.Fatal("a none expiry carried a duration")
	}
	if _, err = parseAccount("11111111-1111-4111-8111-111111111111", "", "100000001", "none", "", "", created, created.Unix(), "", "", "", "", 0, 0); err == nil {
		t.Fatal("a speed above the panel cap was accepted")
	}
	if !strings.Contains(accountSQL, "u.active") || !strings.Contains(accountSQL, "NOT u.deleted") || !strings.Contains(accountSQL, "u.policy->>'openvpn_enabled' = 'true'") || !strings.Contains(accountSQL, "speed_kbps") {
		t.Fatal("the account query accepts a suspended or disabled account")
	}
}

type fakeSession struct{ names []string }

func (f *fakeSession) EnforceLimit(name string, _ openvpn.Limit) (accounting.Sample, bool, error) {
	f.names = append(f.names, name)
	return accounting.Sample{}, false, nil
}

package ocservaccess

import (
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/protocols/ocserv"
)

func TestLiveOpenVPNFillsTheSameVolume(t *testing.T) {
	volume := int64(100)
	base := ocserv.Limit{Volume: &volume, OtherUpload: 40, OtherDownload: 10, Now: 100}
	filled, err := withLiveOpenVPN(base, accounting.Credit{UploadBytes: 60})
	closed, closedErr := ocserv.LimitClosed(filled, 0, 0)
	if err != nil || closedErr != nil || !closed || filled.OtherUpload != 100 {
		t.Fatal("live openvpn did not fill the shared volume")
	}
	under, err := withLiveOpenVPN(base, accounting.Credit{UploadBytes: 9})
	closed, closedErr = ocserv.LimitClosed(under, 0, 0)
	if err != nil || closedErr != nil || closed || under.OtherUpload != 49 {
		t.Fatal("usage under the shared volume closed")
	}
	if _, err = withLiveOpenVPN(base, accounting.Credit{UploadBytes: -1}); err == nil {
		t.Fatal("negative live openvpn was accepted")
	}
}

func TestParseAccountKeepsTheSharedDeadline(t *testing.T) {
	created := time.Unix(1_700_000_000, 0).UTC()
	name := "11111111-1111-4111-8111-111111111111"
	account, err := parseAccount(name, "1000", "64", "duration_days", "2", "", created, created.Unix(), "", "", "", "", 40, 10)
	if err != nil || !account.Active || !account.Enabled || account.Limit.Deadline != created.Unix()+2*86400 || account.Limit.Volume == nil || *account.Limit.Volume != 1000 || account.Speed == nil || *account.Speed != 64 || account.Limit.OtherUpload != 40 || account.Limit.OtherDownload != 10 {
		t.Fatal("duration was not the shared deadline")
	}
	fixed := created.Add(time.Hour).Format(time.RFC3339Nano)
	account, err = parseAccount(name, "", "0", "fixed", "", fixed, created, created.Unix(), "4", "5", "6", "7", 0, 0)
	if err != nil || account.Limit.Deadline != created.Add(time.Hour).Round(time.Microsecond).Unix() || account.Limit.CutoffUpload == nil || *account.Limit.LateDownload != 7 || account.Speed != nil {
		t.Fatal("fixed expiry or the reset fence was dropped")
	}
	if _, err = parseAccount(name, "10", "", "none", "", "", created, created.Unix(), "", "", "", "", -1, 0); err == nil {
		t.Fatal("a broken protocol fence was accepted")
	}
	if _, err = parseAccount(name, "", "100000001", "none", "", "", created, created.Unix(), "", "", "", "", 0, 0); err == nil {
		t.Fatal("a speed above the cap was accepted")
	}
	if !strings.Contains(accountSQL, "u.active") || !strings.Contains(accountSQL, "NOT u.deleted") || !strings.Contains(accountSQL, "u.policy->>'anyconnect_enabled' = 'true'") || !strings.Contains(accountSQL, "speed_kbps") || !strings.Contains(accountSQL, otherUploadExpr) || !strings.Contains(accountSQL, "ov.protocol = 'openvpn'") || !strings.Contains(accountSQL, "oc.protocol = 'ocserv'") {
		t.Fatal("the account query does not use the shared volume")
	}
	if strings.Contains(accountSQL, "password") {
		t.Fatal("the account query reads a password")
	}
}

func TestEnforceSkipsASuspendedAccount(t *testing.T) {
	session := &fakeSession{}
	name := "11111111-1111-4111-8111-111111111111"
	other := "22222222-2222-4222-8222-222222222222"
	volume := int64(1)
	now := int64(100)
	err := Enforce(t.Context(), session, []Account{
		{Name: other, Enabled: true, Active: false, Limit: ocserv.Limit{Volume: &volume, Now: now, Deadline: now}},
		{Name: name, Enabled: false, Active: true, Limit: ocserv.Limit{Now: now, Deadline: now}},
		{Name: name, Enabled: true, Active: true, Deleted: true, Limit: ocserv.Limit{Now: now, Deadline: now}},
		{Name: name, Enabled: true, Active: true, Limit: ocserv.Limit{Volume: &volume, Now: now}},
	})
	if err != nil || len(session.names) != 1 || session.names[0] != name || session.limits[0].Now != now {
		t.Fatal("a suspended or disabled account was enforced")
	}
	if Enforce(t.Context(), nil, []Account{{Name: name, Enabled: true, Active: true}}) == nil {
		t.Fatal("a missing service invented a result")
	}
	if Enforce(t.Context(), nil, nil) != nil {
		t.Fatal("an empty account list required a service")
	}
}

type fakeSession struct {
	names  []string
	limits []ocserv.Limit
}

func (f *fakeSession) EnforceLimit(name string, limit ocserv.Limit) (accounting.Sample, bool, error) {
	f.names = append(f.names, name)
	f.limits = append(f.limits, limit)
	return accounting.Sample{}, false, nil
}

package panelapi

import (
	"testing"

	"apadana.local/apadana/internal/panel/ocservaccess"
	"apadana.local/apadana/internal/protocols/ocserv"
)

func TestAnyConnectDecisionKeepsTheSpeed(t *testing.T) {
	volume := int64(9)
	cutoff := int64(2)
	speed := int64(64)
	name := "11111111-1111-4111-8111-111111111111"
	suspended := "22222222-2222-4222-8222-222222222222"
	got := ocservDecision([]ocservaccess.Account{
		{Name: suspended, Enabled: true, Active: false, Speed: &speed, Limit: ocserv.Limit{Now: 50, Deadline: 50}},
		{Name: name, Enabled: true, Active: true, Speed: &speed, Limit: ocserv.Limit{Volume: &volume, Deadline: 50, Now: 50, CutoffUpload: &cutoff, CutoffDownload: &cutoff, LateUpload: &cutoff, LateDownload: &cutoff}},
	})
	if len(got) != 1 || got[0].Name != name || got[0].Deadline != 50 || got[0].Now != 50 || got[0].Volume == nil || *got[0].Volume != 9 || got[0].LateDownload == nil || *got[0].LateDownload != 2 || got[0].Speed == nil || *got[0].Speed != 64 {
		t.Fatal("the panel decision dropped the speed or included a suspended account")
	}
}

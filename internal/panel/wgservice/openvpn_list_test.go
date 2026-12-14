package wgservice

import "testing"

func TestSoonestCertificateKeepsOneRow(t *testing.T) {
	got := soonestCertificate([]ExpiringCertificate{
		{Username: "a", Days: 40},
		{Username: "a", Days: 12},
		{Username: "b", Days: 3},
	})
	if len(got) != 2 || got[0].Username != "a" || got[0].Days != 12 || got[1].Username != "b" || got[1].Days != 3 {
		t.Fatal(got)
	}
}

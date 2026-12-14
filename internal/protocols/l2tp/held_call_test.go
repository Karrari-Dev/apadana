package l2tp

import (
	"slices"
	"testing"
)

func names(logins []Login) []string {
	out := make([]string, 0, len(logins))
	for _, login := range logins {
		out = append(out, login.Name)
	}
	return out
}

func TestAHeldLoginAtItsCapKeepsItsLiveCall(t *testing.T) {
	secret := []byte("secret")
	logins := []Login{{Name: "mfhold1", Password: secret}, {Name: "otheruser", Password: secret}}
	var chap, ended []string
	err := storeLogins(logins, []string{"mfhold1"}, func(rows []Login) error {
		chap = names(rows)
		return nil
	}, func(rows []Login) error {
		ended = staleNames([]string{"mfhold1", "otheruser"}, rows)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(chap, "mfhold1") || !slices.Contains(chap, "otheruser") {
		t.Fatalf("chap logins %v, want the held login left out", chap)
	}
	if len(ended) != 0 {
		t.Fatalf("calls ended for %v, want none while the login is still stored", ended)
	}
}

func TestARemovedLoginStillHasItsCallEnded(t *testing.T) {
	secret := []byte("secret")
	var ended []string
	err := storeLogins([]Login{{Name: "otheruser", Password: secret}}, []string{"mfhold1"}, func([]Login) error { return nil }, func(rows []Login) error {
		ended = staleNames([]string{"mfhold1", "otheruser", "gonename"}, rows)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ended, []string{"mfhold1", "gonename"}) {
		t.Fatalf("calls ended for %v, want the two logins no longer stored", ended)
	}
}

func TestAFailedChapWriteEndsNoCall(t *testing.T) {
	called := false
	err := storeLogins(nil, nil, func([]Login) error { return ErrDaemon }, func([]Login) error {
		called = true
		return nil
	})
	if err != ErrDaemon || called {
		t.Fatalf("err %v ended %t, want the write error and no call ended", err, called)
	}
}

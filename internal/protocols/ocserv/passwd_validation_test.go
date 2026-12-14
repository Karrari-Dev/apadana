package ocserv

import "testing"

func TestRenderedPasswdRecordValidation(t *testing.T) {
	logins := []Login{{Name: "Tester", Password: []byte("samplePassword7")}, {Name: "Second", Password: []byte("anotherPassword9")}}
	body, err := RenderPasswd(nil, logins)
	if err != nil || !validRenderedPasswd(body, logins) {
		t.Fatal("valid render rejected")
	}
	if validRenderedPasswd(body, logins[:1]) || validRenderedPasswd(body, []Login{logins[1], logins[0]}) || validRenderedPasswd([]byte("Tester:users:cleartext\n"), logins[:1]) {
		t.Fatal("invalid records accepted")
	}
	if !validRenderedPasswd(nil, nil) {
		t.Fatal("empty authorized set rejected")
	}
}

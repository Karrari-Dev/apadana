package wgipc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"apadana.local/apadana/internal/agent/wireguardexec"
)

func TestOcservLimitFrameReachesTheHook(t *testing.T) {
	id := "11111111-1111-4111-8111-111111111111"
	nonce := "22222222-2222-4222-8222-222222222222"
	volume := int64(100)
	speed := int64(64)
	in := []OcservLimit{{Name: id, Volume: &volume, Speed: &speed, OtherUpload: 40, OtherDownload: 10, Now: 100}}
	raw, err := encode(frame{Version: 2, Kind: "ocserv_limit", ID: id, Nonce: nonce, Ocserv: in})
	if err != nil {
		t.Fatal("decision was not encoded")
	}
	got, err := decode(raw)
	if err != nil || len(got.Ocserv) != 1 || got.Ocserv[0].Name != id || got.Ocserv[0].OtherUpload != 40 || got.Ocserv[0].Volume == nil || *got.Ocserv[0].Volume != 100 || got.Ocserv[0].Speed == nil || *got.Ocserv[0].Speed != 64 {
		t.Fatal("decision was not decoded")
	}
	var seen []OcservLimit
	server := &Server{ocserv: func(_ context.Context, limits []OcservLimit, _ bool) error {
		seen = append([]OcservLimit(nil), limits...)
		return nil
	}}
	if err = server.execute(context.Background(), wireguardexec.VerifiedCaller{}, &got, &frame{}); err != nil || len(seen) != 1 || seen[0].OtherDownload != 10 {
		t.Fatal("decision did not reach the service hook")
	}
	partial := in[0]
	one := int64(1)
	partial.CutoffUpload = &one
	if validOcservLimits([]OcservLimit{partial}) == nil {
		t.Fatal("a partial reset fence was accepted")
	}
	if validOcservLimits([]OcservLimit{in[0], in[0]}) == nil {
		t.Fatal("a duplicate account was accepted")
	}
	negative := int64(-1)
	rejected := in[0]
	rejected.Speed = &negative
	if validOcservLimits([]OcservLimit{rejected}) == nil {
		t.Fatal("a negative speed was accepted")
	}
	absent := &Server{}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "ocserv_limit", Ocserv: in}, &frame{}); !errors.Is(err, ErrOcservAbsent) {
		t.Fatal("a missing service invented a close")
	}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "ocserv_limit"}, &frame{}); err != nil {
		t.Fatal("an empty decision required a service")
	}
	if errorCode(ErrOcservAbsent) != "ocserv_absent" || !errors.Is(responseError("ocserv_absent"), ErrOcservAbsent) {
		t.Fatal("the missing-service result changed")
	}
	mixed := frame{Version: 2, Kind: "ocserv_limit", ID: id, Nonce: nonce, Ocserv: in, OpenVPN: []OpenVPNLimit{{Name: id, Now: 100}}}
	if equalShape(mixed, frame{Version: 2, Kind: "ocserv_limit", ID: id, Nonce: nonce, Ocserv: in}) {
		t.Fatal("an openvpn field shared the anyconnect decision")
	}
}

func TestOcservPasswordFrameReachesTheHook(t *testing.T) {
	id := "11111111-1111-4111-8111-111111111111"
	nonce := "22222222-2222-4222-8222-222222222222"
	secret := bytes.Repeat([]byte("A"), 20)
	want := append([]byte(nil), secret...)
	defer clear(secret)
	defer clear(want)
	trust := OcservTrust{Logins: []OcservLogin{{Name: id, Password: secret}}}
	if fmt.Sprint(trust) != "wgipc.ocserv[redacted]" || fmt.Sprint(&trust) != "wgipc.ocserv[redacted]" {
		t.Fatal("formatting revealed the password")
	}
	raw, err := encode(frame{Version: 2, Kind: "ocserv_trust", ID: id, Nonce: nonce, OcservTrust: &trust})
	if err != nil || bytes.Contains(raw, secret) {
		clear(raw)
		t.Fatal("the stored password was not sealed in the frame")
	}
	clear(raw)
	var seen []byte
	server := &Server{ocservTrust: func(_ context.Context, got OcservTrust) error {
		if len(got.Logins) == 1 {
			seen = append([]byte(nil), got.Logins[0].Password...)
		}
		got.Clear()
		return nil
	}}
	if err = server.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "ocserv_trust", OcservTrust: &trust}, &frame{}); err != nil || !bytes.Equal(seen, want) {
		clear(seen)
		t.Fatal("the stored password did not reach the listener")
	}
	clear(seen)
	absent := &Server{}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "ocserv_trust", OcservTrust: &OcservTrust{}}, &frame{}); !errors.Is(err, ErrOcservAbsent) {
		t.Fatal("a missing service accepted a password")
	}
	if validOcservTrust(&OcservTrust{Logins: []OcservLogin{{Name: id, Password: []byte("abc")}}}) == nil || validOcservTrust(nil) == nil || validOcservTrust(&OcservTrust{Host: "bad host"}) == nil || validOcservTrust(&OcservTrust{Host: "192.0.2.1"}) != nil {
		t.Fatal("a broken password was accepted")
	}
}

func TestCiscoUsageReplyMatchesTheSessionShape(t *testing.T) {
	id := "11111111-1111-4111-8111-111111111111"
	nonce := "22222222-2222-4222-8222-222222222222"
	usage := []OcservUsage{{Name: "abcd", Upload: 4, Download: 9, Sequence: 1}}
	reply := frame{Version: 2, Kind: "reply", ID: id, Nonce: nonce, Code: "ok", OcservUsage: usage}
	base := frame{Version: 2, Kind: "reply", ID: id, Nonce: nonce, Code: "ok", OcservUsage: reply.OcservUsage}
	if !equalShape(reply, base) {
		t.Fatal("cisco usage did not match its reply")
	}
	if equalShape(reply, frame{Version: 2, Kind: "reply", ID: id, Nonce: nonce, Code: "ok"}) {
		t.Fatal("cisco usage was ignored")
	}
}

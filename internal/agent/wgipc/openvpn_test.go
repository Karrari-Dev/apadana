package wgipc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"apadana.local/apadana/internal/agent/wireguardexec"
)

func TestOpenVPNLimitFrameReachesTheHook(t *testing.T) {
	volume := int64(3)
	cutoff := int64(1)
	speed := int64(64)
	in := []OpenVPNLimit{{
		Name: "11111111-1111-4111-8111-111111111111", Volume: &volume, Speed: &speed, Deadline: 10, Now: 10,
		CutoffUpload: &cutoff, CutoffDownload: &cutoff, LateUpload: &cutoff, LateDownload: &cutoff,
	}}
	id, nonce := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	raw, err := encode(frame{Version: 2, Kind: "openvpn_limit", ID: id, Nonce: nonce, OpenVPN: in})
	if err != nil {
		t.Fatal("limit frame")
	}
	if bytes.Contains(raw, []byte("password")) || bytes.Contains(raw, []byte("certificate")) || bytes.Contains(raw, []byte("openvpn_sessions")) {
		t.Fatal("limit frame carried a credential")
	}
	got, err := decode(raw)
	if err != nil || len(got.OpenVPN) != 1 || got.OpenVPN[0].Name != in[0].Name || got.OpenVPN[0].Deadline != 10 || got.OpenVPN[0].Volume == nil || *got.OpenVPN[0].Volume != 3 || got.OpenVPN[0].Speed == nil || *got.OpenVPN[0].Speed != 64 {
		t.Fatal("limit frame did not round-trip")
	}
	var seen []OpenVPNLimit
	server := &Server{openVPN: func(_ context.Context, limits []OpenVPNLimit, _ bool) error {
		seen = limits
		return nil
	}}
	if err = server.execute(context.Background(), wireguardexec.VerifiedCaller{}, &got, &frame{}); err != nil || len(seen) != 1 || seen[0].Name != in[0].Name || seen[0].CutoffUpload == nil || *seen[0].CutoffDownload != 1 {
		t.Fatal("the local node did not receive the decision")
	}
	partial := in[0]
	partial.LateDownload = nil
	if validOpenVPNLimits([]OpenVPNLimit{partial}) == nil {
		t.Fatal("a partial reset fence was accepted")
	}
	duplicate := []OpenVPNLimit{in[0], in[0]}
	if validOpenVPNLimits(duplicate) == nil {
		t.Fatal("a repeated account was accepted")
	}
	negative := int64(-1)
	rejected := in[0]
	rejected.Speed = &negative
	if validOpenVPNLimits([]OpenVPNLimit{rejected}) == nil {
		t.Fatal("a negative speed was accepted")
	}
	if _, err = decode(append([]byte(`{"extra":1,`), raw[1:]...)); err == nil {
		t.Fatal("an unknown limit field was accepted")
	}
	absent := &Server{}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "openvpn_limit"}, &frame{}); err != nil {
		t.Fatal("an empty decision required a service")
	}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &got, &frame{}); !errors.Is(err, ErrOpenVPNAbsent) {
		t.Fatal("a missing service invented a close")
	}
	if errorCode(ErrOpenVPNAbsent) != "absent" || !errors.Is(responseError("absent"), ErrOpenVPNAbsent) {
		t.Fatal("missing service code")
	}
}

func TestOpenVPNTrustFrameReachesTheHook(t *testing.T) {
	password := []byte("ABCDEFGHJKLMNPQRSTUV")
	trust := OpenVPNTrust{
		CA: bytes.Repeat([]byte{1}, 64), Certificate: bytes.Repeat([]byte{2}, 64), Key: bytes.Repeat([]byte{3}, 32),
		Logins: []OpenVPNLogin{{Name: "11111111-1111-4111-8111-111111111111", Password: append([]byte(nil), password...)}},
	}
	defer trust.Clear()
	if strings.Contains(trust.String(), string(password)) {
		t.Fatal("trust formatting revealed a password")
	}
	id, nonce := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	raw, err := encode(frame{Version: 2, Kind: "openvpn_trust", ID: id, Nonce: nonce, OpenVPNTrust: &trust})
	if err != nil {
		t.Fatal("trust frame")
	}
	defer clear(raw)
	if bytes.Contains(raw, password) || bytes.Contains(raw, []byte("password")) || bytes.Contains(raw, []byte("certificate")) {
		t.Fatal("trust frame carried the password")
	}
	got, err := decode(raw)
	if err != nil || got.OpenVPNTrust == nil || !bytes.Equal(got.OpenVPNTrust.Key, trust.Key) || len(got.OpenVPNTrust.Logins) != 1 {
		t.Fatal("trust frame did not round-trip")
	}
	limit := frame{Version: 2, Kind: "openvpn_limit", ID: id, Nonce: nonce, OpenVPNTrust: got.OpenVPNTrust}
	if equalShape(limit, frame{Version: 2, Kind: "openvpn_limit", ID: id, Nonce: nonce}) {
		t.Fatal("trust rode on the limit frame")
	}
	var seen OpenVPNLogin
	server := &Server{openVPNTrust: func(_ context.Context, in OpenVPNTrust) error {
		if len(in.Logins) == 1 {
			seen.Name = in.Logins[0].Name
			seen.Password = append([]byte(nil), in.Logins[0].Password...)
		}
		return nil
	}}
	if err = server.execute(context.Background(), wireguardexec.VerifiedCaller{}, &got, &frame{}); err != nil || seen.Name != trust.Logins[0].Name || !bytes.Equal(seen.Password, password) {
		t.Fatal("the local node did not receive the trust")
	}
	key := got.OpenVPNTrust.Key
	got.clear()
	if bytes.Contains(key, []byte{3}) {
		t.Fatal("trust bytes stayed in the frame")
	}
	clear(seen.Password)
	bad := trust
	bad.Logins = []OpenVPNLogin{{Name: trust.Logins[0].Name, Password: []byte("abc")}}
	if validOpenVPNTrust(&bad) == nil {
		t.Fatal("a short password was accepted")
	}
	absent := &Server{}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "openvpn_trust", OpenVPNTrust: &OpenVPNTrust{CA: bytes.Repeat([]byte{1}, 64), Certificate: bytes.Repeat([]byte{2}, 64), Key: bytes.Repeat([]byte{3}, 32)}}, &frame{}); !errors.Is(err, ErrOpenVPNAbsent) {
		t.Fatal("a missing service accepted the trust")
	}
}

func TestOpenVPNSessionsStayOneRowPerDevice(t *testing.T) {
	rows := []OpenVPNSession{
		{Name: "11111111-1111-4111-8111-111111111111", ClientID: "0", RealHost: "127.0.0.1", Upload: 3, Download: 4, Connected: 1700000000},
		{Name: "11111111-1111-4111-8111-111111111111", ClientID: "1", RealHost: "127.0.0.2", Upload: 5, Download: 6, Connected: 1700000001},
	}
	if validOpenVPNSessions(rows) != nil {
		t.Fatal("two devices were rejected")
	}
	id, nonce := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	raw, err := encode(frame{Version: 2, Kind: "openvpn_sessions", ID: id, Nonce: nonce, OpenVPNSessions: rows})
	if err != nil || bytes.Contains(raw, []byte("password")) || bytes.Contains(raw, []byte("BEGIN")) {
		t.Fatal("session frame carried a credential")
	}
	if fmt.Sprint(frame{OpenVPNSessions: rows}) != "wgipc.frame[redacted]" || fmt.Sprint(rows[0]) != "wgipc.session[redacted]" {
		t.Fatal("session frame was not redacted")
	}
	got, err := decode(raw)
	if err != nil || len(got.OpenVPNSessions) != 2 || got.OpenVPNSessions[0].Name != got.OpenVPNSessions[1].Name || got.OpenVPNSessions[0].ClientID == got.OpenVPNSessions[1].ClientID {
		t.Fatal("session frame did not round-trip")
	}
	var seen int
	server := &Server{openVPNSessions: func(context.Context) ([]OpenVPNSession, error) {
		seen = len(rows)
		return rows, nil
	}}
	var reply frame
	if err = server.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "openvpn_sessions"}, &reply); err != nil || len(reply.OpenVPNSessions) != 2 || seen != 2 || reply.OpenVPNSessions[0].ClientID == reply.OpenVPNSessions[1].ClientID {
		t.Fatal("the local node did not list both devices")
	}
	if validOpenVPNSessions([]OpenVPNSession{rows[0], rows[0]}) == nil {
		t.Fatal("a repeated device was accepted")
	}
	absent := &Server{}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "openvpn_sessions"}, &frame{}); !errors.Is(err, ErrOpenVPNAbsent) {
		t.Fatal("a missing service invented a session")
	}
	idle := &Server{openVPNSessions: func(context.Context) ([]OpenVPNSession, error) { return nil, nil }}
	reply = frame{}
	if err = idle.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "openvpn_sessions"}, &reply); err != nil || len(reply.OpenVPNSessions) != 0 {
		t.Fatal("an idle service invented a session")
	}
}

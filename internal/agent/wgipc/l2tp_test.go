package wgipc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"apadana.local/apadana/internal/agent/wireguardexec"
)

func TestL2TPPasswordFrameReachesTheHook(t *testing.T) {
	id := "11111111-1111-4111-8111-111111111111"
	nonce := "22222222-2222-4222-8222-222222222222"
	secret := []byte("ABCDEFGHJKLMNPQRST23")
	want := append([]byte(nil), secret...)
	defer clear(secret)
	defer clear(want)
	trust := L2TPTrust{Logins: []L2TPLogin{{Name: "l2tpuser", Password: secret}}}
	if fmt.Sprint(trust) != "wgipc.l2tp[redacted]" || fmt.Sprint(&trust) != "wgipc.l2tp[redacted]" {
		t.Fatal("formatting revealed the password")
	}
	raw, err := encode(frame{Version: 2, Kind: "l2tp_trust", ID: id, Nonce: nonce, L2TPTrust: &trust})
	if err != nil || bytes.Contains(raw, secret) {
		clear(raw)
		t.Fatal("the stored password was not sealed in the frame")
	}
	clear(raw)
	var seen []byte
	server := &Server{l2tpTrust: func(_ context.Context, got L2TPTrust) error {
		if len(got.Logins) == 1 {
			seen = append([]byte(nil), got.Logins[0].Password...)
		}
		got.Clear()
		return nil
	}}
	if err = server.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "l2tp_trust", L2TPTrust: &trust}, &frame{}); err != nil || !bytes.Equal(seen, want) {
		clear(seen)
		t.Fatal("the stored password did not reach the listener")
	}
	clear(seen)
	absent := &Server{}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "l2tp_trust", L2TPTrust: &L2TPTrust{}}, &frame{}); !errors.Is(err, ErrL2TPAbsent) {
		t.Fatal("a missing service accepted a password")
	}
	if errorCode(ErrL2TPAbsent) != "l2tp_absent" || !errors.Is(responseError("l2tp_absent"), ErrL2TPAbsent) {
		t.Fatal("the missing service code changed")
	}
	if validL2TPTrust(&L2TPTrust{Logins: []L2TPLogin{{Name: "l2tpuser", Password: []byte("abc")}}}) == nil {
		t.Fatal("a short password was accepted")
	}
	volume := int64(1000)
	limits := []L2TPLimit{{Name: "l2tpuser", Volume: &volume, Now: 100}}
	var got string
	limited := &Server{l2tp: func(_ context.Context, in []L2TPLimit) ([]L2TPUsage, error) {
		if len(in) == 1 {
			got = in[0].Name
		}
		return []L2TPUsage{{Name: "l2tpuser", Upload: 4, Download: 9, Sequence: 2}}, nil
	}}
	reply := &frame{}
	if err = limited.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "l2tp_limit", L2TP: limits}, reply); err != nil || got != "l2tpuser" || len(reply.L2TPUsage) != 1 || reply.L2TPUsage[0].Upload != 4 || reply.L2TPUsage[0].Download != 9 || reply.L2TPUsage[0].Sequence != 2 {
		t.Fatal("the volume decision did not reach the listener")
	}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "l2tp_limit", L2TP: limits}, &frame{}); !errors.Is(err, ErrL2TPAbsent) {
		t.Fatal("a missing service accepted a volume decision")
	}
	if err = absent.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "l2tp_limit"}, &frame{}); err != nil {
		t.Fatal("an empty decision required a listener")
	}
}

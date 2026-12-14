package wgservice

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestSubscriptionTokenRoundTrip(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	var token [32]byte
	for i := range token {
		token[i] = byte(255 - i)
	}
	nonce, sealed, err := sealSubscriptionToken("77777777-7777-4777-8777-777777777777", "11111111-1111-4111-8111-111111111111", key, token)
	opened, openErr := openSubscriptionToken("77777777-7777-4777-8777-777777777777", "11111111-1111-4111-8111-111111111111", key, nonce, sealed)
	if err != nil || openErr != nil || !bytes.Equal(opened[:], token[:]) {
		t.Fatal("the subscription token did not round-trip")
	}
	if _, err = openSubscriptionToken("77777777-7777-4777-8777-777777777777", "22222222-2222-4222-8222-222222222222", key, nonce, sealed); err == nil {
		t.Fatal("another user opened the token")
	}
	sum := sha256.Sum256(token[:])
	if len(sum) != 32 || len(sealed) != 48 {
		t.Fatal("the sealed token had the wrong size")
	}
	if _, err = openVPNClientHost("vpn.example.test:51820"); err != nil {
		t.Fatal("the stored endpoint host was rejected")
	}
	ExportHost = func() string { return "vpn.customer.test" }
	defer func() { ExportHost = nil }()
	if host, err := openVPNClientHost("10.0.0.1:51820"); err != nil || host != "vpn.customer.test" {
		t.Fatal("server address did not replace the endpoint host")
	}
	ExportHost = nil
	if _, err = openVPNClientHost("vpn.example.test"); err == nil {
		t.Fatal("an endpoint without a port was accepted")
	}
	if text := subscriptionLink(token); text.Path != "/sub/"+text.Token || len(text.Token) != 64 {
		t.Fatal("the link path did not carry the token")
	}
	if _, ok := parseSubscriptionToken(stringsRepeat0()); ok {
		t.Fatal("an empty token was accepted")
	}
}

func stringsRepeat0() string {
	return "0000000000000000000000000000000000000000000000000000000000000000"
}

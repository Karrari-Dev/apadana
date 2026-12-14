package l2tp

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
)

func TestIssueOpensOnlyTheSamePassword(t *testing.T) {
	key := testKey()
	material := testMaterial()
	sealed, err := Issue(key, material, rand.Reader)
	if err != nil || len(sealed.Ciphertext) != 36 {
		t.Fatal("password was not sealed")
	}
	plain, err := OpenPassword(key, material, sealed)
	if err != nil || len(plain) != passwordLength {
		t.Fatal("password did not open")
	}
	defer clear(plain)
	if strings.Contains(fmt.Sprint(sealed), string(plain)) || strings.Contains(fmt.Sprintf("%#v", sealed), string(plain)) {
		t.Fatal("sealed formatting revealed the password")
	}
	var other [32]byte
	other[0] = 9
	if _, err = OpenPassword(other, material, sealed); err == nil {
		t.Fatal("another key opened the password")
	}
	changed := material
	changed.PasswordID = "55555555-5555-4555-8555-555555555555"
	if _, err = OpenPassword(key, changed, sealed); err == nil {
		t.Fatal("different material opened the password")
	}
	if _, err = Issue([32]byte{}, material, rand.Reader); err == nil {
		t.Fatal("an empty key sealed a password")
	}
}

func testKey() [32]byte {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func testMaterial() Material {
	return Material{
		KeyID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333", PasswordID: "44444444-4444-4444-8444-444444444444",
		Generation: 1, CredentialRevision: 1, PasswordVersion: 1, Now: 1_700_000_000,
	}
}

func TestTypedPasswordAllowsFourCharacters(t *testing.T) {
	if !PasswordAccepted([]byte("abcd")) || PasswordAccepted([]byte("abc")) || !PasswordAccepted([]byte("1234")) || !PasswordAccepted([]byte("user_01")) || !PasswordAccepted([]byte("My Pass 123")) || !PasswordAccepted(bytes.Repeat([]byte("a"), typedPasswordMax)) || PasswordAccepted(bytes.Repeat([]byte("a"), typedPasswordMax+1)) || PasswordAccepted([]byte("12\t4")) {
		t.Fatal("typed password length changed")
	}
	sealed, err := SealPassword(testKey(), testMaterial(), []byte("abcd"), bytes.NewReader(bytes.Repeat([]byte{3}, 32)))
	if err != nil || len(sealed.Ciphertext) != 20 {
		t.Fatal("a four character password was not sealed")
	}
}

func TestIssueCiphertextIsNotThePassword(t *testing.T) {
	sealed, err := Issue(testKey(), testMaterial(), bytes.NewReader(bytes.Repeat([]byte{7}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := OpenPassword(testKey(), testMaterial(), sealed)
	if err != nil || bytes.Contains(sealed.Ciphertext, plain) {
		t.Fatal("ciphertext repeated the password")
	}
}

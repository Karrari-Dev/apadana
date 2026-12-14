package secretbox

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

const (
	testKeyID = "11111111-1111-1111-1111-111111111111"
	oldKeyID  = "22222222-2222-2222-2222-222222222222"
	otherID   = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
)

func testMaterial(n byte) (v [32]byte) {
	for i := range v {
		v[i] = n + byte(i)
	}
	return v
}

func testBinding() Binding {
	return Binding{SecretID: "33333333-3333-3333-3333-333333333333",
		NodeID:     "44444444-4444-4444-4444-444444444444",
		ResourceID: "55555555-5555-5555-5555-555555555555",
		Generation: 1, CredentialRevision: 2, Version: 3, Kind: KindWireGuardPSK}
}

func testBox(t *testing.T) *Box {
	t.Helper()
	b, err := New(map[string][32]byte{testKeyID: testMaterial(1)}, testKeyID)
	if err != nil {
		t.Fatal("synthetic constructor failed")
	}
	return b
}

func TestRoundTripAndRandomNonce(t *testing.T) {
	for _, kind := range []string{KindWireGuardPSK, KindWireGuardPrivateKey} {
		t.Run(kind, func(t *testing.T) {
			b, binding, want := testBox(t), testBinding(), testMaterial(70)
			binding.Kind = kind
			seen := make(map[[12]byte]bool)
			for i := 0; i < 128; i++ {
				e, err := b.Seal(binding, want)
				if err != nil || e.Format != 1 || e.KeyID != testKeyID || seen[e.Nonce] {
					t.Fatal("seal format/nonce failure")
				}
				seen[e.Nonce] = true
				got, err := b.Open(binding, e)
				if err != nil || got != want {
					t.Fatal("round trip failure")
				}
			}

			if want != testMaterial(70) {
				t.Fatal("caller material mutated")
			}
		})
	}
}

func TestNewRejectsInvalidKeyrings(t *testing.T) {
	cases := []struct {
		name   string
		keys   map[string][32]byte
		active string
	}{
		{"nil", nil, testKeyID}, {"empty", map[string][32]byte{}, testKeyID},
		{"missing_active", map[string][32]byte{testKeyID: testMaterial(1)}, oldKeyID},
		{"active_invalid", map[string][32]byte{testKeyID: testMaterial(1)}, "bad"},
		{"zero_key", map[string][32]byte{testKeyID: {}}, testKeyID},
		{"bad_id", map[string][32]byte{"bad": testMaterial(1)}, "bad"},
		{"duplicate_material", map[string][32]byte{testKeyID: testMaterial(1), oldKeyID: testMaterial(1)}, testKeyID},
	}
	tooMany := make(map[string][32]byte)
	for i := 1; i <= 9; i++ {
		tooMany[fmt.Sprintf("%08d-1111-1111-1111-111111111111", i)] = testMaterial(byte(i))
	}
	cases = append(cases, struct {
		name   string
		keys   map[string][32]byte
		active string
	}{"too_many", tooMany, "00000001-1111-1111-1111-111111111111"})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := New(tc.keys, tc.active)
			if b != nil || err != ErrInvalid {
				t.Fatal("invalid keyring accepted or unsanitized error")
			}
		})
	}
}

func TestNewCopiesInputAndReadsOldWritesActive(t *testing.T) {
	old, active, plain := testMaterial(1), testMaterial(2), testMaterial(100)
	oldBox, err := New(map[string][32]byte{oldKeyID: old}, oldKeyID)
	if err != nil {
		t.Fatal("old constructor")
	}
	oldEnvelope, err := oldBox.Seal(testBinding(), plain)
	if err != nil {
		t.Fatal("old seal")
	}
	input := map[string][32]byte{oldKeyID: old, testKeyID: active}
	b, err := New(input, testKeyID)
	if err != nil {
		t.Fatal("new constructor")
	}
	input[oldKeyID] = testMaterial(200)
	delete(input, testKeyID)
	if got, err := b.Open(testBinding(), oldEnvelope); err != nil || got != plain {
		t.Fatal("old material lost or input map retained")
	}
	e, err := b.Seal(testBinding(), plain)
	if err != nil || e.KeyID != testKeyID {
		t.Fatal("did not write active key")
	}
	if got, err := b.Open(testBinding(), e); err != nil || got != plain {
		t.Fatal("active material lost")
	}
	if got, err := oldBox.Open(testBinding(), e); err != ErrOpen || got != [32]byte{} {
		t.Fatal("unknown key did not fail closed")
	}
}

func TestValidateBinding(t *testing.T) {
	mutations := map[string]func(*Binding){
		"secret_id": func(b *Binding) { b.SecretID = "" }, "node_id": func(b *Binding) { b.NodeID = "bad" },
		"resource_id":     func(b *Binding) { b.ResourceID = "00000000-0000-0000-0000-000000000000" },
		"uppercase":       func(b *Binding) { b.SecretID = "AAAAAAAA-aaaa-aaaa-aaaa-aaaaaaaaaaaa" },
		"hyphen":          func(b *Binding) { b.NodeID = "44444444_4444-4444-4444-444444444444" },
		"short":           func(b *Binding) { b.ResourceID = b.ResourceID[:35] },
		"generation_zero": func(b *Binding) { b.Generation = 0 }, "generation_negative": func(b *Binding) { b.Generation = -1 },
		"credential_zero": func(b *Binding) { b.CredentialRevision = 0 }, "credential_negative": func(b *Binding) { b.CredentialRevision = -1 },
		"version_zero": func(b *Binding) { b.Version = 0 }, "version_negative": func(b *Binding) { b.Version = -1 },
		"kind_empty": func(b *Binding) { b.Kind = "" }, "kind_other": func(b *Binding) { b.Kind = "wireguard.psk.v2" },
	}
	if ValidateBinding(testBinding()) != nil {
		t.Fatal("valid binding rejected")
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			b := testBinding()
			mutate(&b)
			if ValidateBinding(b) != ErrInvalid {
				t.Fatal("invalid binding accepted")
			}
		})
	}
}

func TestValidateEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name  string
		e     Envelope
		valid bool
	}{
		{"valid_zero_nonce", Envelope{Format: 1, KeyID: testKeyID}, true},
		{"format_zero", Envelope{Format: 0, KeyID: testKeyID}, false},
		{"format_two", Envelope{Format: 2, KeyID: testKeyID}, false},
		{"empty_key", Envelope{Format: 1}, false},
		{"zero_key_id", Envelope{Format: 1, KeyID: "00000000-0000-0000-0000-000000000000"}, false},
		{"uppercase", Envelope{Format: 1, KeyID: "AAAAAAAA-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateEnvelope(tc.e)
			if tc.valid && err != nil || !tc.valid && err != ErrInvalid {
				t.Fatal("envelope validation mismatch")
			}
		})
	}
}

func TestOpenAuthenticatesEveryBindingAndHeaderField(t *testing.T) {
	b, binding, plain := testBox(t), testBinding(), testMaterial(70)
	e, err := b.Seal(binding, plain)
	if err != nil {
		t.Fatal("seal")
	}
	cases := map[string]func(*Binding, *Envelope){
		"secret_id":           func(x *Binding, _ *Envelope) { x.SecretID = otherID },
		"node_id":             func(x *Binding, _ *Envelope) { x.NodeID = otherID },
		"resource_id":         func(x *Binding, _ *Envelope) { x.ResourceID = otherID },
		"generation":          func(x *Binding, _ *Envelope) { x.Generation++ },
		"credential_revision": func(x *Binding, _ *Envelope) { x.CredentialRevision++ },
		"version":             func(x *Binding, _ *Envelope) { x.Version++ },
		"kind":                func(x *Binding, _ *Envelope) { x.Kind = KindWireGuardPrivateKey },
		"format":              func(_ *Binding, x *Envelope) { x.Format = 2 },
		"unknown_key_id":      func(_ *Binding, x *Envelope) { x.KeyID = otherID },
		"nonce":               func(_ *Binding, x *Envelope) { x.Nonce[0] ^= 1 },
		"ciphertext":          func(_ *Binding, x *Envelope) { x.Ciphertext[0] ^= 1 },
		"tag":                 func(_ *Binding, x *Envelope) { x.Ciphertext[47] ^= 1 },
		"invalid_binding":     func(x *Binding, _ *Envelope) { x.Generation = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			x, y := binding, e
			mutate(&x, &y)
			got, err := b.Open(x, y)
			if err != ErrOpen || got != [32]byte{} {
				t.Fatal("tamper did not fail closed")
			}
		})
	}
	t.Run("known_key_id_header", func(t *testing.T) {
		second, err := New(map[string][32]byte{testKeyID: testMaterial(1), oldKeyID: testMaterial(2)}, testKeyID)
		if err != nil {
			t.Fatal("constructor")
		}
		x := e
		x.KeyID = oldKeyID
		got, err := second.Open(binding, x)
		if err != ErrOpen || got != [32]byte{} {
			t.Fatal("known key header not authenticated")
		}
	})
}

func TestNilAndZeroInputsFailClosed(t *testing.T) {
	var nilBox *Box
	if e, err := nilBox.Seal(testBinding(), testMaterial(1)); err != ErrInvalid || e != (Envelope{}) {
		t.Fatal("nil seal")
	}
	if got, err := nilBox.Open(testBinding(), Envelope{}); err != ErrOpen || got != [32]byte{} {
		t.Fatal("nil open")
	}
	b := testBox(t)
	if e, err := b.Seal(testBinding(), [32]byte{}); err != ErrInvalid || e != (Envelope{}) {
		t.Fatal("zero seal")
	}
	if e, err := b.Seal(Binding{}, testMaterial(1)); err != ErrInvalid || e != (Envelope{}) {
		t.Fatal("invalid seal")
	}
	if e, err := (&Box{}).Seal(testBinding(), testMaterial(1)); err != ErrInvalid || e != (Envelope{}) {
		t.Fatal("empty box seal")
	}
	if got, err := (&Box{}).Open(testBinding(), Envelope{Format: 1, KeyID: testKeyID}); err != ErrOpen || got != [32]byte{} {
		t.Fatal("empty box open")
	}
}

func TestOpenRejectsAuthenticatedZeroMaterial(t *testing.T) {
	b := testBox(t)
	e := Envelope{Format: 1, KeyID: testKeyID}
	sealed := b.keys[testKeyID].Seal(nil, nil, make([]byte, 32), associatedData(testBinding(), e))
	copy(e.Nonce[:], sealed[:12])
	copy(e.Ciphertext[:], sealed[12:])
	if got, err := b.Open(testBinding(), e); err != ErrOpen || got != [32]byte{} {
		t.Fatal("authenticated but forbidden zero material escaped")
	}
}

func TestEveryNonceAndCiphertextByteIsAuthenticated(t *testing.T) {
	b := testBox(t)
	e, err := b.Seal(testBinding(), testMaterial(7))
	if err != nil {
		t.Fatal("seal")
	}
	for i := 0; i < 60; i++ {
		altered := e
		if i < 12 {
			altered.Nonce[i] ^= 1
		} else {
			altered.Ciphertext[i-12] ^= 1
		}
		if got, err := b.Open(testBinding(), altered); err != ErrOpen || got != [32]byte{} {
			t.Fatalf("tamper accepted at byte %d", i)
		}
	}
}

type faultyAEAD struct {
	mode    string
	written []byte
}

func (*faultyAEAD) NonceSize() int                               { return 0 }
func (*faultyAEAD) Overhead() int                                { return 28 }
func (f *faultyAEAD) Seal([]byte, []byte, []byte, []byte) []byte { return make([]byte, 59) }
func (f *faultyAEAD) Open(dst, _, _, _ []byte) ([]byte, error) {
	dst = dst[:32]
	for i := range dst {
		dst[i] = 99
	}
	f.written = dst
	switch f.mode {
	case "partial":
		return dst, errors.New("private injected error")
	case "short":
		return dst[:16], nil
	case "zero":
		clear(dst)
		return dst, nil
	}
	return dst, nil
}

func TestOpenClearsPartialPlaintextAndSanitizesErrors(t *testing.T) {
	for _, mode := range []string{"partial", "short", "zero"} {
		t.Run(mode, func(t *testing.T) {
			f := &faultyAEAD{mode: mode}
			b := &Box{activeID: testKeyID, keys: map[string]cipher.AEAD{testKeyID: f}}
			got, err := b.Open(testBinding(), Envelope{Format: 1, KeyID: testKeyID})
			if err != ErrOpen || got != [32]byte{} || !zero(f.written) {
				t.Fatal("partial plaintext escaped or was not cleared")
			}
		})
	}
	t.Run("seal_bad_length", func(t *testing.T) {
		b := &Box{activeID: testKeyID, keys: map[string]cipher.AEAD{testKeyID: &faultyAEAD{}}}
		e, err := b.Seal(testBinding(), testMaterial(1))
		if err != ErrInvalid || e != (Envelope{}) {
			t.Fatal("wrong seal length accepted")
		}
	})
}

func TestKnownAES256GCMVector(t *testing.T) {

	decode := func(s string) []byte {
		v, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal("test vector encoding")
		}
		return v
	}
	keyBytes := decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
	var key [32]byte
	copy(key[:], keyBytes)
	b, err := New(map[string][32]byte{testKeyID: key}, testKeyID)
	if err != nil {
		t.Fatal("vector constructor")
	}
	sealed := decode("54cc7dc2c37ec006bcc6d1dad50b9e252b70945d4240d351677eb10f937cdaef6f2822b6a3191654ba41b197")
	want := decode("007c5e5b3e59df24a7c355584fc1518d")
	got, err := b.keys[testKeyID].Open(nil, nil, sealed, nil)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("known AES256/GCM vector mismatch")
	}
}

func TestAssociatedDataStableUnambiguousEncoding(t *testing.T) {
	b := testBinding()
	e := Envelope{Format: 1, KeyID: testKeyID}
	got := associatedData(b, e)
	prefix := []byte("APADANA\x00secretbox\x00v1\x00\x01\x00$")
	if !bytes.HasPrefix(got, prefix) || len(got) != 216 {
		t.Fatalf("AAD encoding changed: length %d", len(got))
	}
	if !bytes.Contains(got, []byte("\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x03")) {
		t.Fatal("integer encoding not fixed big-endian")
	}
	x := b
	x.Generation, x.CredentialRevision = x.CredentialRevision, x.Generation
	if bytes.Equal(got, associatedData(x, e)) {
		t.Fatal("metadata ambiguity")
	}
}

func TestFormattingAndErrorsDoNotExposeMaterial(t *testing.T) {
	b := testBox(t)
	e, err := b.Seal(testBinding(), testMaterial(70))
	if err != nil {
		t.Fatal("seal")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		t.Run(verb, func(t *testing.T) {
			for _, v := range []any{b, *b, e, &e} {
				out := fmt.Sprintf(verb, v)

				if !strings.Contains(out, "[redacted]") && !strings.Contains(out, hex.EncodeToString([]byte("[redacted]"))) {
					t.Fatal("common formatter did not redact")
				}
			}
		})
	}
	for _, err := range []error{ErrInvalid, ErrKeyring, ErrOpen} {
		if strings.Contains(err.Error(), testKeyID) || strings.Contains(err.Error(), "private injected") {
			t.Fatal("error contains private detail")
		}
	}
}

func TestConcurrentSealOpen(t *testing.T) {
	b := testBox(t)
	var wg sync.WaitGroup
	errs := make(chan bool, 32)
	seen := sync.Map{}
	for worker := 0; worker < 32; worker++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			plain := testMaterial(byte(n + 1))
			binding := testBinding()
			binding.Version = int64(n + 1)
			for i := 0; i < 64; i++ {
				e, err := b.Seal(binding, plain)
				if err != nil {
					errs <- true
					return
				}
				if _, loaded := seen.LoadOrStore(e.Nonce, true); loaded {
					errs <- true
					return
				}
				got, err := b.Open(binding, e)
				if err != nil || got != plain {
					errs <- true
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for range errs {
		t.Fatal("concurrent encryption/decryption failed")
	}
}

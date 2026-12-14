package command

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func sample(payload string) Command {
	return Command{
		ID:         "11111111-1111-4111-8111-111111111111",
		NodeID:     "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333",
		Generation: 1, Revision: 2, Operation: "ensure", Payload: json.RawMessage(payload),
	}
}

func TestCanonicalizeOrderWhitespaceAndEscapes(t *testing.T) {
	a, ah, err := Canonicalize(sample(`{"z":[{"b":2,"a":1}], "a":"\u0061"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, bh, err := Canonicalize(sample(" \n {\"a\":\"a\",\"z\":[{\"a\":1,\"b\":2}]} \t"))
	if err != nil || !bytes.Equal(a.Payload, b.Payload) || !bytes.Equal(ah, bh) {
		t.Fatal("equivalent object ordering, whitespace and string escapes must agree")
	}
}

func TestCanonicalizeNumbersWithoutFloatLoss(t *testing.T) {
	for _, number := range []string{
		"9007199254740993", "184467440737095516160001", "-9223372036854775809",
		"0.123456789012345678901234567890", "1e400", "1e-400", "-0", "1.00", "1E+02",
	} {
		t.Run(number, func(t *testing.T) {
			want := `{"n":` + number + `}`
			got, digest, err := Canonicalize(sample(want))
			if err != nil || string(got.Payload) != want || len(digest) != sha256.Size {
				t.Fatal("number spelling or precision was lost")
			}
		})
	}
}

func TestCanonicalizeNumberSpellingsRemainDistinct(t *testing.T) {
	_, a, errA := Canonicalize(sample(`{"n":1}`))
	_, b, errB := Canonicalize(sample(`{"n":1.0}`))
	if errA != nil || errB != nil || bytes.Equal(a, b) {
		t.Fatal("numeric spelling is part of the versioned envelope, not IEEE754 normalization")
	}
}

func TestCanonicalizeUnicode(t *testing.T) {
	for name, pair := range map[string][2]string{
		"persian":               {`{"name":"سلام"}`, `{"name":"\u0633\u0644\u0627\u0645"}`},
		"surrogate_pair":        {`{"name":"😀"}`, `{"name":"\ud83d\ude00"}`},
		"escaped_key":           {`{"الف":1}`, `{"\u0627لف":1}`},
		"replacement_character": {`{"x":"�"}`, `{"x":"\ufffd"}`},
	} {
		t.Run(name, func(t *testing.T) {
			a, ah, ae := Canonicalize(sample(pair[0]))
			b, bh, be := Canonicalize(sample(pair[1]))
			if ae != nil || be != nil || !bytes.Equal(a.Payload, b.Payload) || !bytes.Equal(ah, bh) {
				t.Fatal("equivalent Unicode scalar strings must agree")
			}
		})
	}

	if _, _, err := Canonicalize(sample(`{"é":1,"e\u0301":2}`)); err != nil {
		t.Fatal("distinct Unicode scalar sequences must remain distinct")
	}
}

func TestCanonicalizeRejectsAmbiguousOrInvalidJSON(t *testing.T) {
	cases := map[string]string{
		"root_duplicate":         `{"a":1,"a":2}`,
		"equal_duplicate":        `{"a":1,"a":1}`,
		"null_duplicate":         `{"a":null,"a":null}`,
		"empty_key_duplicate":    `{"":1,"":2}`,
		"nested_duplicate":       `{"x":{"a":1,"a":2}}`,
		"array_object_duplicate": `{"x":[{"a":1,"a":2}]}`,
		"escaped_duplicate":      `{"a":1,"\u0061":2}`,
		"unicode_duplicate":      `{"😀":1,"\ud83d\ude00":2}`,
		"null":                   `null`, "array": `[]`, "string": `"x"`, "number": `1`, "boolean": `true`,
		"empty": ``, "whitespace": " \n\t", "trailing_object": `{} {}`,
		"trailing_null": `{}null`, "trailing_junk": `{}x`,
		"trailing_comma": `{"a":1,}`, "leading_zero": `{"a":01}`,
		"nan": `{"a":NaN}`, "infinity": `{"a":Infinity}`, "bad_exponent": `{"a":1e}`,
		"unclosed_array": `{"a":[1}`, "invalid_escape": `{"a":"\x"}`,
		"lone_high_surrogate": `{"a":"\ud800"}`, "lone_low_surrogate": `{"a":"\udc00"}`,
		"high_then_scalar":   `{"a":"\ud800\u0041"}`,
		"high_then_high":     `{"a":"\ud800\ud800"}`,
		"surrogate_key":      `{"\ud800":1}`,
		"invalid_utf8_value": string([]byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}),
		"invalid_utf8_key":   string([]byte{'{', '"', 0xff, '"', ':', '1', '}'}),
		"literal_control":    "{\"x\":\"\x01\"}",
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			got, digest, err := Canonicalize(sample(payload))
			if !errors.Is(err, ErrInvalid) || digest != nil || !reflect.DeepEqual(got, Command{}) {
				t.Fatal("invalid input must return a zero command, no digest and ErrInvalid")
			}
		})
	}
}

func TestCanonicalizeNestingBound(t *testing.T) {
	for _, kind := range []string{"objects", "arrays", "mixed"} {
		for _, depth := range []int{31, 32, 33, 200} {
			t.Run(fmt.Sprintf("%s_%d", kind, depth), func(t *testing.T) {
				payload := `0`
				for i := 1; i < depth; i++ {
					if kind == "arrays" || kind == "mixed" && i%2 == 0 {
						payload = `[` + payload + `]`
					} else {
						payload = `{"x":` + payload + `}`
					}
				}
				payload = `{"root":` + payload + `}`
				_, _, err := Canonicalize(sample(payload))
				if (err == nil) != (depth <= 32) {
					t.Fatal("nesting limit must count the root object and every nested container")
				}
			})
		}
	}
}

func TestCanonicalizeSizeBoundAndExpansion(t *testing.T) {
	for _, size := range []int{65535, 65536, 65537} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			payload := `{"x":"` + strings.Repeat("a", size-8) + `"}`
			_, _, err := Canonicalize(sample(payload))
			if (err == nil) != (size <= 65536) {
				t.Fatal("raw payload size limit is not enforced")
			}
		})
	}
	t.Run("canonical_expansion", func(t *testing.T) {
		if _, _, err := Canonicalize(sample(`{"x":"` + strings.Repeat("<", 12000) + `"}`)); !errors.Is(err, ErrInvalid) {
			t.Fatal("expanded canonical payload must also fit the limit for replay")
		}
	})
}

func TestValidID(t *testing.T) {
	cases := map[string]bool{
		"11111111-1111-4111-8111-111111111111": true,
		"abcdefab-cdef-abcd-efab-cdefabcdefab": true,
		"00000000-0000-0000-0000-000000000001": true,
		"00000000-0000-0000-0000-000000000000": false,
		"ABCDEFAB-CDEF-ABCD-EFAB-CDEFABCDEFAB": false,
		"abcdefab-cdef-abcd-efab-cdefabcdefag": false,
		"":                                     false, "11111111111141118111111111111111": false,
		"11111111-1111-4111-8111-111111111111\n": false,
		" 11111111-1111-4111-8111-111111111111":  false,
	}
	for value, want := range cases {
		t.Run(fmt.Sprintf("id_%d_%v", len(value), want)+"_"+hex.EncodeToString([]byte(value)), func(t *testing.T) {
			if ValidID(value) != want {
				t.Fatal("unexpected identifier validity")
			}
		})
	}
}

func TestCanonicalizeEnvelopeValidation(t *testing.T) {
	changes := map[string]func(*Command){
		"id":                  func(c *Command) { c.ID = "invalid" },
		"node":                func(c *Command) { c.NodeID = "invalid" },
		"resource":            func(c *Command) { c.ResourceID = "invalid" },
		"generation_zero":     func(c *Command) { c.Generation = 0 },
		"generation_negative": func(c *Command) { c.Generation = -1 },
		"revision_zero":       func(c *Command) { c.Revision = 0 },
		"revision_negative":   func(c *Command) { c.Revision = -1 },
		"operation":           func(c *Command) { c.Operation = "restart" },
		"operation_case":      func(c *Command) { c.Operation = "ENSURE" },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			c := sample(`{}`)
			change(&c)
			if _, _, err := Canonicalize(c); !errors.Is(err, ErrInvalid) {
				t.Fatal("invalid envelope was accepted")
			}
		})
	}
	for _, op := range []string{"ensure", "remove"} {
		t.Run(op, func(t *testing.T) {
			c := sample(`{}`)
			c.Operation = op
			c.Generation, c.Revision = 1<<63-1, 1<<63-1
			if _, _, err := Canonicalize(c); err != nil {
				t.Fatal("valid operation/positive int64 rejected")
			}
		})
	}
}

func TestCanonicalizeEnvelopeDigestAndIdempotence(t *testing.T) {
	c := sample(`{"b":2,"a":"<tag>"}`)
	wantEnvelope := `{"id":"11111111-1111-4111-8111-111111111111","node_id":"22222222-2222-4222-8222-222222222222","resource_id":"33333333-3333-4333-8333-333333333333","generation":1,"revision":2,"operation":"ensure","payload":{"a":"\u003ctag\u003e","b":2}}`
	got, digest, err := Canonicalize(c)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(got)
	if err != nil || string(envelope) != wantEnvelope {
		t.Fatal("wire field names/order or escaping changed")
	}
	want := sha256.Sum256([]byte(wantEnvelope))
	if !bytes.Equal(digest, want[:]) {
		t.Fatal("digest is not SHA256 of the whole canonical envelope")
	}
	for i := 0; i < 5; i++ {
		next, nextDigest, err := Canonicalize(got)
		if err != nil || !bytes.Equal(next.Payload, got.Payload) || !bytes.Equal(digest, nextDigest) {
			t.Fatal("canonical replay must be byte-stable")
		}
		got = next
	}
}

func TestCanonicalizeEveryEnvelopeFieldAffectsDigest(t *testing.T) {
	base := sample(`{"x":1}`)
	_, original, err := Canonicalize(base)
	if err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(*Command){
		"id":         func(c *Command) { c.ID = c.NodeID },
		"node":       func(c *Command) { c.NodeID = c.ResourceID },
		"resource":   func(c *Command) { c.ResourceID = c.ID },
		"generation": func(c *Command) { c.Generation++ },
		"revision":   func(c *Command) { c.Revision++ },
		"operation":  func(c *Command) { c.Operation = "remove" },
		"payload":    func(c *Command) { c.Payload = json.RawMessage(`{"x":2}`) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			c := base
			change(&c)
			_, digest, err := Canonicalize(c)
			if err != nil || bytes.Equal(original, digest) {
				t.Fatal("immutable field is not bound to digest")
			}
		})
	}
}

func TestCanonicalizeNoAliasingAndNoSensitiveError(t *testing.T) {
	c := sample(`{"value":"fixture-not-a-secret"}`)
	original := bytes.Clone(c.Payload)
	a, ah, err := Canonicalize(c)
	if err != nil || !bytes.Equal(c.Payload, original) {
		t.Fatal("input changed")
	}
	b, bh, err := Canonicalize(c)
	if err != nil {
		t.Fatal(err)
	}
	a.Payload[0] = '!'
	ah[0] ^= 0xff
	if !bytes.Equal(c.Payload, original) || bytes.Equal(a.Payload, b.Payload) || bytes.Equal(ah, bh) {
		t.Fatal("results alias input or another result")
	}
	c.Payload[0] = '?'
	if b.Payload[0] != '{' {
		t.Fatal("result aliases input")
	}
	_, _, err = Canonicalize(sample(`{"fixture-sensitive-value":invalid}`))
	if err != ErrInvalid || err.Error() != "invalid command" {
		t.Fatal("parser details or payload leaked into error")
	}
}

func TestCanonicalizeEscapedBackslashesAreNotUnicodeEscapes(t *testing.T) {
	for name, payload := range map[string]string{
		"literal_high":         `{"x":"\\ud800"}`,
		"escaped_quote":        `{"x":"quote: \" then \\ud800"}`,
		"array_scalars":        `{"x":[null,true,false,"",-1.2e3]}`,
		"same_key_in_siblings": `{"x":{"same":1},"y":{"same":2}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Canonicalize(sample(payload)); err != nil {
				t.Fatal("valid escaped string or independent object was rejected")
			}
		})
	}
}

func TestCanonicalizeEmptyAndNullValuesRemainDistinct(t *testing.T) {
	want := `{"array":[],"boolean":false,"null":null,"number":0,"object":{},"string":""}`
	got, _, err := Canonicalize(sample(want))
	if err != nil || string(got.Payload) != want {
		t.Fatal("empty containers, null and scalar types must not collapse")
	}
}

func TestCommandStringOmitsSensitiveContent(t *testing.T) {
	c := sample(`{"password":"fixture-sensitive-value"}`)
	if strings.Contains(c.String(), "fixture-sensitive-value") || strings.Contains(c.String(), "password") {
		t.Fatal("command string exposed payload")
	}
	c.ID = "fixture-sensitive-id"
	if c.String() != "invalid command" {
		t.Fatal("invalid identifier was exposed")
	}
}

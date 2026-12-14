package secretbox

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func testKeyringJSON() string {
	k := testMaterial(1)
	return fmt.Sprintf(`{"format_version":1,"active_key_id":%q,"keys":[{"id":%q,"key_base64":%q}]}`, testKeyID, testKeyID, base64.StdEncoding.EncodeToString(k[:]))
}

func TestStrictKeyringParser(t *testing.T) {
	valid := testKeyringJSON()
	k := testMaterial(1)
	encoded := base64.StdEncoding.EncodeToString(k[:])
	zeroEncoded := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cases := map[string]string{
		"empty": "", "invalid": "{", "null": "null", "array": "[]", "oversize": strings.Repeat(" ", 4097),
		"unknown":              strings.Replace(valid, `"format_version":1`, `"extra":1,"format_version":1`, 1),
		"duplicate_format":     strings.Replace(valid, `"format_version":1`, `"format_version":1,"format_version":1`, 1),
		"escaped_duplicate":    strings.Replace(valid, `"format_version":1`, `"format_version":1,"format_\u0076ersion":1`, 1),
		"duplicate_active":     strings.Replace(valid, `"keys":`, `"active_key_id":"`+testKeyID+`","keys":`, 1),
		"duplicate_keys":       strings.Replace(valid, `"keys":`, `"keys":[],"keys":`, 1),
		"missing_format":       strings.Replace(valid, `"format_version":1,`, "", 1),
		"missing_active":       strings.Replace(valid, `"active_key_id":"`+testKeyID+`",`, "", 1),
		"missing_keys":         fmt.Sprintf(`{"format_version":1,"active_key_id":%q}`, testKeyID),
		"case_field":           strings.Replace(valid, "format_version", "Format_version", 1),
		"format_string":        strings.Replace(valid, `"format_version":1`, `"format_version":"1"`, 1),
		"format_float":         strings.Replace(valid, `"format_version":1`, `"format_version":1.0`, 1),
		"format_exponent":      strings.Replace(valid, `"format_version":1`, `"format_version":1e0`, 1),
		"format_wrong":         strings.Replace(valid, `"format_version":1`, `"format_version":2`, 1),
		"format_object":        strings.Replace(valid, `"format_version":1`, `"format_version":{}`, 1),
		"active_number":        strings.Replace(valid, `"active_key_id":"`+testKeyID+`"`, `"active_key_id":1`, 1),
		"active_missing":       strings.Replace(valid, `"active_key_id":"`+testKeyID+`"`, `"active_key_id":"`+oldKeyID+`"`, 1),
		"keys_null":            fmt.Sprintf(`{"format_version":1,"active_key_id":%q,"keys":null}`, testKeyID),
		"keys_empty":           fmt.Sprintf(`{"format_version":1,"active_key_id":%q,"keys":[]}`, testKeyID),
		"keys_object":          fmt.Sprintf(`{"format_version":1,"active_key_id":%q,"keys":{}}`, testKeyID),
		"key_null":             fmt.Sprintf(`{"format_version":1,"active_key_id":%q,"keys":[null]}`, testKeyID),
		"key_unknown":          strings.Replace(valid, `"key_base64":`, `"extra":false,"key_base64":`, 1),
		"key_duplicate_id":     strings.Replace(valid, `"key_base64":`, `"id":"`+testKeyID+`","key_base64":`, 1),
		"key_duplicate_base64": strings.Replace(valid, `"key_base64":`, `"key_base64":"`+encoded+`","key_base64":`, 1),
		"key_missing_id":       strings.Replace(valid, `"id":"`+testKeyID+`",`, "", 1),
		"key_missing_material": strings.Replace(valid, `,"key_base64":"`+encoded+`"`, "", 1),
		"key_id_bad":           strings.Replace(valid, `"id":"`+testKeyID+`"`, `"id":"bad"`, 1),
		"key_id_null":          strings.Replace(valid, `"id":"`+testKeyID+`"`, `"id":null`, 1),
		"base64_null":          strings.Replace(valid, `"key_base64":"`+encoded+`"`, `"key_base64":null`, 1),
		"base64_short":         strings.Replace(valid, encoded, "AA==", 1),
		"base64_bad":           strings.Replace(valid, encoded, strings.Repeat("!", 44), 1),
		"base64_33_bytes":      strings.Replace(valid, encoded, strings.Repeat("A", 44), 1),
		"base64_bad_padding":   strings.Replace(valid, encoded, encoded[:42]+"B=", 1),
		"base64_zero":          strings.Replace(valid, encoded, zeroEncoded, 1),
		"trailing_object":      valid + `{}`, "trailing_value": valid + ` true`, "trailing_garbage": valid + `xxx`,
		"duplicate_key_id":   strings.Replace(valid, `}]}`, `},{"id":"`+testKeyID+`","key_base64":"`+encoded+`"}]}`, 1),
		"duplicate_material": strings.Replace(valid, `}]}`, `},{"id":"`+oldKeyID+`","key_base64":"`+encoded+`"}]}`, 1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			b, err := parseKeyring([]byte(input))
			if b != nil || err != ErrKeyring {
				t.Fatal("malformed/private keyring accepted or error leaked")
			}
		})
	}
	t.Run("valid", func(t *testing.T) {
		b, err := parseKeyring([]byte(valid))
		if err != nil || b == nil {
			t.Fatal("valid parser failed")
		}
	})
	t.Run("reordered", func(t *testing.T) {
		input := fmt.Sprintf(`{"keys":[{"key_base64":%q,"id":%q}],"active_key_id":%q,"format_version":1}`, encoded, testKeyID, testKeyID)
		if _, err := parseKeyring([]byte(input)); err != nil {
			t.Fatal("valid field order rejected")
		}
	})
	t.Run("max_eight", func(t *testing.T) {
		var entries []string
		for i := 1; i <= 8; i++ {
			m := testMaterial(byte(i))
			entries = append(entries, fmt.Sprintf(`{"id":"%08d-1111-1111-1111-111111111111","key_base64":%q}`, i, base64.StdEncoding.EncodeToString(m[:])))
		}
		input := `{"format_version":1,"active_key_id":"00000001-1111-1111-1111-111111111111","keys":[` + strings.Join(entries, ",") + `]}`
		if _, err := parseKeyring([]byte(input)); err != nil {
			t.Fatal("eight valid keys rejected")
		}
		input = strings.Replace(input, `]}`, `,{"id":"99999999-1111-1111-1111-111111111111","key_base64":"`+encoded+`"}]}`, 1)
		if b, err := parseKeyring([]byte(input)); err != ErrKeyring || b != nil {
			t.Fatal("nine keys accepted")
		}
	})
}

func FuzzKeyringParser(f *testing.F) {
	f.Add([]byte(testKeyringJSON()))
	f.Add([]byte(`{"keys":[null]}`))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := parseKeyring(raw)
		if err != nil && err != ErrKeyring {
			t.Fatal("unsanitized parser error")
		}
		if err == nil {
			e, err := b.Seal(testBinding(), testMaterial(7))
			if err != nil {
				t.Fatal("accepted unusable keyring")
			}
			if _, err := b.Open(testBinding(), e); err != nil {
				t.Fatal("accepted keyring failed roundtrip")
			}
		}
	})
}

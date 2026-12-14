package wgpolicykernel

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

func uniqueDocument(raw []byte, depth int) error {
	if len(raw) == 0 || len(raw) > 64<<20 || !utf8.Valid(raw) {
		return ErrVerify
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if uniqueValue(d, 0, depth) != nil {
		return ErrVerify
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrVerify
	}
	return nil
}
func uniqueValue(d *json.Decoder, depth, limit int) error {
	if depth > limit {
		return ErrVerify
	}
	t, e := d.Token()
	if e != nil {
		return ErrVerify
	}
	delim, container := t.(json.Delim)
	if !container {
		return nil
	}
	switch delim {
	case '{':
		keys := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			name, ok := k.(string)
			if e != nil || !ok || keys[name] {
				return ErrVerify
			}
			keys[name] = true
			if uniqueValue(d, depth+1, limit) != nil {
				return ErrVerify
			}
		}
		end, e := d.Token()
		if e != nil || end != json.Delim('}') {
			return ErrVerify
		}
	case '[':
		for d.More() {
			if uniqueValue(d, depth+1, limit) != nil {
				return ErrVerify
			}
		}
		end, e := d.Token()
		if e != nil || end != json.Delim(']') {
			return ErrVerify
		}
	default:
		return ErrVerify
	}
	return nil
}

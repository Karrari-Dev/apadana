package command

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

const (
	MaxPayloadBytes = 65536

	MaxNesting        = 32
	MaxProtocolLogins = 1 << 16
)

var ErrInvalid = errors.New("invalid command")

type Command struct {
	ID         string          `json:"id"`
	NodeID     string          `json:"node_id"`
	ResourceID string          `json:"resource_id"`
	Generation int64           `json:"generation"`
	Revision   int64           `json:"revision"`
	Operation  string          `json:"operation"`
	Payload    json.RawMessage `json:"payload"`
}

func ValidID(value string) bool {
	if len(value) != 36 {
		return false
	}
	nonzero := false
	for i := 0; i < len(value); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if value[i] != '-' {
				return false
			}
			continue
		}
		c := value[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

func ValidLoginName(value string) bool {
	if len(value) < 3 || len(value) > 96 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func Canonicalize(c Command) (Command, []byte, error) {
	if !ValidID(c.ID) || !ValidID(c.NodeID) || !ValidID(c.ResourceID) ||
		c.Generation < 1 || c.Revision < 1 ||
		(c.Operation != "ensure" && c.Operation != "remove") ||
		len(c.Payload) > MaxPayloadBytes || !utf8.Valid(c.Payload) || !validUnicodeEscapes(c.Payload) {
		return Command{}, nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(c.Payload))
	d.UseNumber()
	value, err := readValue(d, 0)
	if err != nil {
		return Command{}, nil, ErrInvalid
	}
	object, ok := value.(map[string]any)
	if !ok {
		return Command{}, nil, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return Command{}, nil, ErrInvalid
	}
	canonical, err := json.Marshal(object)
	if err != nil || len(canonical) > MaxPayloadBytes {
		return Command{}, nil, ErrInvalid
	}
	c.Payload = canonical
	envelope, err := json.Marshal(c)
	if err != nil {
		return Command{}, nil, ErrInvalid
	}
	sum := sha256.Sum256(envelope)
	return c, sum[:], nil
}

func readValue(d *json.Decoder, depth int) (any, error) {
	token, err := d.Token()
	if err != nil {
		return nil, ErrInvalid
	}
	switch token := token.(type) {
	case json.Delim:
		if depth >= MaxNesting {
			return nil, ErrInvalid
		}
		switch token {
		case '{':
			object := make(map[string]any)
			for d.More() {
				token, err := d.Token()
				if err != nil {
					return nil, ErrInvalid
				}
				key, ok := token.(string)
				if !ok {
					return nil, ErrInvalid
				}
				if _, exists := object[key]; exists {
					return nil, ErrInvalid
				}
				value, err := readValue(d, depth+1)
				if err != nil {
					return nil, ErrInvalid
				}
				object[key] = value
			}
			if end, err := d.Token(); err != nil || end != json.Delim('}') {
				return nil, ErrInvalid
			}
			return object, nil
		case '[':
			array := make([]any, 0)
			for d.More() {
				value, err := readValue(d, depth+1)
				if err != nil {
					return nil, ErrInvalid
				}
				array = append(array, value)
			}
			if end, err := d.Token(); err != nil || end != json.Delim(']') {
				return nil, ErrInvalid
			}
			return array, nil
		default:
			return nil, ErrInvalid
		}
	case nil, bool, string, json.Number:
		return token, nil
	default:
		return nil, ErrInvalid
	}
}

func validUnicodeEscapes(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '"' {
			continue
		}
		i++
		for ; i < len(data) && data[i] != '"'; i++ {
			if data[i] != '\\' {
				continue
			}
			i++
			if i >= len(data) {
				return false
			}
			if data[i] != 'u' {
				continue
			}
			if i+4 >= len(data) {
				return false
			}
			code, ok := hexQuad(data[i+1 : i+5])
			if !ok {
				return false
			}
			i += 4
			if code >= 0xdc00 && code <= 0xdfff {
				return false
			}
			if code >= 0xd800 && code <= 0xdbff {
				if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
					return false
				}
				low, ok := hexQuad(data[i+3 : i+7])
				if !ok || low < 0xdc00 || low > 0xdfff {
					return false
				}
				i += 6
			}
		}
		if i >= len(data) {
			return false
		}
	}
	return true
}

func hexQuad(digits []byte) (uint16, bool) {
	var value uint16
	for _, c := range digits {
		value <<= 4
		switch {
		case c >= '0' && c <= '9':
			value |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			value |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			value |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return value, true
}

func (c Command) String() string {
	if !ValidID(c.ID) || !ValidID(c.NodeID) {
		return "invalid command"
	}
	return fmt.Sprintf("command %s/%s v%d.%d", c.NodeID, c.ID, c.Generation, c.Revision)
}

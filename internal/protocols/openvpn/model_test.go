package openvpn

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/command"
)

const certificateID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const passwordID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
const planted = "do-not-keep-this-secret"

func clientCommand(t *testing.T, payload map[string]any) command.Command {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal("fixture")
	}
	return command.Command{
		ID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333", Generation: 1, Revision: 2,
		Operation: "ensure", Payload: body,
	}
}

func pair() map[string]any {
	return map[string]any{
		"kind":            ClientKind,
		"certificate_ref": map[string]any{"id": certificateID, "version": int64(1)},
		"password_ref":    map[string]any{"id": passwordID, "version": int64(4)},
	}
}

func reject(t *testing.T, payload map[string]any) {
	t.Helper()
	got, err := DecodeClientCommand(clientCommand(t, payload))
	if !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(got, DecodedCommand{}) || strings.Contains(err.Error(), planted) {
		t.Fatal("partial client accepted")
	}
}

func TestDecodeClientRequiresCertificateAndPassword(t *testing.T) {
	got, err := DecodeClientCommand(clientCommand(t, pair()))
	if err != nil {
		t.Fatal("complete client rejected")
	}
	if got.Client.CertificateRef != (SecretRef{certificateID, 1}) || got.Client.PasswordRef != (SecretRef{passwordID, 4}) {
		t.Fatal("secret references changed")
	}
	wire, err := json.Marshal(got.Envelope)
	if err != nil || got.Digest != sha256.Sum256(wire) {
		t.Fatal("digest is not the canonical envelope")
	}
	again, err := DecodeClientCommand(got.Envelope)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatal("decode is not idempotent")
	}
	if fmt.Sprint(got) != redacted || fmt.Sprintf("%#v", got.Client) != redacted || strings.Contains(fmt.Sprint(got), certificateID) {
		t.Fatal("client formatting exposed a reference")
	}
	remove := clientCommand(t, pair())
	remove.Operation = "remove"
	if _, err = DecodeClientCommand(remove); err != nil {
		t.Fatal("removing a dual credential was rejected")
	}
}

func TestDecodeClientRejectsEitherFactorAlone(t *testing.T) {
	missingPassword := pair()
	delete(missingPassword, "password_ref")
	reject(t, missingPassword)
	missingCertificate := pair()
	delete(missingCertificate, "certificate_ref")
	reject(t, missingCertificate)
	same := pair()
	same["password_ref"] = map[string]any{"id": certificateID, "version": int64(2)}
	reject(t, same)
	inline := pair()
	inline["password"] = planted
	reject(t, inline)
	nullPassword := pair()
	nullPassword["password_ref"] = nil
	reject(t, nullPassword)
	badVersion := pair()
	badVersion["certificate_ref"] = map[string]any{"id": certificateID, "version": int64(0)}
	reject(t, badVersion)
}

package wgservice

import (
	"fmt"
	"strings"
	"testing"
)

func TestAnyConnectExportKeepsThePasswordOutOfTheFile(t *testing.T) {
	const secret = "abcdefghijabcdefghij"
	const resource = "11111111-1111-4111-8111-111111111111"
	file, server, err := anyConnectClient("192.0.2.10", "panel-user", []byte(secret))
	if err != nil || server != "192.0.2.10:41143" {
		t.Fatal(err)
	}
	if strings.Contains(file, secret) || !strings.Contains(file, "username panel-user\n") || !strings.Contains(file, "port 41143\n") {
		t.Fatal("client file")
	}
	result := AnyConnectExport{Username: "panel-user", Server: server, Password: secret, Config: file}
	if strings.Contains(fmt.Sprint(result), secret) || strings.Contains(fmt.Sprintf("%#v", result), secret) {
		t.Fatal("export formatting revealed the stored login")
	}
	if _, _, err = anyConnectClient("192.0.2.10:443", resource, []byte(secret)); err == nil {
		t.Fatal("a port inside the host was accepted")
	}
	if _, _, err = anyConnectClient("192.0.2.10", "bad name", []byte(secret)); err == nil {
		t.Fatal("a login outside the username grammar was accepted")
	}
	if _, _, err = anyConnectClient("192.0.2.10", resource, []byte("abc")); err == nil {
		t.Fatal("a short login was accepted")
	}
	file, _, err = anyConnectClient("192.0.2.10", "shayan1", []byte("user"))
	if err != nil || !strings.Contains(file, "username shayan1\n") || !strings.Contains(file, "password-file auth.txt\n") {
		t.Fatal("a short password inside the username line was rejected")
	}
	if _, _, err = anyConnectClient("192.0.2.10", "shayan1", []byte("4114")); err != nil {
		t.Fatal("a short password inside the port was rejected")
	}
}

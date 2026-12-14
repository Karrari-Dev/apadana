package httpapi

import (
	"net/http"
	"testing"
)

func TestAuthPGSetupAndSessionWithoutCommercialLicense(t *testing.T) {
	e := authDatabase(t, true)
	response, data := authCall(t, e, e.client, "POST", "/api/v1/auth/setup", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7", "token": seedSetupToken(t, e)}, nil)
	if response.StatusCode != http.StatusCreated || len(response.Cookies()) != 2 {
		t.Fatalf("initial admin remains commercially blocked: status=%d", response.StatusCode)
	}
	if authField(t, data["csrf_token"]) == "" {
		t.Fatal("authenticated setup omitted CSRF proof")
	}
	response, _ = authCall(t, e, e.client, "GET", "/api/v1/auth/me", nil, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatal("real identity session is unavailable without commercial state")
	}
}

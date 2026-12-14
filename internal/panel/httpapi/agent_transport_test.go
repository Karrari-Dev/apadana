package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManagedHTTPSReachesTheAgentRouteWithoutChangingPanelOrigin(t *testing.T) {
	remote := &remoteHandler{origin: "http://panel.example.test:8443"}
	for _, raw := range []string{"http://panel.example.test:8000", "https://panel.example.test:8000"} {
		w := httptest.NewRecorder()
		remote.ServeHTTP(w, httptest.NewRequest(http.MethodGet, raw+"/api/v1/agent/enroll", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: got %d; want 405", raw, w.Code)
		}
	}
	remote.origin = "https://panel.example.test:8443"
	w := httptest.NewRecorder()
	remote.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://panel.example.test:8000/api/v1/agent/enroll", nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("configured HTTPS accepted cleartext: %d", w.Code)
	}
}

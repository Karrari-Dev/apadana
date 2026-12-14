package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNodeJSONRequestsMustBeOneBoundedObject(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"name":"edge"}`, true},
		{`{"name":"edge"} {}`, false},
		{"null", false},
		{`{"name":"edge"}` + strings.Repeat(" ", 40), false},
	} {
		var body struct {
			Name string `json:"name"`
		}
		w := httptest.NewRecorder()
		if got := decode(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body)), &body, 20); got != tc.want {
			t.Errorf("decode=%t want=%t", got, tc.want)
		}
	}
}

func TestResellerMutationRejectsWrongFieldTypes(t *testing.T) {
	h := resellerHandler{}
	for _, raw := range []string{
		`{"allowed_node_ids":["edge"]}`,
		`{"max_users":"many"}`,
		`{"panel_path_prefix":8}`,
		`{"cap_allocation":"true"}`,
	} {
		w := httptest.NewRecorder()
		_, _, _, ok := h.readRecord(w, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(raw)), true)
		if ok || w.Code != http.StatusBadRequest {
			t.Errorf("wrong field type accepted: %s (%d)", raw, w.Code)
		}
	}
}

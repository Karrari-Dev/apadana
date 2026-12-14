package httpapi

import (
	"fmt"
	"testing"
)

func TestWGConnectionCapBoundaryForCreateAndEdit(t *testing.T) {
	for _, value := range []int{9, 10, 11} {
		for _, create := range []bool{false, true} {
			prefix := ""
			if create {
				prefix = `"username":"ConnectionFixture","node_ids":[1],`
			}
			input, err := wgHTTPParsePatch(t, fmt.Sprintf(`{%s"max_connections":%d}`, prefix, value))
			if value == 11 {
				if err == nil {
					t.Fatalf("above maximum accepted (create=%t)", create)
				}
				continue
			}
			if err != nil || input.Policy.MaxConnections.Value == nil || *input.Policy.MaxConnections.Value != int64(value) {
				t.Fatalf("valid limit %d rejected (create=%t): %v", value, create, err)
			}
			if create {
				out, err := wgCreateInput(input)
				if err != nil || out.Policy.MaxConnections == nil || *out.Policy.MaxConnections != int64(value) {
					t.Fatalf("create did not retain cap %d: %v", value, err)
				}
			}
		}
	}
}

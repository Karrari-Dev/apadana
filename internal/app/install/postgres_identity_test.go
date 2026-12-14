package install

import "testing"

func TestInstallPostgresIdentityIsExactAndNotAdopted(t *testing.T) {
	for _, c := range []struct {
		name, input string
		valid       bool
	}{{"valid", "Database system identifier:  123456789\n", true}, {"duplicate", "Database system identifier: 1\nDatabase system identifier: 1\n", false}, {"negative", "Database system identifier: -1\n", false}, {"leading-zero", "Database system identifier: 01\n", false}, {"missing", "pg_control version number: 1300\n", false}, {"overflow", "Database system identifier: 18446744073709551616\n", false}} {
		t.Run(c.name, func(t *testing.T) {
			_, e := controlSystemID([]byte(c.input))
			if (e == nil) != c.valid {
				t.Fatal("cluster identity validation mismatch")
			}
		})
	}
}

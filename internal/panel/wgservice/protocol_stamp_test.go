package wgservice

import (
	"strings"
	"testing"
)

func TestProtocolStampMirrorsLoginQueries(t *testing.T) {
	for _, part := range []string{
		"NOT u.deleted AND u.active",
		"EXISTS (SELECT 1 FROM user_assignments g JOIN user_locations l ON l.node_id=g.node_id AND l.is_main WHERE g.resource_id=u.resource_id AND g.desired)",
		"u.policy->>'openvpn_enabled' = 'true'",
		"u.policy->>'anyconnect_enabled' = 'true'",
		"u.policy->>'l2tp_enabled' = 'true'",
		"o.node_id=$1", "c.node_id=$1", "t.node_id=$1",
		"FROM openvpn_servers WHERE node_id=$1",
		"FROM wireguard_interfaces WHERE node_id=$1",
	} {
		if !strings.Contains(protocolStampSQL, part) {
			t.Errorf("stamp lacks %q", part)
		}
	}
	for name, sql := range map[string]string{"openvpn": openVPNLoginSQL, "ocserv": ocservLoginSQL, "l2tp": l2tpLoginSQL} {
		where := sql[strings.Index(sql, "WHERE"):strings.Index(sql, "ORDER BY")]
		for _, cond := range strings.Split(where[len("WHERE "):], " AND ") {
			cond = strings.TrimSpace(cond)
			if strings.HasPrefix(cond, "a.node_id") || strings.HasPrefix(cond, "l.is_main") || strings.HasPrefix(cond, "g.desired") || strings.HasPrefix(cond, "l.node_id") {
				continue
			}
			if !strings.Contains(protocolStampSQL, cond) {
				t.Errorf("%s login condition %q not in stamp", name, cond)
			}
		}
	}
	for _, column := range []string{"o.credential_revision", "o.certificate_version", "encode(o.certificate_nonce", "encode(o.password_nonce", "o.password_version", "c.credential_revision", "encode(c.password_nonce", "c.issued_at", "t.credential_revision", "encode(t.password_nonce", "t.issued_at", "u.username", "encode(nonce"} {
		if !strings.Contains(protocolStampSQL, column) {
			t.Errorf("stamp lacks column %s", column)
		}
	}
}

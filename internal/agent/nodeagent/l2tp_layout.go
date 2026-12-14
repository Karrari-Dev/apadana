package nodeagent

import (
	"bytes"

	"apadana.local/apadana/internal/protocols/l2tp"
)

var (
	nodeL2TPDir  = "/var/lib/apadana/node/l2tp"
	nodeChapCopy = "/var/lib/apadana/node/l2tp/chap-secrets"
	nodeChapPath = "/etc/ppp/chap-secrets"
)

const (
	nodeIPsecConfPath = "/var/lib/apadana/node/l2tp/ipsec.conf"
	nodeIPsecSecrets  = "/var/lib/apadana/node/l2tp/ipsec.secrets"
	nodeIPsecPSK      = "/var/lib/apadana/node/l2tp/ipsec.secret"
	nodeStrokePath    = "/etc/strongswan.d/charon/zz-apadana-node.conf"
	nodeAppArmorPath  = "/etc/apparmor.d/local/usr.lib.ipsec.charon"
	nodeChapBegin     = "# APADANA-L2TP-BEGIN\n"
	nodeChapEnd       = "# APADANA-L2TP-END\n"
)

func nodeIPsecConfig() []byte { return l2tp.IPsecConfig() }

func nodeStroke() []byte {
	return []byte("stroke {\n\tsecrets_file = /var/lib/apadana/node/l2tp/ipsec.secrets\n}\n")
}

func nodeAppArmorAllow() []byte {
	return []byte("/var/lib/apadana/node/l2tp/ipsec.secrets r,\n")
}

func strokeNeedsWrite(current []byte) bool {
	return !bytes.Equal(current, nodeStroke())
}

func appArmorNeedsLine(current []byte) bool {
	return !bytes.Contains(current, bytes.TrimRight(nodeAppArmorAllow(), "\n"))
}

func mergeNodeChap(existing, block []byte) ([]byte, error) {
	outside, err := nodeChapOutside(existing)
	if err != nil {
		return nil, err
	}
	inner := bytes.TrimRight(block, "\n")
	var body []byte
	if len(bytes.TrimSpace(inner)) > 0 {
		body = append(append([]byte{}, inner...), '\n')
	}
	out := append([]byte{}, outside...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, nodeChapBegin...)
	out = append(out, body...)
	out = append(out, nodeChapEnd...)
	return out, nil
}

func nodeChapOutside(existing []byte) ([]byte, error) {
	if len(existing) == 0 {
		return nil, nil
	}
	beginCount := bytes.Count(existing, []byte(nodeChapBegin))
	endCount := bytes.Count(existing, []byte(nodeChapEnd))
	if beginCount == 0 && endCount == 0 {
		return append([]byte(nil), existing...), nil
	}
	if beginCount != 1 || endCount != 1 {
		return nil, errString("node command failed")
	}
	begin := bytes.Index(existing, []byte(nodeChapBegin))
	end := bytes.Index(existing, []byte(nodeChapEnd))
	if begin < 0 || end < begin {
		return nil, errString("node command failed")
	}
	out := make([]byte, 0, len(existing))
	out = append(out, existing[:begin]...)
	out = append(out, existing[end+len(nodeChapEnd):]...)
	return out, nil
}

func chapWithoutNodeBlock(existing []byte) ([]byte, bool, error) {
	if !bytes.Contains(existing, []byte(nodeChapBegin)) && !bytes.Contains(existing, []byte(nodeChapEnd)) {
		return existing, false, nil
	}
	outside, err := nodeChapOutside(existing)
	if err != nil {
		return nil, false, err
	}
	if len(bytes.TrimSpace(outside)) == 0 {
		return nil, true, nil
	}
	return outside, false, nil
}

func stripMarkedLine(body, line []byte) []byte {
	needle := bytes.TrimRight(line, "\n")
	var out []byte
	for _, row := range bytes.Split(body, []byte("\n")) {
		if bytes.Equal(bytes.TrimSpace(row), needle) {
			continue
		}
		if len(row) == 0 {
			continue
		}
		out = append(out, row...)
		out = append(out, '\n')
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil
	}
	return out
}

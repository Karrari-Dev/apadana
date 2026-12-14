package install

import (
	"bytes"
	"strconv"
	"strings"
)

type accountEntry struct {
	name                          string
	id, group                     uint32
	comment, home, shell, members string
}

func ownedAccountComment(nodeID string) string { return "APADANA-" + nodeID }

func parseAccounts(raw []byte, groups bool) (map[string]accountEntry, error) {
	if len(raw) > 1<<20 || bytes.IndexByte(raw, 0) >= 0 {
		return nil, ErrDependency
	}
	out := map[string]accountEntry{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			continue
		}
		p := strings.Split(line, ":")
		n := 7
		if groups {
			n = 4
		}
		if len(p) != n || p[0] == "" {
			return nil, ErrDependency
		}
		if _, ok := out[p[0]]; ok {
			return nil, ErrConflict
		}
		id, e := strconv.ParseUint(p[2], 10, 32)
		if e != nil || strconv.FormatUint(id, 10) != p[2] || id == uint64(^uint32(0)) {
			return nil, ErrDependency
		}
		v := accountEntry{name: p[0], id: uint32(id)}
		if groups {
			v.members = p[3]
		} else {
			gid, e := strconv.ParseUint(p[3], 10, 32)
			if e != nil || strconv.FormatUint(gid, 10) != p[3] || gid == uint64(^uint32(0)) {
				return nil, ErrDependency
			}
			v.group = uint32(gid)
			v.comment = p[4]
			v.home = p[5]
			v.shell = p[6]
		}
		out[p[0]] = v
	}
	return out, nil
}
func freeIdentity(p, g map[string]accountEntry) (uint32, uint32, error) {
	if _, ok := p["apadana"]; ok {
		return 0, 0, ErrConflict
	}
	if _, ok := g["apadana"]; ok {
		return 0, 0, ErrConflict
	}
	used := map[uint32]bool{}
	for _, v := range p {
		used[v.id] = true
		used[v.group] = true
	}
	for _, v := range g {
		used[v.id] = true
	}
	for id := uint32(999); id >= 100; id-- {
		if !used[id] {
			return id, id, nil
		}
	}
	return 0, 0, ErrConflict
}

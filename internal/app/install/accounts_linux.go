//go:build linux

package install

import (
	"context"
	"io"
	"os"
	"strconv"
)

func accountInventory() (map[string]accountEntry, map[string]accountEntry, error) {
	read := func(path string, groups bool) (map[string]accountEntry, error) {
		f, e := os.Open(path)
		if e != nil {
			return nil, ErrDependency
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		if e != nil {
			return nil, ErrDependency
		}
		return parseAccounts(b, groups)
	}
	p, e := read("/etc/passwd", false)
	if e != nil {
		return nil, nil, e
	}
	g, e := read("/etc/group", true)
	return p, g, e
}
func chooseAccounts() (uint32, uint32, error) {
	p, g, e := accountInventory()
	if e != nil {
		return 0, 0, e
	}
	return freeIdentity(p, g)
}
func ensureAccounts(ctx context.Context, o ownership) error {
	if e := checkContext(ctx); e != nil {
		return e
	}
	p, g, e := accountInventory()
	if e != nil {
		return e
	}
	if v, ok := g["apadana"]; ok {
		if v.id != o.APIGID || v.members != "" {
			return ErrConflict
		}
	} else {
		for _, v := range g {
			if v.id == o.APIGID {
				return ErrConflict
			}
		}
		if e = runDiscard(ctx, toolGroupadd, "--system", "--gid", strconv.FormatUint(uint64(o.APIGID), 10), "apadana"); e != nil {
			return e
		}
	}
	if v, ok := p["apadana"]; ok {
		if v.id != o.APIUID || v.group != o.APIGID || v.comment != ownedAccountComment(o.NodeID) || v.home != "/nonexistent" || v.shell != "/usr/sbin/nologin" {
			return ErrConflict
		}
	} else {
		for _, v := range p {
			if v.id == o.APIUID {
				return ErrConflict
			}
		}
		if e = runDiscard(ctx, toolUseradd, "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--uid", strconv.FormatUint(uint64(o.APIUID), 10), "--gid", strconv.FormatUint(uint64(o.APIGID), 10), "--comment", ownedAccountComment(o.NodeID), "apadana"); e != nil {
			return e
		}
	}
	p, g, e = accountInventory()
	if e != nil {
		return e
	}
	u, uok := p["apadana"]
	v, vok := g["apadana"]
	if !uok || !vok || u.id != o.APIUID || u.group != o.APIGID || v.id != o.APIGID || v.members != "" || u.comment != ownedAccountComment(o.NodeID) || u.home != "/nonexistent" || u.shell != "/usr/sbin/nologin" {
		return ErrDrift
	}
	return nil
}

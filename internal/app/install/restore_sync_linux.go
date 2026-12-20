//go:build linux

package install

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/protocols/wireguard"
	"golang.org/x/sys/unix"
)

func isOwnedDummyInterface(name string) bool {
	return strings.HasPrefix(name, "apdi")
}

func isOwnedNFTTable(family, name string) bool {
	if family == "ip" && (strings.HasPrefix(name, "apdn_") || strings.HasPrefix(name, "apadana_wg_")) {
		return true
	}
	if family == "inet" && strings.HasPrefix(name, "apd_") {
		return true
	}
	return false
}

func deleteOwnedNATables() {
	raw, err := exec.Command("/usr/sbin/nft", "-j", "list", "tables").Output()
	if err != nil {
		return
	}
	var doc struct {
		NFTables []struct {
			Table *struct {
				Family string `json:"family"`
				Name   string `json:"name"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return
	}
	for _, entry := range doc.NFTables {
		if entry.Table != nil && isOwnedNFTTable(entry.Table.Family, entry.Table.Name) {
			_ = exec.Command("/usr/sbin/nft", "delete", "table", entry.Table.Family, entry.Table.Name).Run()
		}
	}
}

func ResetRestoredNetworkArtifacts() {
	resetRestoredNetworkArtifacts("", "")
}

func resetRestoredNetworkArtifacts(oldIface, newIface string) {
	_ = os.Remove(stateDirectory + "/network-state.json")
	_ = os.Remove(stateDirectory + "/runtime-directories.json")
	_ = exec.Command("/usr/sbin/ip", "link", "del", interfaceNameOwned).Run()
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if isOwnedDummyInterface(iface.Name) {
				_ = exec.Command("/usr/sbin/ip", "link", "del", iface.Name).Run()
			}
		}
	}
	deleteOwnedNATables()
	policyRoot := filepath.Join(dataDirectory, "policy")
	if entries, err := os.ReadDir(policyRoot); err == nil {
		for _, e := range entries {
			sub := filepath.Join(policyRoot, e.Name())
			if !e.IsDir() {
				_ = os.Remove(sub)
				continue
			}
			if newIface != "" && e.Name() != newIface {
				_ = os.RemoveAll(sub)
				continue
			}
			if inner, iErr := os.ReadDir(sub); iErr == nil {
				for _, f := range inner {
					_ = os.RemoveAll(filepath.Join(sub, f.Name()))
				}
			}
		}
	}
	for _, f := range []string{"journal.sqlite", "journal.sqlite-wal", "journal.sqlite-shm"} {
		_ = os.Remove(filepath.Join(dataDirectory, "local-node", f))
	}
}

func lookupUserIDs(name string) (uint32, uint32, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, false
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 {
		return 0, 0, false
	}
	return uint32(uid), uint32(gid), true
}

func remapOwnershipIDs(own *ownership, oldUID, oldGID, newUID, newGID uint32) bool {
	if newUID == 0 || newGID == 0 || (oldUID == newUID && oldGID == newGID) {
		return false
	}
	for i := range own.Files {
		if own.Files[i].UID == oldUID && own.Files[i].GID == oldGID {
			own.Files[i].UID = newUID
			own.Files[i].GID = newGID
		}
	}
	for i := range own.Directories {
		if own.Directories[i].UID == oldUID && own.Directories[i].GID == oldGID {
			own.Directories[i].UID = newUID
			own.Directories[i].GID = newGID
		}
	}
	return true
}

func SyncRestoredOwnership(uid, gid int, paths []string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	s, err := readInstallState()
	if err != nil {
		return nil
	}
	defer s.clear()
	dirty := false
	oldIface := s.own.InterfaceID
	newIface := s.own.InterfaceID
	if netRaw, readErr := privateInput(configDirectory+"/network.json", 8192); readErr == nil {
		var n networkDisk
		decErr := decodeStrict(netRaw, 8192, &n)
		clear(netRaw)
		if decErr == nil && n.Schema == 1 && uuid(n.NodeID) && uuid(n.InterfaceID) && uuid(n.NamespaceID) && n.PublicKey != "" {
			newIface = n.InterfaceID
			if n.NodeID != s.own.NodeID || n.InterfaceID != s.own.InterfaceID || n.NamespaceID != s.own.NamespaceID || n.PublicKey != s.own.WGPublicKey {
				if keyRaw, keyErr := privateInput(configDirectory+"/wireguard-server.key", 256); keyErr == nil {
					decoded, b64Err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(keyRaw)))
					clear(keyRaw)
					if b64Err == nil && len(decoded) == 32 {
						var priv [32]byte
						copy(priv[:], decoded)
						clear(decoded)
						pub, pubErr := wireguard.PublicFromPrivate(priv)
						if pubErr == nil && base64.StdEncoding.EncodeToString(pub[:]) == n.PublicKey {
							s.material.NodeID = n.NodeID
							s.material.InterfaceID = n.InterfaceID
							s.material.NamespaceID = n.NamespaceID
							s.material.WGPrivate = priv
							s.material.WGPublic = pub
							if validMaterial(s.material) {
								if matBytes, mErr := json.Marshal(s.material); mErr == nil {
									matPath := stateDirectory + "/material.json"
									_, oldID, hErr := hashRegular(matPath, 0, 0, 0600, 8192)
									if hErr == nil {
										if _, wErr := atomicFile(matPath, matBytes, 0600, 0, 0, &oldID); wErr == nil {
											sum := sha256.Sum256(matBytes)
											matSum := hexBytes(sum[:])
											for i := range s.own.Files {
												if s.own.Files[i].Path == matPath {
													s.own.Files[i].SHA256 = matSum
												}
											}
											s.own.NodeID = n.NodeID
											s.own.InterfaceID = n.InterfaceID
											s.own.NamespaceID = n.NamespaceID
											s.own.WGPublicKey = n.PublicKey
											dirty = true
										}
									}
									clear(matBytes)
								}
							}
						}
						clear(priv[:])
					}
				}
			}
		}
	}
	resetRestoredNetworkArtifacts(oldIface, newIface)
	if uid > 0 && gid > 0 && remapOwnershipIDs(&s.own, s.own.APIUID, s.own.APIGID, uint32(uid), uint32(gid)) {
		s.own.APIUID = uint32(uid)
		s.own.APIGID = uint32(gid)
		dirty = true
	}
	if pgUID, pgGID, ok := lookupUserIDs("postgres"); ok && remapOwnershipIDs(&s.own, s.own.PostgresUID, s.own.PostgresGID, pgUID, pgGID) {
		s.own.PostgresUID = pgUID
		s.own.PostgresGID = pgGID
		dirty = true
	}
	for i := range s.own.Directories {
		d := &s.own.Directories[i]
		if _, statErr := os.Lstat(d.Path); os.IsNotExist(statErr) {
			if mkErr := os.MkdirAll(d.Path, os.FileMode(d.Mode)&0o7777); mkErr != nil {
				return mkErr
			}
		}
		_ = os.Chown(d.Path, int(d.UID), int(d.GID))
		_ = os.Chmod(d.Path, os.FileMode(d.Mode)&0o7777)
		var st unix.Stat_t
		if unix.Lstat(d.Path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR {
			if d.Device != uint64(st.Dev) || d.Inode != st.Ino {
				d.Device = uint64(st.Dev)
				d.Inode = st.Ino
				dirty = true
			}
		}
	}
	want := map[string]bool{
		configDirectory + "/postgresql.conf":          true,
		configDirectory + "/postgresql-pg_hba.conf":   true,
		configDirectory + "/postgresql-pg_ident.conf": true,
		configDirectory + "/wireguard-server.key":     true,
		configDirectory + "/network.json":             true,
	}
	for _, p := range paths {
		want[p] = true
	}
	for i := range s.own.Files {
		if !want[s.own.Files[i].Path] {
			continue
		}
		if _, statErr := os.Lstat(s.own.Files[i].Path); os.IsNotExist(statErr) {
			continue
		}
		_ = os.Chown(s.own.Files[i].Path, int(s.own.Files[i].UID), int(s.own.Files[i].GID))
		_ = os.Chmod(s.own.Files[i].Path, os.FileMode(s.own.Files[i].Mode)&0o7777)
		hash, _, e := hashRegular(s.own.Files[i].Path, s.own.Files[i].UID, s.own.Files[i].GID, s.own.Files[i].Mode, 64<<20)
		if e != nil {
			return e
		}
		sum := hexBytes(hash[:])
		if s.own.Files[i].SHA256 != sum {
			s.own.Files[i].SHA256 = sum
			dirty = true
		}
	}
	if !dirty {
		return nil
	}
	if len(s.own.ReleaseRefreshes) > 0 || len(s.own.UnitPublications) > 0 {
		s.own.ReleaseRefreshes = nil
		s.own.UnitPublications = nil
	}
	return s.save()
}

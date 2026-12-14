package install

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

const maxUnitPublications = 1000

type unitPublication struct {
	Version              int       `json:"version"`
	Path                 string    `json:"path"`
	Before               ownedFile `json:"before"`
	After                ownedFile `json:"after"`
	PriorInvariantSHA256 string    `json:"prior_invariant_sha256,omitempty"`
}

func (unitPublication) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.UnitPublication[redacted]")
}

type UnitPublicationResult struct {
	ReceiptRevision int64
	Published       []string
	Replay          bool
}

func (UnitPublicationResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.UnitPublicationResult[redacted]")
}

const unitDirectory = "/etc/systemd/system/"

func renderedUnitPaths(major int) ([]string, map[string]string, bool) {
	units := renderUnits(major)
	if units == nil {
		return nil, nil, false
	}
	paths := make([]string, 0, len(units))
	bodies := make(map[string]string, len(units))
	for name, body := range units {
		path := unitDirectory + name
		paths = append(paths, path)
		bodies[path] = body
	}
	sort.Strings(paths)
	return paths, bodies, true
}

func publishableUnitPath(path string) bool {
	if !strings.HasPrefix(path, unitDirectory) {
		return false
	}
	_, ok := renderUnits()[strings.TrimPrefix(path, unitDirectory)]
	return ok
}

func validUnitFile(f ownedFile, path string) bool {
	return f.Path == path && f.Mode == 0644 && f.UID == 0 && f.GID == 0 && hexLower(f.SHA256, 64)
}

func validUnitPublications(o ownership) bool {
	n := len(o.UnitPublications)
	if n < 1 || n > maxUnitPublications || len(o.ReleaseRefreshes) == 0 {
		return false
	}
	latest := map[string]ownedFile{}
	for _, p := range o.UnitPublications {
		if p.Version != 1 || !publishableUnitPath(p.Path) || !validUnitFile(p.Before, p.Path) || !validUnitFile(p.After, p.Path) || p.Before.SHA256 == p.After.SHA256 || !hexLower(p.PriorInvariantSHA256, 64) {
			return false
		}
		if prev, ok := latest[p.Path]; ok && p.Before != prev {
			return false
		}
		latest[p.Path] = p.After
	}
	for path, after := range latest {
		file, ok := upgradeOwned(o, path)
		if !ok || file != after {
			return false
		}
	}
	for i, p := range o.UnitPublications {
		prior, ok := unitPublicationPriorAt(o, i)
		if !ok || prior != p.PriorInvariantSHA256 {
			return false
		}
	}
	return true
}

func unitFilesBefore(o ownership, index int) ([]ownedFile, bool) {
	files := append([]ownedFile(nil), o.Files...)
	for j := len(o.UnitPublications) - 1; j >= index; j-- {
		before := o.UnitPublications[j].Before
		found := false
		for i := range files {
			if files[i].Path == before.Path {
				files[i] = before
				found = true
			}
		}
		if !found {
			return nil, false
		}
	}
	return files, true
}

func unitPublicationPriorAt(o ownership, index int) (string, bool) {
	if index < 0 || index >= len(o.UnitPublications) {
		return "", false
	}
	files, ok := unitFilesBefore(o, index)
	if !ok {
		return "", false
	}
	clone := o
	clone.UnitPublications = append([]unitPublication(nil), o.UnitPublications[:index]...)
	clone.Files = files
	return releaseRefreshInvariant(clone), true
}

func unitPublicationBase(o ownership) ownership {
	if len(o.UnitPublications) == 0 {
		return o
	}
	files, ok := unitFilesBefore(o, 0)
	if !ok {
		return o
	}
	o.Files = files
	o.UnitPublications = nil
	return o
}

func publishUnit(o ownership, path string, next []byte) (ownership, error) {
	if !validOwnership(o) || !publishableUnitPath(path) || len(next) == 0 || len(o.ReleaseRefreshes) == 0 || len(o.UnitPublications) >= maxUnitPublications || o.Revision >= 1<<62 {
		return ownership{}, ErrInvalid
	}
	for _, refresh := range o.ReleaseRefreshes {
		if refresh.State != "complete" {
			return ownership{}, ErrConflict
		}
	}
	file, ok := upgradeOwned(o, path)
	if !ok || !validUnitFile(file, path) {
		return ownership{}, ErrDrift
	}
	sum := hexBytesHash(next)
	if file.SHA256 == sum {
		return o, nil
	}
	prior := releaseRefreshInvariant(o)
	for _, refresh := range o.ReleaseRefreshes {
		if refresh.InvariantSHA256 != prior {
			return ownership{}, ErrDrift
		}
	}
	after := file
	after.SHA256 = sum
	out := o
	out.Revision++
	out.Files = append([]ownedFile(nil), o.Files...)
	for i := range out.Files {
		if out.Files[i].Path == path {
			out.Files[i] = after
		}
	}
	out.UnitPublications = append(append([]unitPublication(nil), o.UnitPublications...), unitPublication{Version: 1, Path: path, Before: file, After: after, PriorInvariantSHA256: prior})
	out.ReleaseRefreshes = append([]releaseRefresh(nil), o.ReleaseRefreshes...)
	invariant := releaseRefreshInvariant(out)
	for i := range out.ReleaseRefreshes {
		out.ReleaseRefreshes[i].InvariantSHA256 = invariant
	}
	if !validOwnership(out) {
		return ownership{}, ErrDrift
	}
	return out, nil
}

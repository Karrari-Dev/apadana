package install

import (
	"fmt"
	"io"
	"math"
)

const maxReleaseRefreshes = 1000

type ReleaseRefreshRequest struct {
	OperationID             string `json:"operation_id"`
	ExpectedReceiptRevision int64  `json:"expected_receipt_revision"`
	ExpectedCurrentSHA256   string `json:"expected_current_sha256"`
	ReleaseProofFile        string `json:"release_proof_file"`
}
type ReleaseRefreshResult struct {
	ReceiptRevision int64
	Replay          bool
}

func (ReleaseRefreshRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.ReleaseRefreshRequest[redacted]")
}
func (ReleaseRefreshResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.ReleaseRefreshResult[redacted]")
}

type releaseRefresh struct {
	Version               int                   `json:"version"`
	Request               ReleaseRefreshRequest `json:"request"`
	OriginalReceiptSHA256 string                `json:"original_receipt_sha256"`
	InvariantSHA256       string                `json:"invariant_sha256"`
	OriginalRelease       releaseInput          `json:"original_release"`
	ReplacementRelease    releaseInput          `json:"replacement_release"`
	Before                ownedFile             `json:"before"`
	State                 string                `json:"state"`
}

func (releaseRefresh) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.ReleaseRefresh[redacted]")
}
func (r releaseRefresh) after() ownedFile {
	f := r.Before
	f.SHA256 = r.ReplacementRelease.SHA256
	return f
}

func validateReleaseRefreshRequest(r ReleaseRefreshRequest) error {
	if !uuid(r.OperationID) || r.ExpectedReceiptRevision < 1 || r.ExpectedReceiptRevision > math.MaxInt64-2 || !hexLower(r.ExpectedCurrentSHA256, 64) || !validPath(r.ReleaseProofFile) || len(r.ReleaseProofFile) > 512 {
		return ErrInvalid
	}
	return nil
}
func parseReleaseRefreshRequest(raw []byte) (ReleaseRefreshRequest, error) {
	var r ReleaseRefreshRequest
	if !requiredObject(raw, "operation_id", "expected_receipt_revision", "expected_current_sha256", "release_proof_file") || decodeStrict(raw, 8192, &r) != nil || validateReleaseRefreshRequest(r) != nil {
		return ReleaseRefreshRequest{}, ErrInvalid
	}
	return r, nil
}
func LoadReleaseRefreshRequest(path string) (ReleaseRefreshRequest, error) {
	raw, err := privateInput(path, 8192)
	defer clear(raw)
	if err != nil {
		return ReleaseRefreshRequest{}, err
	}
	return parseReleaseRefreshRequest(raw)
}

func releaseRefreshInvariant(o ownership) string {
	o.Revision = 0
	o.Release = releaseInput{}
	o.ReleaseRefreshes = nil
	o.Files = append([]ownedFile(nil), o.Files...)
	for i := range o.Files {
		if o.Files[i].Path == productBinary {
			o.Files[i].SHA256 = ""
		}
	}
	return upgradeHash(o)
}

func releaseRefreshBase(o ownership) (ownership, bool) {
	if len(o.UnitPublications) > 0 && !validUnitPublications(o) {
		return ownership{}, false
	}
	if len(o.ReleaseRefreshes) == 0 {
		return unitPublicationBase(o), true
	}
	if len(o.ReleaseRefreshes) > maxReleaseRefreshes {
		return ownership{}, false
	}
	invariant := releaseRefreshInvariant(o)
	seen := map[string]bool{o.OperationID: true}
	releases := historicalReleaseHashes(ownership{Release: o.ReleaseRefreshes[0].OriginalRelease})
	publicationGaps := 0
	for i, r := range o.ReleaseRefreshes {
		if r.Version != 1 || validateReleaseRefreshRequest(r.Request) != nil || seen[r.Request.OperationID] || !hexLower(r.OriginalReceiptSHA256, 64) || r.InvariantSHA256 != invariant || r.Before.Path != productBinary || r.Before.Mode != 0755 || r.Before.UID != 0 || r.Before.GID != 0 || r.Before.SHA256 != r.OriginalRelease.SHA256 || r.Request.ExpectedCurrentSHA256 != r.Before.SHA256 || r.OriginalRelease.SHA256 == r.ReplacementRelease.SHA256 || (r.State != "planned" && r.State != "complete") || (i < len(o.ReleaseRefreshes)-1 && r.State != "complete") {
			return ownership{}, false
		}
		seen[r.Request.OperationID] = true
		if releases[r.ReplacementRelease.SHA256] {
			return ownership{}, false
		}
		releases[r.ReplacementRelease.SHA256] = true
		if _, err := parseRecordedRelease(mustJSON(r.OriginalRelease)); err != nil {
			return ownership{}, false
		}
		if _, err := parseRecordedRelease(mustJSON(r.ReplacementRelease)); err != nil {
			return ownership{}, false
		}
		if i > 0 {
			p := o.ReleaseRefreshes[i-1]
			gap := r.Request.ExpectedReceiptRevision - p.Request.ExpectedReceiptRevision
			if gap < 2 || int64(len(o.UnitPublications)-publicationGaps) < gap-2 || r.OriginalRelease != p.ReplacementRelease || r.Before != p.after() {
				return ownership{}, false
			}
			publicationGaps += int(gap - 2)
		}
	}
	if publicationGaps > len(o.UnitPublications) {
		return ownership{}, false
	}
	last := o.ReleaseRefreshes[len(o.ReleaseRefreshes)-1]
	wantRelease, wantFile, wantRevision := last.OriginalRelease, last.Before, last.Request.ExpectedReceiptRevision+1
	if last.State == "complete" {
		wantRelease, wantFile, wantRevision = last.ReplacementRelease, last.after(), wantRevision+1
	}
	bump := int64(len(o.UnitPublications) - publicationGaps)
	if bump != 0 {
		if wantRevision > math.MaxInt64-bump {
			return ownership{}, false
		}
		wantRevision += bump
	}
	file, found := upgradeOwned(o, productBinary)
	if !found || file != wantFile || o.Release != wantRelease || o.Revision != wantRevision {
		return ownership{}, false
	}
	first := o.ReleaseRefreshes[0]
	base := o
	base.Release = first.OriginalRelease
	base.Revision = first.Request.ExpectedReceiptRevision
	base.ReleaseRefreshes = nil
	base.Files = append([]ownedFile(nil), o.Files...)
	for i := range base.Files {
		if base.Files[i].Path == productBinary {
			base.Files[i] = first.Before
		}
	}
	return unitPublicationBase(base), true
}

func historicalReleaseHashes(o ownership) map[string]bool {
	out := map[string]bool{o.Release.SHA256: true}
	for _, r := range o.ReleaseRefreshes {
		out[r.OriginalRelease.SHA256] = true
		out[r.ReplacementRelease.SHA256] = true
	}
	return out
}

func beginReleaseRefresh(o ownership, r ReleaseRefreshRequest, release releaseInput, receiptSHA string) (ownership, error) {
	if validateReleaseRefreshRequest(r) != nil || !validOwnership(o) || !hexLower(receiptSHA, 64) {
		return ownership{}, ErrInvalid
	}
	if len(o.ReleaseRefreshes) >= maxReleaseRefreshes || o.Revision != r.ExpectedReceiptRevision || o.Release.SHA256 != r.ExpectedCurrentSHA256 || o.Release.SHA256 == release.SHA256 || r.OperationID == o.OperationID || len(o.Steps) != 9 || o.PostgresSystemID == "" {
		return ownership{}, ErrConflict
	}
	if historicalReleaseHashes(o)[release.SHA256] {
		return ownership{}, ErrConflict
	}
	for _, s := range o.Steps {
		if s.State != "complete" {
			return ownership{}, ErrConflict
		}
	}
	for _, prior := range o.ReleaseRefreshes {
		if prior.State != "complete" || prior.Request.OperationID == r.OperationID {
			return ownership{}, ErrConflict
		}
	}
	if _, err := parseRelease(mustJSON(release)); err != nil {
		return ownership{}, ErrInvalid
	}
	before, ok := upgradeOwned(o, productBinary)
	if !ok || before.SHA256 != o.Release.SHA256 || before.Mode != 0755 || before.UID != 0 || before.GID != 0 {
		return ownership{}, ErrDrift
	}
	next := o
	next.Revision++
	next.ReleaseRefreshes = append(append([]releaseRefresh(nil), o.ReleaseRefreshes...), releaseRefresh{1, r, receiptSHA, releaseRefreshInvariant(o), o.Release, release, before, "planned"})
	if !validOwnership(next) {
		return ownership{}, ErrDrift
	}
	return next, nil
}
func completeReleaseRefresh(o ownership) (ownership, error) {
	if !validOwnership(o) || len(o.ReleaseRefreshes) == 0 {
		return ownership{}, ErrDrift
	}
	i := len(o.ReleaseRefreshes) - 1
	r := o.ReleaseRefreshes[i]
	if r.State != "planned" {
		return ownership{}, ErrConflict
	}
	next := o
	next.Revision++
	next.Release = r.ReplacementRelease
	next.ReleaseRefreshes = append([]releaseRefresh(nil), o.ReleaseRefreshes...)
	next.ReleaseRefreshes[i].State = "complete"
	next.Files = append([]ownedFile(nil), o.Files...)
	for i := range next.Files {
		if next.Files[i].Path == productBinary {
			next.Files[i] = r.after()
		}
	}
	if !validOwnership(next) {
		return ownership{}, ErrDrift
	}
	return next, nil
}

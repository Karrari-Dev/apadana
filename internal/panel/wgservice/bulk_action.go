package wgservice

import (
	"context"
	"errors"
	"math"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const bulkScopeLimit = 1 << 20

type BulkRequest struct {
	Action    string
	Scope     string
	UserIDs   []int64
	Days      *int
	Gigabytes *float64
}

type BulkStarted struct {
	JobID       string
	TargetCount int
}

type BulkJobView struct {
	JobID          string
	Action         string
	Status         string
	TargetCount    int
	ProcessedCount int
	FailedCount    int
	Errors         []BulkFault
	Warnings       []string
	CreatedAt      time.Time
	CompletedAt    *time.Time
}

type BulkFault struct {
	UserID   int64  `json:"user_id,omitempty"`
	Username string `json:"username,omitempty"`
	Message  string `json:"message"`
}

type bulkSubject struct {
	Name                string
	Active              bool
	Volume              *int64
	Usage               int64
	Known               bool
	Expiry              *time.Time
	UnlimitedExpiry     bool
	WaitingFirstUseDays *int64
}

type bulkPlan struct {
	Kind        string
	ActiveSet   bool
	Active      bool
	ExpiryType  string
	Days        *int64
	At          *time.Time
	TouchExpiry bool
	Volume      *int64
	TouchVolume bool
	Warning     string
}

type bulkStored struct {
	ID         string
	Owner      int64
	Hash       [32]byte
	Action     string
	Status     string
	Targets    []int64
	Next       int
	Inflight   *int64
	InflightOp string
	Processed  int
	Failed     int
	Errors     []BulkFault
	Warnings   []string
	Days       *int
	Volume     *int64
	VolumeSet  bool
	Created    time.Time
	Completed  *time.Time
}

func bulkAdditive(action string) bool {
	return action == "extend_expiry_days" || action == "add_data_limit_gb"
}

func validateBulkRequest(in BulkRequest) (string, string, []int64, int, int64, bool, error) {
	switch in.Action {
	case "enable", "disable", "delete", "reset_traffic", "extend_expiry_days", "set_expiry_days", "add_data_limit_gb", "set_data_limit_gb", "resync":
	default:
		return "", "", nil, 0, 0, false, ErrInvalid
	}
	switch in.Scope {
	case "selected", "expired", "disabled", "active", "all":
	default:
		return "", "", nil, 0, 0, false, ErrInvalid
	}
	ids := []int64{}
	if in.Scope == "selected" {
		if len(in.UserIDs) < 1 || len(in.UserIDs) > 200 {
			return "", "", nil, 0, 0, false, ErrInvalid
		}
		seen := map[int64]bool{}
		for _, id := range in.UserIDs {
			if !publicID(id) {
				return "", "", nil, 0, 0, false, ErrInvalid
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	days := 0
	switch in.Action {
	case "extend_expiry_days", "set_expiry_days":
		if in.Days == nil || *in.Days < 1 || *in.Days > 3650 {
			return "", "", nil, 0, 0, false, ErrInvalid
		}
		days = *in.Days
	}
	var volume int64
	set := false
	switch in.Action {
	case "add_data_limit_gb", "set_data_limit_gb":
		if in.Gigabytes == nil {
			return "", "", nil, 0, 0, false, ErrInvalid
		}
		bytes, err := bulkGigabytes(*in.Gigabytes)
		if err != nil {
			return "", "", nil, 0, 0, false, err
		}
		if in.Action == "add_data_limit_gb" && bytes < 1 {
			return "", "", nil, 0, 0, false, ErrInvalid
		}
		volume, set = bytes, true
	}
	return in.Action, in.Scope, ids, days, volume, set, nil
}

func bulkGigabytes(v float64) (int64, error) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 9_000_000_000 {
		return 0, ErrInvalid
	}
	bytes := int64(math.Trunc(v * 1_000_000_000))
	if bytes < 0 {
		return 0, ErrInvalid
	}
	return bytes, nil
}

func overBulkCap(s bulkSubject) bool {
	return s.Known && s.Volume != nil && *s.Volume > 0 && s.Usage >= *s.Volume
}

func planBulk(s bulkSubject, action string, days int, volume int64, volumeSet bool, now time.Time) (bulkPlan, error) {
	switch action {
	case "enable":
		return bulkPlan{Kind: "change", ActiveSet: true, Active: true}, nil
	case "disable":
		return bulkPlan{Kind: "change", ActiveSet: true, Active: false}, nil
	case "delete":
		return bulkPlan{Kind: "delete"}, nil
	case "reset_traffic":
		return bulkPlan{Kind: "reset"}, nil
	case "resync":
		return bulkPlan{Kind: "resync", ActiveSet: true, Active: s.Active}, nil
	case "extend_expiry_days":
		if days < 1 || days > 3650 {
			return bulkPlan{}, ErrInvalid
		}
		if s.UnlimitedExpiry {
			return bulkPlan{Kind: "unchanged"}, nil
		}
		if s.WaitingFirstUseDays != nil {
			if *s.WaitingFirstUseDays < 1 || *s.WaitingFirstUseDays > 3650-int64(days) {
				return bulkPlan{}, ErrInvalid
			}
			total := *s.WaitingFirstUseDays + int64(days)
			return bulkPlan{Kind: "change", ExpiryType: "first_connection", Days: &total, TouchExpiry: true}, nil
		}
		anchor := now.UTC()
		if s.Expiry != nil && s.Expiry.After(now) {
			anchor = s.Expiry.UTC()
		}
		at := anchor.Add(time.Duration(days) * 24 * time.Hour).UTC().Truncate(time.Second)
		plan := bulkPlan{Kind: "change", ExpiryType: "fixed", At: &at, TouchExpiry: true}
		if overBulkCap(s) {
			plan.Warning = s.Name + ": expiry extended but account stays disabled (data limit exceeded)"
			return plan, nil
		}
		if !s.Active && !s.Known && s.Volume != nil && *s.Volume > 0 {
			plan.Warning = s.Name + ": expiry updated; activation skipped while usage is unconfirmed"
			return plan, nil
		}
		plan.ActiveSet, plan.Active = true, true
		return plan, nil
	case "set_expiry_days":
		if days < 1 || days > 3650 {
			return bulkPlan{}, ErrInvalid
		}
		span := int64(days)
		plan := bulkPlan{Kind: "change", ExpiryType: "duration_days", Days: &span, TouchExpiry: true}
		if overBulkCap(s) {
			plan.Warning = s.Name + ": expiry updated but account stays disabled (data limit exceeded)"
			return plan, nil
		}
		if !s.Active && !s.Known && s.Volume != nil && *s.Volume > 0 {
			plan.Warning = s.Name + ": expiry updated; activation skipped while usage is unconfirmed"
			return plan, nil
		}
		plan.ActiveSet, plan.Active = true, true
		return plan, nil
	case "add_data_limit_gb":
		if !volumeSet || volume < 1 {
			return bulkPlan{}, ErrInvalid
		}
		base := int64(0)
		if s.Volume != nil && *s.Volume > 0 {
			base = *s.Volume
		}
		if base > math.MaxInt64-volume {
			return bulkPlan{}, ErrInvalid
		}
		sum := base + volume
		return bulkPlan{Kind: "change", Volume: &sum, TouchVolume: true}, nil
	case "set_data_limit_gb":
		if !volumeSet || volume < 0 {
			return bulkPlan{}, ErrInvalid
		}
		plan := bulkPlan{Kind: "change", TouchVolume: true}
		if volume > 0 {
			n := volume
			plan.Volume = &n
		}
		return plan, nil
	default:
		return bulkPlan{}, ErrInvalid
	}
}

func runBulkPlans(ids []int64, one func(int64) (string, string, error)) (int, int, []string, []BulkFault) {
	processed, failed := 0, 0
	warnings := []string{}
	faults := []BulkFault{}
	for _, id := range ids {
		name, warning, err := one(id)
		if err != nil {
			failed++
			if len(faults) < 50 {
				faults = append(faults, BulkFault{UserID: id, Username: name, Message: bulkClientError(err)})
			}
			continue
		}
		processed++
		if warning != "" && len(warnings) < 50 {
			warnings = append(warnings, warning)
		}
	}
	return processed, failed, warnings, faults
}

func bulkClientError(err error) string {
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, users.ErrNotFound):
		return "user not found"
	case errors.Is(err, ErrConflict), errors.Is(err, ErrNotReady):
		return "user operation conflicts"
	case errors.Is(err, ErrUnsupportedPolicy):
		return "requested user policy is not implemented"
	case errors.Is(err, ErrResellerLimit):
		return "reseller limit reached"
	case errors.Is(err, ErrExhausted):
		return "address pool exhausted"
	case errors.Is(err, ErrForbidden):
		return "role is not permitted"
	case errors.Is(err, ErrUnauthorized):
		return "authentication required"
	case err != nil && err.Error() != "":
		if err.Error() == "user not found" || err.Error() == "user operation conflicts" || err.Error() == "requested user policy is not implemented" || err.Error() == "reseller limit reached" || err.Error() == "address pool exhausted" || err.Error() == "role is not permitted" || err.Error() == "authentication required" || err.Error() == "user storage failed" {
			return err.Error()
		}
	}
	return "user storage failed"
}

func (s *Service) ResumeBulkJobs(ctx context.Context) {
	if s == nil || s.pool == nil || ctx == nil {
		return
	}
	s.bulkMu.Lock()
	s.bulkRoot = ctx
	s.bulkMu.Unlock()
	rows, err := s.pool.Query(ctx, `SELECT id::text FROM user_bulk_jobs WHERE completed_at IS NULL AND status IN ('pending','running') ORDER BY created_at`)
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "42P01" {
			return
		}
		return
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			return
		}
		ids = append(ids, id)
	}
	if rows.Err() != nil {
		return
	}
	for _, id := range ids {
		s.launchBulk(id)
	}
}

func (s *Service) launchBulk(id string) {
	s.bulkMu.Lock()
	if s.bulkRunning[id] {
		s.bulkMu.Unlock()
		return
	}
	if s.bulkRunning == nil {
		s.bulkRunning = map[string]bool{}
	}
	s.bulkRunning[id] = true
	root := s.bulkRoot
	s.bulkMu.Unlock()
	if root == nil {
		root = context.Background()
	}
	go func() {
		defer func() {
			recover()
			s.bulkMu.Lock()
			delete(s.bulkRunning, id)
			s.bulkMu.Unlock()
		}()
		s.runBulkJob(root, id)
	}()
}

func (s *Service) StartBulkAction(ctx context.Context, hash [32]byte, in BulkRequest) (BulkStarted, error) {
	if err := s.ready(ctx, hash); err != nil {
		return BulkStarted{}, err
	}
	action, scope, ids, days, volume, set, err := validateBulkRequest(in)
	if err != nil {
		return BulkStarted{}, err
	}
	var owner int64
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		owner = actor.ID
		return nil
	})
	if err != nil {
		return BulkStarted{}, serviceError(ctx, err)
	}
	if scope == "selected" {
		requested := len(ids)
		ids, err = s.users.BulkOwnedIDs(ctx, owner, ids)
		if err == nil && len(ids) != requested {
			return BulkStarted{}, ErrConflict
		}
	} else {
		ids, err = s.users.BulkScopeIDs(ctx, owner, scope, bulkScopeLimit)
	}
	if err != nil {
		return BulkStarted{}, serviceError(ctx, err)
	}
	if ids == nil {
		ids = []int64{}
	}
	jobID, err := randomUUID()
	if err != nil {
		return BulkStarted{}, err
	}
	status := "pending"
	var done *time.Time
	if len(ids) == 0 {
		status = "completed"
		now := time.Now().UTC()
		done = &now
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO user_bulk_jobs(id,owner_id,session_hash,action,status,target_ids,days,volume_bytes,volume_set,completed_at) VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, jobID, owner, hash[:], action, status, ids, bulkDaysArg(days), bulkVolumeArg(volume, set), set, done)
	if err != nil {
		return BulkStarted{}, serviceError(ctx, err)
	}
	if done == nil {
		s.launchBulk(jobID)
	}
	return BulkStarted{JobID: jobID, TargetCount: len(ids)}, nil
}

func bulkDaysArg(days int) any {
	if days < 1 {
		return nil
	}
	return days
}

func bulkVolumeArg(volume int64, set bool) any {
	if !set {
		return nil
	}
	return volume
}

func (s *Service) BulkScopeIDs(ctx context.Context, hash [32]byte, scope string) ([]int64, error) {
	if err := s.ready(ctx, hash); err != nil {
		return nil, err
	}
	switch scope {
	case "expired", "disabled", "active", "all":
	default:
		return nil, ErrInvalid
	}
	var owner int64
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		owner = actor.ID
		return nil
	})
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	ids, err := s.users.BulkScopeIDs(ctx, owner, scope, bulkScopeLimit)
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	if ids == nil {
		ids = []int64{}
	}
	return ids, nil
}

func (s *Service) BulkJob(ctx context.Context, hash [32]byte, id string) (BulkJobView, error) {
	if err := s.ready(ctx, hash); err != nil {
		return BulkJobView{}, err
	}
	var owner int64
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		owner = actor.ID
		return nil
	})
	if err != nil {
		return BulkJobView{}, serviceError(ctx, err)
	}
	job, err := s.loadBulkJob(ctx, id, owner)
	if err != nil {
		return BulkJobView{}, err
	}
	if job.Errors == nil {
		job.Errors = []BulkFault{}
	}
	if job.Warnings == nil {
		job.Warnings = []string{}
	}
	return BulkJobView{JobID: job.ID, Action: job.Action, Status: job.Status, TargetCount: len(job.Targets), ProcessedCount: job.Processed, FailedCount: job.Failed, Errors: job.Errors, Warnings: job.Warnings, CreatedAt: job.Created, CompletedAt: job.Completed}, nil
}

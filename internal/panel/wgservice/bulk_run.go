package wgservice

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

func (s *Service) loadBulkJob(ctx context.Context, id string, owner int64) (bulkStored, error) {
	var job bulkStored
	var hash []byte
	var targets []int64
	var rawErrors, rawWarnings []byte
	var inflightOp *string
	err := s.pool.QueryRow(ctx, `SELECT id::text, owner_id, session_hash, action, status, target_ids, next_index, inflight_id, inflight_operation::text, processed, failed, errors, warnings, days, volume_bytes, volume_set, created_at, completed_at FROM user_bulk_jobs WHERE id=$1::uuid AND ($2::bigint=0 OR owner_id=$2)`, id, owner).Scan(&job.ID, &job.Owner, &hash, &job.Action, &job.Status, &targets, &job.Next, &job.Inflight, &inflightOp, &job.Processed, &job.Failed, &rawErrors, &rawWarnings, &job.Days, &job.Volume, &job.VolumeSet, &job.Created, &job.Completed)
	if errors.Is(err, pgx.ErrNoRows) {
		return bulkStored{}, ErrNotFound
	}
	if err != nil {
		return bulkStored{}, serviceError(ctx, err)
	}
	if len(hash) != 32 || job.Next < 0 || job.Processed < 0 || job.Failed < 0 {
		return bulkStored{}, ErrStorage
	}
	if inflightOp != nil {
		job.InflightOp = *inflightOp
	}
	copy(job.Hash[:], hash)
	if targets == nil {
		targets = []int64{}
	}
	job.Targets = targets
	if len(rawErrors) > 0 && string(rawErrors) != "null" {
		if json.Unmarshal(rawErrors, &job.Errors) != nil {
			return bulkStored{}, ErrStorage
		}
	}
	if job.Errors == nil {
		job.Errors = []BulkFault{}
	}
	if len(rawWarnings) > 0 && string(rawWarnings) != "null" {
		if json.Unmarshal(rawWarnings, &job.Warnings) != nil {
			return bulkStored{}, ErrStorage
		}
	}
	if job.Warnings == nil {
		job.Warnings = []string{}
	}
	return job, nil
}

func (s *Service) saveBulkJob(ctx context.Context, job bulkStored) error {
	if job.Errors == nil {
		job.Errors = []BulkFault{}
	}
	if job.Warnings == nil {
		job.Warnings = []string{}
	}
	rawErrors, err := json.Marshal(job.Errors)
	if err != nil {
		return ErrStorage
	}
	rawWarnings, err := json.Marshal(job.Warnings)
	if err != nil {
		return ErrStorage
	}
	var inflightOp any
	if job.InflightOp != "" {
		inflightOp = job.InflightOp
	}
	tag, err := s.pool.Exec(ctx, `UPDATE user_bulk_jobs SET status=$2, next_index=$3, inflight_id=$4, inflight_operation=$11::uuid, processed=$5, failed=$6, errors=$7::jsonb, warnings=$8::jsonb, completed_at=$9, session_hash=$10 WHERE id=$1::uuid`, job.ID, job.Status, job.Next, job.Inflight, job.Processed, job.Failed, rawErrors, rawWarnings, job.Completed, job.Hash[:], inflightOp)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) runBulkJob(ctx context.Context, id string) {
	job, err := s.loadBulkJob(ctx, id, 0)
	if err != nil || job.Completed != nil {
		return
	}
	job.Status = "running"
	if s.saveBulkJob(ctx, job) != nil {
		return
	}
	for job.Next < len(job.Targets) {
		if ctx.Err() != nil {
			return
		}
		userID := job.Targets[job.Next]
		if (bulkAdditive(job.Action) || job.Action == "reset_traffic") && (job.Inflight == nil || *job.Inflight != userID || job.InflightOp == "") {
			op, opErr := randomUUID()
			if opErr != nil {
				return
			}
			current := userID
			job.Inflight = &current
			job.InflightOp = op
			if s.saveBulkJob(ctx, job) != nil {
				return
			}
		}
		name, warning, applyErr := s.applyBulkOne(ctx, job, userID)
		if applyErr != nil {
			job.Failed++
			if len(job.Errors) < 50 {
				job.Errors = append(job.Errors, BulkFault{UserID: userID, Username: name, Message: bulkClientError(applyErr)})
			}
		} else {
			job.Processed++
			if warning != "" && len(job.Warnings) < 50 {
				job.Warnings = append(job.Warnings, warning)
			}
		}
		job.Next++
		job.Inflight = nil
		job.InflightOp = ""
		if s.saveBulkJob(ctx, job) != nil {
			return
		}
	}
	if job.Action == "delete" && job.Processed > 0 && len(job.Warnings) < 50 {
		job.Warnings = append(job.Warnings, "Panel accounts removed; retained VPN cleanup queued")
	}
	job.Status = "completed"
	now := time.Now().UTC()
	job.Completed = &now
	job.Hash = [32]byte{}
	_ = s.saveBulkJob(ctx, job)
}

func (s *Service) applyBulkOne(ctx context.Context, job bulkStored, id int64) (string, string, error) {
	var name, warning string
	var err error
	for attempt := 0; attempt < 16; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return name, "", ctx.Err()
			case <-timer.C:
			}
		}
		name, warning, err = s.applyBulkAttempt(ctx, job, id)
		if err == nil || (!errors.Is(err, ErrConflict) && !errors.Is(err, ErrNotReady)) {
			return name, warning, err
		}
	}
	return name, "", err
}

func (s *Service) applyBulkAttempt(ctx context.Context, job bulkStored, id int64) (string, string, error) {
	account, err := s.Get(ctx, job.Hash, id)
	if err != nil {
		return "", "", err
	}
	if account.Deleted || account.OwnerID != job.Owner {
		return account.Username, "", ErrNotFound
	}
	if bulkAdditive(job.Action) && job.Inflight != nil && *job.Inflight == id && job.InflightOp != "" {
		var accepted bool
		err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_wireguard_actions WHERE operation_id=$1::uuid AND actor_id=$2 AND user_id=$3 AND kind='change')`, job.InflightOp, job.Owner, id).Scan(&accepted)
		if err != nil {
			return account.Username, "", serviceError(ctx, err)
		}
		if accepted {
			return account.Username, "", nil
		}
	}
	subject := bulkSubject{Name: account.Username, Active: account.Active, Volume: account.Policy.VolumeBytes, Expiry: account.Policy.ExpiryAt, UnlimitedExpiry: account.Policy.ExpiryType == "none"}
	views, viewErr := s.ProjectUsers(ctx, job.Hash, []int64{id})
	view := views[id]
	if viewErr == nil && view.AccountRevision == account.Revision && view.Usage.UploadBytes != nil && view.Usage.DownloadBytes != nil && *view.Usage.UploadBytes >= 0 && *view.Usage.DownloadBytes >= 0 && *view.Usage.UploadBytes <= math.MaxInt64-*view.Usage.DownloadBytes && view.Usage.State == "accounted" {
		subject.Usage = *view.Usage.UploadBytes + *view.Usage.DownloadBytes
		subject.Known = true
	}
	if job.Action == "extend_expiry_days" && (account.Policy.ExpiryType == "duration_days" || account.Policy.ExpiryType == "first_connection") {
		if viewErr != nil {
			return account.Username, "", viewErr
		}
		policy := view.PolicyForRevision(account.Revision)
		if policy == nil {
			return account.Username, "", ErrNotReady
		}
		if account.Policy.ExpiryType == "first_connection" && policy.State == "waiting_first_use" && account.Policy.ExpiryDays != nil {
			subject.WaitingFirstUseDays = account.Policy.ExpiryDays
		} else if policy.EffectiveExpiresAt != nil {
			subject.Expiry = policy.EffectiveExpiresAt
		} else {
			return account.Username, "", ErrNotReady
		}
	}
	days := 0
	if job.Days != nil {
		days = *job.Days
	}
	volume := int64(0)
	if job.Volume != nil {
		volume = *job.Volume
	}
	plan, err := planBulk(subject, job.Action, days, volume, job.VolumeSet, time.Now().UTC())
	if err != nil {
		return account.Username, "", err
	}
	switch plan.Kind {
	case "unchanged":
		return account.Username, "", nil
	case "delete":
		op, opErr := randomUUID()
		if opErr != nil {
			return account.Username, "", opErr
		}
		_, err = s.Delete(ctx, job.Hash, op, id, account.Revision)
		return account.Username, "", err
	case "reset":
		if job.Inflight == nil || *job.Inflight != id || job.InflightOp == "" {
			return account.Username, "", ErrNotReady
		}
		_, err = s.ResetUsage(ctx, job.Hash, job.InflightOp, id, account.Revision, false)
		return account.Username, "", err
	case "resync":
		if _, err = s.RequeueDeadCreates(ctx, job.Hash, []int64{id}, map[string]struct{}{}); err != nil && !errors.Is(err, ErrForbidden) {
			return account.Username, "", err
		}
		account, err = s.Get(ctx, job.Hash, id)
		if err != nil {
			return subject.Name, "", err
		}
		plan.Active = account.Active
	}
	input := ChangeInput{resetDuration: job.Action == "set_expiry_days"}
	if plan.ActiveSet {
		input.Active = users.Field[bool]{Present: true, Value: plan.Active}
	}
	if plan.TouchExpiry {
		input.Policy.ExpiryType = users.Field[string]{Present: true, Value: plan.ExpiryType}
		input.Policy.ExpiryDays = users.Field[*int64]{Present: true, Value: plan.Days}
		input.Policy.ExpiryAt = users.Field[*time.Time]{Present: true, Value: plan.At}
	}
	if plan.TouchVolume {
		input.Policy.VolumeBytes = users.Field[*int64]{Present: true, Value: plan.Volume}
	}
	op := ""
	var opErr error
	if job.Inflight != nil && *job.Inflight == id && job.InflightOp != "" {
		op = job.InflightOp
	} else {
		op, opErr = randomUUID()
		if opErr != nil {
			return account.Username, "", opErr
		}
	}
	_, err = s.ChangeIfCurrent(ctx, job.Hash, op, id, account.Revision, input)
	return account.Username, plan.Warning, err
}

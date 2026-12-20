package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/backup"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/panellog"
	"github.com/jackc/pgx/v5/pgxpool"
)

var RequestBackup func(context.Context, string) error

type backupHandler struct {
	pool    *pgxpool.Pool
	ids     *identity.Store
	origin  string
	runtime string
	root    context.Context
}

func NewBackupHandler(pool *pgxpool.Pool, ids *identity.Store, origin, runtime string, root context.Context) (http.Handler, error) {
	if pool == nil || ids == nil || runtime == "" || root == nil {
		return nil, ErrInvalid
	}
	canonical, err := canonicalOrigin(origin)
	if err != nil {
		return nil, err
	}
	LookupRestoreOperation = func(_ context.Context, opID string) (string, bool) {
		return readRestoreOp(runtime, opID)
	}
	return &backupHandler{pool: pool, ids: ids, origin: canonical, runtime: runtime, root: root}, nil
}

func (h *backupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	kind, id, ok := backupRoute(r.URL.Path)
	if !ok || r.URL.RawPath != "" {
		writeError(w, 404, "not found")
		return
	}
	admin, code := h.admin(w, r, r.Method != http.MethodGet)
	if code != 0 {
		return
	}
	switch kind {
	case "create":
		h.create(w, r, admin)
	case "upload":
		h.upload(w, r, admin)
	case "restore":
		h.restore(w, r, admin)
	case "job":
		h.job(w, r, admin, id)
	case "download":
		h.download(w, r, admin, id)
	default:
		writeError(w, 404, "not found")
	}
}

func (h *backupHandler) create(w http.ResponseWriter, r *http.Request, admin identity.Admin) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, 405, "method not allowed")
		return
	}
	if r.ContentLength > 0 {
		writeError(w, 400, "invalid backup")
		return
	}
	h.start(w, admin, "create", "", "stored")
}

func (h *backupHandler) restore(w http.ResponseWriter, r *http.Request, admin identity.Admin) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, 405, "method not allowed")
		return
	}
	var body struct {
		BackupID string `json:"backup_id"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || !backup.ValidID(body.BackupID) {
		writeError(w, 400, "invalid backup")
		return
	}
	source := ""
	if regularFile(filepath.Join(backup.OutputDir(h.runtime), body.BackupID+".tar.gz")) {
		source = "stored"
	} else if regularFile(filepath.Join(backup.QueueDir(h.runtime), body.BackupID+".upload.tar.gz")) {
		source = "upload"
	}
	if source == "" {
		writeError(w, 404, "backup not found")
		return
	}
	h.start(w, admin, "restore", body.BackupID, source)
}

func (h *backupHandler) start(w http.ResponseWriter, admin identity.Admin, kind, archiveID, source string) {
	ctx, cancel := context.WithTimeout(h.root, 5*time.Second)
	defer cancel()
	_ = backup.FailStale(ctx, h.pool, time.Now().Add(-12*time.Minute))
	busy, err := backup.Busy(ctx, h.pool)
	if err != nil {
		writeError(w, 503, "backup failed")
		return
	}
	if busy {
		writeError(w, 409, "backup busy")
		return
	}
	id, err := backup.NewID()
	if err != nil {
		writeError(w, 503, "backup failed")
		return
	}
	if archiveID == "" {
		archiveID = id
	}
	if err := backup.Insert(ctx, h.pool, id, admin.ID, kind, archiveID); err != nil {
		writeError(w, 503, "backup failed")
		return
	}
	if WriteAudit != nil {
		action := "backup.create"
		if kind == "restore" {
			action = "backup.restore"
		}
		WriteAudit(ctx, panellog.Audit{Actor: admin.ID, Action: action, TargetType: "system", Target: archiveID})
	}
	go h.run(id, admin.ID, kind, archiveID, source)
	payload := map[string]string{"job_id": id, "status": "pending", "job_type": kind}
	if kind == "restore" {
		payload["operation_id"] = restoreOperationID(id)
	}
	writeJSON(w, http.StatusAccepted, payload)
}

func (h *backupHandler) run(id string, owner int64, kind, archiveID, source string) {
	ctx, cancel := context.WithTimeout(h.root, 11*time.Minute)
	defer cancel()
	_ = backup.MarkRunning(ctx, h.pool, id)
	command := "create:" + id
	if kind == "restore" {
		command = "restore:" + source + ":" + id + ":" + archiveID
	}
	ask, cancelAsk := context.WithTimeout(ctx, 15*time.Second)
	err := error(nil)
	if RequestBackup == nil {
		err = backup.ErrFailed
	} else {
		err = RequestBackup(ask, command)
	}
	cancelAsk()
	if err != nil {
		if kind == "restore" {
			writeRestoreOp(h.runtime, restoreOperationID(id), "failed")
		}
		_ = backup.FinishOwned(ctx, h.pool, id, owner, kind, archiveID, "failed", "backup failed", map[string]any{})
		return
	}
	status := filepath.Join(backup.OutputDir(h.runtime), id+".status")
	err = backup.WaitStatus(ctx, status)
	if errors.Is(err, backup.ErrSSL) {
		sslErr := backup.ApplySSL(filepath.Join(backup.OutputDir(h.runtime), id+".ssl"))
		cmd := "commit:" + id
		if sslErr != nil {
			cmd = "rollback:" + id
		}
		ask2, cancel2 := context.WithTimeout(ctx, 15*time.Second)
		callErr := backup.ErrFailed
		if RequestBackup != nil {
			callErr = RequestBackup(ask2, cmd)
		}
		cancel2()
		var nextErr error
		if callErr == nil {
			nextErr = backup.WaitNext(ctx, status, "ssl")
		}
		if sslErr != nil || callErr != nil || nextErr != nil {
			err = sslErr
			if err == nil {
				err = callErr
			}
			if err == nil {
				err = nextErr
			}
		} else {
			err = nil
		}
	}
	if err != nil {
		message := "backup failed"
		if errors.Is(err, backup.ErrArchive) {
			message = "invalid backup"
		}
		if kind == "restore" {
			writeRestoreOp(h.runtime, restoreOperationID(id), "failed")
		}
		_ = backup.FinishOwned(ctx, h.pool, id, owner, kind, archiveID, "failed", message, map[string]any{})
		return
	}
	if kind == "restore" {
		opID := restoreOperationID(id)
		_ = backup.FailOpen(ctx, h.pool)
		result := map[string]any{"id": archiveID, "operation_id": opID, "message": "restore completed", "log_tail": ""}
		var uiPort int
		var pathPrefix string
		if err := h.pool.QueryRow(ctx, "SELECT ui_port, path_prefix FROM panel_settings WHERE id = 1").Scan(&uiPort, &pathPrefix); err == nil {
			if uiPort > 0 {
				result["ui_port"] = uiPort
			}
			result["path_prefix"] = pathPrefix
		}
		_ = backup.FinishOwned(ctx, h.pool, id, owner, kind, archiveID, "completed", "", result)
		writeRestoreOp(h.runtime, opID, "completed")
		if RequestBackup != nil {
			ask3, cancel3 := context.WithTimeout(h.root, 15*time.Second)
			_ = RequestBackup(ask3, "restart:"+id)
			cancel3()
		}
		return
	}
	info, err := os.Stat(filepath.Join(backup.OutputDir(h.runtime), archiveID+".tar.gz"))
	if err != nil {
		_ = backup.FinishOwned(ctx, h.pool, id, owner, kind, archiveID, "failed", "backup failed", map[string]any{})
		return
	}
	_ = backup.FinishOwned(ctx, h.pool, id, owner, kind, archiveID, "completed", "", map[string]any{
		"id": archiveID, "created_at": time.Now().UTC().Format(time.RFC3339), "size_bytes": info.Size(), "has_database": true, "message": "backup created",
	})
}

func (h *backupHandler) upload(w http.ResponseWriter, r *http.Request, admin identity.Admin) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, 405, "method not allowed")
		return
	}
	_ = admin
	r.Body = http.MaxBytesReader(w, r.Body, backup.MaxUploadBytes)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		writeError(w, 400, "invalid backup")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, 400, "invalid backup")
		return
	}
	defer file.Close()
	id, err := backup.NewID()
	if err != nil {
		writeError(w, 503, "backup failed")
		return
	}
	if err := os.MkdirAll(backup.QueueDir(h.runtime), 0o700); err != nil {
		writeError(w, 503, "backup failed")
		return
	}
	dest := filepath.Join(backup.QueueDir(h.runtime), id+".upload.tar.gz")
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		writeError(w, 503, "backup failed")
		return
	}
	n, err := io.Copy(out, io.LimitReader(file, backup.MaxUploadBytes+1))
	cerr := out.Close()
	if err != nil || cerr != nil || n < 64 || n > backup.MaxUploadBytes {
		_ = os.Remove(dest)
		writeError(w, 400, "invalid backup")
		return
	}
	stage, err := os.MkdirTemp(backup.QueueDir(h.runtime), "check-")
	if err != nil {
		_ = os.Remove(dest)
		writeError(w, 503, "backup failed")
		return
	}
	defer os.RemoveAll(stage)
	in, err := os.Open(dest)
	if err != nil {
		_ = os.Remove(dest)
		writeError(w, 400, "invalid backup")
		return
	}
	err = backup.SafeExtract(in, stage, backup.MaxExtractBytes)
	_ = in.Close()
	if err != nil || backup.VerifyDir(stage) != nil {
		_ = os.Remove(dest)
		writeError(w, 400, "invalid backup")
		return
	}
	info, _ := os.Stat(dest)
	writeJSON(w, 200, map[string]any{
		"id": id, "created_at": time.Now().UTC().Format(time.RFC3339), "size_bytes": info.Size(), "has_database": true, "message": "backup imported",
	})
}

func (h *backupHandler) job(w http.ResponseWriter, r *http.Request, admin identity.Admin, id string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, 405, "method not allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	job, err := backup.Load(ctx, h.pool, id, admin.ID)
	if backup.Missing(err) {
		writeError(w, 404, "backup not found")
		return
	}
	if err != nil {
		writeError(w, 503, "backup failed")
		return
	}
	payload := map[string]any{
		"job_id": job.ID, "job_type": job.Type, "status": job.Status, "backup_id": nil,
		"error_message": nil, "created_at": job.Created.UTC().Format(time.RFC3339), "completed_at": nil,
		"create_result": nil, "restore_result": nil,
	}
	if job.BackupID != "" {
		payload["backup_id"] = job.BackupID
	}
	if job.Error != "" {
		payload["error_message"] = job.Error
	}
	if job.Completed != nil {
		payload["completed_at"] = job.Completed.UTC().Format(time.RFC3339)
	}
	if job.Status == "completed" && job.Type == "create" {
		var result map[string]any
		if json.Unmarshal(job.Result, &result) == nil {
			payload["create_result"] = result
		}
	}
	if job.Status == "completed" && job.Type == "restore" {
		var result map[string]any
		if json.Unmarshal(job.Result, &result) == nil {
			payload["restore_result"] = result
		}
	}
	writeJSON(w, 200, payload)
}

func (h *backupHandler) download(w http.ResponseWriter, r *http.Request, admin identity.Admin, id string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, 405, "method not allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	job, err := backup.Load(ctx, h.pool, id, admin.ID)
	if backup.Missing(err) || err == nil && (job.Status != "completed" || job.Type != "create") {
		writeError(w, 404, "backup not found")
		return
	}
	if err != nil {
		writeError(w, 503, "backup failed")
		return
	}
	path := filepath.Join(backup.OutputDir(h.runtime), id+".tar.gz")
	file, err := os.Open(path)
	if err != nil {
		writeError(w, 404, "backup not found")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeError(w, 404, "backup not found")
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", "attachment; filename=\"apadana-backup.tar.gz\"")
	http.ServeContent(w, r, "apadana-backup.tar.gz", info.ModTime(), file)
}

func (h *backupHandler) admin(w http.ResponseWriter, r *http.Request, mutation bool) (identity.Admin, int) {
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, "unexpected request")
		return identity.Admin{}, 400
	}
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return identity.Admin{}, 401
	}
	defer clear(access.proof.raw[:])
	if access.keyID != 0 {
		writeError(w, 403, "insufficient scope")
		return identity.Admin{}, 403
	}
	if mutation {
		if !allowedOrigin(r, h.origin, access.proof.cookie) || access.proof.cookie && !validCSRF(r, access.proof.raw) {
			writeError(w, 403, "origin or CSRF rejected")
			return identity.Admin{}, 403
		}
	} else if len(r.Header.Values("Origin")) > 0 && !allowedOrigin(r, h.origin, false) {
		writeError(w, 403, "origin rejected")
		return identity.Admin{}, 403
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	admin, err := h.ids.Authenticate(ctx, access.proof.hash)
	if err != nil {
		writeError(w, 401, "authentication required")
		return identity.Admin{}, 401
	}
	if admin.Role != "admin" {
		writeError(w, 403, "admin required")
		return identity.Admin{}, 403
	}
	return admin, 0
}

func backupRoute(path string) (string, string, bool) {
	const root = "/api/v1/system/backups"
	switch path {
	case root + "/create":
		return "create", "", true
	case root + "/upload":
		return "upload", "", true
	case root + "/restore":
		return "restore", "", true
	}
	if strings.HasPrefix(path, root+"/jobs/") {
		id := strings.TrimPrefix(path, root+"/jobs/")
		if backup.ValidID(id) {
			return "job", id, true
		}
	}
	if strings.HasPrefix(path, root+"/") && strings.HasSuffix(path, "/download") {
		id := strings.TrimSuffix(strings.TrimPrefix(path, root+"/"), "/download")
		if backup.ValidID(id) {
			return "download", id, true
		}
	}
	return "", "", false
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

type restoreOpState struct {
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
}

func restoreOperationID(id string) string {
	return strings.ReplaceAll(id, "-", "")
}

func validRestoreOpID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func writeRestoreOp(runtime, opID, status string) {
	if runtime == "" || !validRestoreOpID(opID) {
		return
	}
	body, err := json.Marshal(restoreOpState{OperationID: opID, Status: status})
	if err != nil {
		return
	}
	path := filepath.Join(runtime, "restore-op.json")
	tmp := path + ".tmp"
	if os.WriteFile(tmp, body, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

func readRestoreOp(runtime, opID string) (string, bool) {
	if runtime == "" || !validRestoreOpID(opID) {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(runtime, "restore-op.json"))
	if err != nil {
		return "", false
	}
	var state restoreOpState
	if json.Unmarshal(raw, &state) != nil || state.OperationID != opID {
		return "", false
	}
	if state.Status != "completed" && state.Status != "failed" {
		return "", false
	}
	return state.Status, true
}

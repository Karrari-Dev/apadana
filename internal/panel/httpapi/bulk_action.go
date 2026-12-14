package httpapi

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

type bulkActionBody struct {
	Action      string   `json:"action"`
	Scope       string   `json:"scope"`
	UserIDs     []int64  `json:"user_ids"`
	Days        *int     `json:"days"`
	DataLimitGB *float64 `json:"data_limit_gb"`
}

type bulkTemplateBody struct {
	Name        string          `json:"name"`
	Description *string         `json:"description"`
	Template    json.RawMessage `json:"template"`
	IsDefault   bool            `json:"is_default"`
}

func (h *wireGuardUsersHandler) openBulk(w http.ResponseWriter, r *http.Request) (sessionProof, func(), bool) {
	if r.URL.RawPath != "" {
		writeError(w, 404, "invalid user route")
		return sessionProof{}, nil, false
	}
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return sessionProof{}, nil, false
	}
	scope := "users.read"
	if r.Method != http.MethodGet {
		scope = "users.write"
	}
	proof, ok := serviceProof(w, r, h.origin, scope, r.Method != http.MethodGet)
	if !ok {
		return sessionProof{}, nil, false
	}
	select {
	case h.slots <- struct{}{}:
		return proof, func() { <-h.slots }, true
	default:
		clear(proof.raw[:])
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "users busy")
		return sessionProof{}, nil, false
	}
}

func bulkQueryKeys(raw string, allow func(string) bool) error {
	if raw == "" {
		return nil
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return err
	}
	for key, items := range values {
		if !allow(key) || len(items) != 1 || items[0] == "" {
			return wgservice.ErrInvalid
		}
	}
	return nil
}

func readJSON(r *http.Request, dest any) error {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || r.Body == nil {
		return wgservice.ErrInvalid
	}
	if r.ContentLength > 65536 {
		return wgservice.ErrInvalid
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 65537))
	dec.DisallowUnknownFields()
	if err = dec.Decode(dest); err != nil {
		return wgservice.ErrInvalid
	}
	var extra struct{}
	if dec.Decode(&extra) != io.EOF {
		return wgservice.ErrInvalid
	}
	return nil
}

func bulkUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if value[i] != '-' {
				return false
			}
			continue
		}
		c := value[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return value != "00000000-0000-0000-0000-000000000000"
}

func (h *wireGuardUsersHandler) serveBulkAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, 405, "method not allowed")
		return
	}
	if err := bulkQueryKeys(r.URL.RawQuery, func(key string) bool { return key == "reseller_id" }); err != nil || r.URL.ForceQuery && r.URL.RawQuery == "" {
		writeError(w, 400, "unexpected query")
		return
	}
	proof, release, ok := h.openBulk(w, r)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	defer release()
	var body bulkActionBody
	if readJSON(r, &body) != nil {
		writeError(w, 400, "invalid user request body")
		return
	}
	started, err := h.service.StartBulkAction(r.Context(), proof.hash, wgservice.BulkRequest{Action: body.Action, Scope: body.Scope, UserIDs: body.UserIDs, Days: body.Days, Gigabytes: body.DataLimitGB})
	if err != nil {
		writeWGUsersFailure(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": started.JobID, "status": "pending", "target_count": started.TargetCount})
}

func (h *wireGuardUsersHandler) serveBulkActionStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, 405, "method not allowed")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, wgUsersPrefix+"/bulk/action/")
	if strings.Contains(id, "/") || !bulkUUID(id) {
		writeError(w, 404, "user or node not found")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, 400, "unexpected query")
		return
	}
	proof, release, ok := h.openBulk(w, r)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	defer release()
	job, err := h.service.BulkJob(r.Context(), proof.hash, id)
	if err != nil {
		writeWGUsersFailure(w, err)
		return
	}
	errorsOut := make([]map[string]any, 0, len(job.Errors))
	for _, item := range job.Errors {
		row := map[string]any{"message": item.Message}
		if item.UserID > 0 {
			row["user_id"] = item.UserID
		}
		if item.Username != "" {
			row["username"] = item.Username
		}
		errorsOut = append(errorsOut, row)
	}
	warnings := job.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job_id": job.JobID, "action": job.Action, "status": job.Status, "target_count": job.TargetCount,
		"processed_count": job.ProcessedCount, "failed_count": job.FailedCount, "errors": errorsOut, "warnings": warnings,
		"created_at": job.CreatedAt.UTC().Format(time.RFC3339Nano), "completed_at": bulkTime(job.CompletedAt),
	})
}

func bulkTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func (h *wireGuardUsersHandler) serveBulkScope(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, 405, "method not allowed")
		return
	}
	if err := bulkQueryKeys(r.URL.RawQuery, func(key string) bool { return key == "scope" || key == "reseller_id" }); err != nil || r.URL.RawQuery == "" || r.URL.ForceQuery && r.URL.RawQuery == "" {
		writeError(w, 400, "unexpected query")
		return
	}
	values, _ := url.ParseQuery(r.URL.RawQuery)
	scope := values.Get("scope")
	if scope == "" {
		writeError(w, 400, "unexpected query")
		return
	}
	proof, release, ok := h.openBulk(w, r)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	defer release()
	if scope == "selected" {
		writeJSON(w, http.StatusOK, map[string]any{"scope": scope, "count": 0, "user_ids": []int64{}})
		return
	}
	ids, err := h.service.BulkScopeIDs(r.Context(), proof.hash, scope)
	if err != nil {
		writeWGUsersFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scope": scope, "count": len(ids), "user_ids": ids})
}

func (h *wireGuardUsersHandler) serveBulkTemplates(w http.ResponseWriter, r *http.Request) {
	tail := strings.TrimPrefix(r.URL.Path, wgUsersPrefix+"/bulk/templates")
	if tail == "" {
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeError(w, 400, "unexpected query")
			return
		}
		switch r.Method {
		case http.MethodGet:
			h.listBulkTemplates(w, r)
		case http.MethodPost:
			h.createBulkTemplate(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeError(w, 405, "method not allowed")
		}
		return
	}
	if !strings.HasPrefix(tail, "/") || strings.Contains(tail[1:], "/") {
		writeError(w, 404, "invalid user route")
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		writeError(w, 405, "method not allowed")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, 400, "unexpected query")
		return
	}
	id, err := strconv.ParseInt(tail[1:], 10, 64)
	if err != nil || id < 1 {
		writeError(w, 404, "user or node not found")
		return
	}
	proof, release, ok := h.openBulk(w, r)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	defer release()
	if err = h.service.DeleteBulkTemplate(r.Context(), proof.hash, id); err != nil {
		writeWGUsersFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *wireGuardUsersHandler) listBulkTemplates(w http.ResponseWriter, r *http.Request) {
	proof, release, ok := h.openBulk(w, r)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	defer release()
	items, err := h.service.ListBulkTemplates(r.Context(), proof.hash)
	if err != nil {
		writeWGUsersFailure(w, err)
		return
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		out = append(out, bulkTemplateJSON(item))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *wireGuardUsersHandler) createBulkTemplate(w http.ResponseWriter, r *http.Request) {
	proof, release, ok := h.openBulk(w, r)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	defer release()
	var body bulkTemplateBody
	if readJSON(r, &body) != nil {
		writeError(w, 400, "invalid user request body")
		return
	}
	saved, err := h.service.SaveBulkTemplate(r.Context(), proof.hash, body.Name, body.Description, body.Template, body.IsDefault)
	if err != nil {
		writeWGUsersFailure(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, bulkTemplateJSON(saved))
}

func bulkTemplateJSON(item wgservice.BulkTemplate) map[string]any {
	return map[string]any{
		"id": item.ID, "name": item.Name, "description": item.Description, "template": json.RawMessage(item.Template),
		"is_default": item.IsDefault, "created_at": item.CreatedAt.UTC().Format(time.RFC3339Nano), "updated_at": item.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func bulkRoute(path string) string {
	switch {
	case path == wgUsersPrefix+"/bulk/action":
		return "action"
	case strings.HasPrefix(path, wgUsersPrefix+"/bulk/action/"):
		return "status"
	case path == wgUsersPrefix+"/bulk/scope-ids":
		return "scope"
	case path == wgUsersPrefix+"/bulk/templates" || strings.HasPrefix(path, wgUsersPrefix+"/bulk/templates/"):
		return "templates"
	default:
		return ""
	}
}

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

type bulkCreateBody struct {
	Usernames []string        `json:"usernames"`
	Prefix    string          `json:"prefix"`
	Start     *int            `json:"start"`
	Count     *int            `json:"count"`
	Template  json.RawMessage `json:"template"`
}

type bulkCreateResponse struct {
	Created        int             `json:"created"`
	Skipped        int             `json:"skipped"`
	Errors         []bulkItemError `json:"errors"`
	CreatedUserIDs []int64         `json:"created_user_ids"`
	PendingUsers   []bulkItemError `json:"pending_users"`
}

type bulkItemError struct {
	Username string `json:"username,omitempty"`
	UserID   *int64 `json:"user_id,omitempty"`
	Message  string `json:"message"`
}

func (h *wireGuardUsersHandler) serveBulkCreate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, 405, "method not allowed")
		return
	}
	if r.URL.RawPath != "" {
		writeError(w, 404, "invalid user route")
		return
	}
	owner, err := bulkQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery && r.URL.RawQuery == "" {
		writeError(w, 400, "unexpected query")
		return
	}
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return
	}
	proof, ok := serviceProof(w, r, h.origin, "users.write", true)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "users busy")
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(4 * time.Minute))
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute+30*time.Second)
	defer cancel()
	body, err := readBulkBody(r)
	if err != nil {
		writeError(w, 400, "invalid user request body")
		return
	}
	names, template, err := bulkCreateInput(body)
	if errors.Is(err, errL2TPAt) {
		writeError(w, 400, l2tpAtDetail)
		return
	}
	if err != nil {
		writeError(w, 400, "invalid create request")
		return
	}
	template.OwnerID = owner
	defer func() {
		clear(template.OpenVPNPassword)
		clear(template.AnyConnectPassword)
		clear(template.L2TPPassword)
	}()
	outcome, err := h.service.CreateBatch(ctx, proof.hash, names, template)
	if err != nil {
		if errors.Is(err, wgservice.ErrBusy) {
			w.Header().Set("Retry-After", "1")
			writeError(w, 503, "users busy")
			return
		}
		writeWGUsersFailure(w, err)
		return
	}
	ready := map[int64]bool{}
	if len(outcome.Created) > 0 && h.service.BulkCanObserveAcknowledgment(ctx, template) {
		ids := make([]int64, len(outcome.Created))
		for i, item := range outcome.Created {
			ids[i] = item.Account.ID
		}
		waitUntil := time.Now().Add(3 * time.Minute)
		retried := map[string]struct{}{}
		var lastRetry time.Time
		for {
			got, readyErr := h.service.BulkReady(ctx, proof.hash, ids, outcome.Since, template.Policy)
			if readyErr != nil {
				break
			}
			ready = map[int64]bool{}
			for _, id := range got {
				ready[id] = true
			}
			if len(got) == len(ids) || !time.Now().Before(waitUntil) || ctx.Err() != nil {
				break
			}
			if lastRetry.IsZero() || time.Since(lastRetry) >= 2*time.Second {
				missing := make([]int64, 0, len(ids))
				for _, id := range ids {
					if !ready[id] {
						missing = append(missing, id)
					}
				}
				lastRetry = time.Now()
				if _, retryErr := h.service.RequeueDeadCreates(ctx, proof.hash, missing, retried); retryErr != nil {
					break
				}
			}
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
			if ctx.Err() != nil {
				break
			}
		}
	}
	response := bulkCreateResponse{Skipped: len(outcome.Skipped), Errors: []bulkItemError{}, CreatedUserIDs: []int64{}, PendingUsers: []bulkItemError{}}
	for _, item := range outcome.Created {
		if ready[item.Account.ID] {
			response.Created++
			response.CreatedUserIDs = append(response.CreatedUserIDs, item.Account.ID)
			continue
		}
		id := item.Account.ID
		pending := bulkItemError{Username: item.Account.Username, UserID: &id, Message: "not acknowledged"}
		response.Errors = append(response.Errors, pending)
		response.PendingUsers = append(response.PendingUsers, pending)
	}
	for _, item := range outcome.Failed {
		response.Errors = append(response.Errors, bulkItemError{Username: item.Username, Message: item.Message})
	}
	writeJSON(w, 200, response)
}

func bulkQuery(raw string) (int64, error) {
	if raw == "" {
		return 0, nil
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return 0, err
	}
	if len(values) > 1 {
		return 0, wgservice.ErrInvalid
	}
	var owner int64
	for key, items := range values {
		if key != "reseller_id" || len(items) != 1 || items[0] == "" {
			return 0, wgservice.ErrInvalid
		}
		owner, err = strconv.ParseInt(items[0], 10, 64)
		if err != nil || owner < 1 || owner > 9007199254740991 {
			return 0, wgservice.ErrInvalid
		}
	}
	return owner, nil
}

func readBulkBody(r *http.Request) (bulkCreateBody, error) {
	var body bulkCreateBody
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || r.Body == nil {
		return body, wgservice.ErrInvalid
	}
	if r.ContentLength > 65536 {
		return body, wgservice.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 65537))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 65536 || !strictUnicodeJSON(raw) {
		return body, wgservice.ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err = wgCheckJSONValue(decoder, 0); err != nil {
		return body, wgservice.ErrInvalid
	}
	if _, err = decoder.Token(); err != io.EOF {
		return body, wgservice.ErrInvalid
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if strict.Decode(&body) != nil {
		return bulkCreateBody{}, wgservice.ErrInvalid
	}
	return body, nil
}

func bulkCreateInput(body bulkCreateBody) ([]string, wgservice.CreateInput, error) {
	if len(body.Template) == 0 || !json.Valid(body.Template) {
		return nil, wgservice.CreateInput{}, wgservice.ErrInvalid
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body.Template, &fields) != nil || fields == nil {
		return nil, wgservice.CreateInput{}, wgservice.ErrInvalid
	}
	delete(fields, "username")
	fields["username"] = json.RawMessage(`"batchuser"`)
	patch, err := wgUserPatch(fields)
	if err != nil {
		return nil, wgservice.CreateInput{}, err
	}
	template, err := wgCreateInput(patch)
	if err != nil {
		clear(patch.OpenVPNPassword)
		clear(patch.AnyConnectPassword)
		clear(patch.L2TPPassword)
		return nil, wgservice.CreateInput{}, err
	}
	var names []string
	switch {
	case len(body.Usernames) > 0 && body.Prefix == "" && body.Start == nil && body.Count == nil:
		names = append([]string(nil), body.Usernames...)
	case len(body.Usernames) == 0 && body.Prefix != "" && body.Start != nil && body.Count != nil:
		names, err = wgservice.BulkNames(body.Prefix, *body.Start, *body.Count)
		if err != nil {
			clear(template.OpenVPNPassword)
			clear(template.AnyConnectPassword)
			clear(template.L2TPPassword)
			return nil, wgservice.CreateInput{}, err
		}
	default:
		clear(template.OpenVPNPassword)
		clear(template.AnyConnectPassword)
		clear(template.L2TPPassword)
		return nil, wgservice.CreateInput{}, wgservice.ErrInvalid
	}
	if len(names) < 1 || len(names) > 500 {
		clear(template.OpenVPNPassword)
		clear(template.AnyConnectPassword)
		clear(template.L2TPPassword)
		return nil, wgservice.CreateInput{}, wgservice.ErrInvalid
	}
	return names, template, nil
}

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/cskwork/scopeweaver/db"
)

// OAST callback endpoint + API (pentest fork addition, #41).
//
//	ANY /oast/{token}/...   public, unauthenticated: records the hit (method,
//	                        path, query, headers subset, body ≤16KB, remote)
//	                        against the token's task and returns 200 "ok".
//	GET /api/tasks/{id}/oast            tokens + recent events
//	POST /api/tasks/{id}/oast/tokens    create a token manually
//	DELETE /api/tasks/{id}/oast/tokens/{token}
//
// The callback base URL shown to agents comes from the setting oast_base_url
// (e.g. "http://10.10.0.5:8787"); when empty agents get the path only.

const (
	settingOASTBaseURL = "oast_base_url"
	oastMaxBody        = 16 << 10
	oastMaxEvents      = 200
)

// oastPublicHit handles /oast/{token}[/...] hits from targets/OOB interactions.
func (s *Server) oastPublicHit(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/oast/")
	token, sub, _ := strings.Cut(rest, "/")
	token = strings.TrimSpace(token)
	if token == "" {
		iisStyleNotFound(w)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, oastMaxBody))
	if len(body) > oastMaxBody {
		body = body[:oastMaxBody]
	}
	headers := map[string]string{}
	for k, vs := range r.Header {
		if len(vs) > 0 {
			headers[k] = strings.Join(vs, ", ")
		}
	}
	hjson, _ := json.Marshal(headers)
	_, err := s.m.pg.RecordOASTEvent(token, r.Method, "/"+strings.TrimPrefix(sub, "/"), r.URL.RawQuery, string(hjson), string(body), r.RemoteAddr)
	if err != nil {
		// Unknown token: same bare 404 as the entrance camouflage (no oracle).
		iisStyleNotFound(w)
		return
	}
	_, _ = w.Write([]byte("ok"))
}

// oastTaskView returns the task's OAST tokens and most recent events.
func (s *Server) oastTaskView(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	tokens, err := s.m.pg.ListOASTTokens(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	events, err := s.m.pg.ListOASTEvents(taskID, "", 0, oastMaxEvents)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	base, _, _ := s.m.pg.GetSetting(settingOASTBaseURL)
	writeJSON(w, http.StatusOK, map[string]any{
		"tokens":   tokens,
		"events":   events,
		"base_url": strings.TrimRight(strings.TrimSpace(base), "/"),
	})
}

func (s *Server) oastTokenCreate(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Label string `json:"label"`
	}
	_ = decode(r, &req)
	tok, err := s.m.pg.CreateOASTToken(taskID, req.Label)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	base, _, _ := s.m.pg.GetSetting(settingOASTBaseURL)
	writeJSON(w, http.StatusOK, map[string]any{
		"token": tok,
		"url":   strings.TrimRight(strings.TrimSpace(base), "/") + "/oast/" + tok.Token,
	})
}

func (s *Server) oastTokenDelete(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	deleted, err := s.m.pg.DeleteOASTToken(taskID, r.PathValue("token"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

var _ = db.ErrOASTTokenUnknown

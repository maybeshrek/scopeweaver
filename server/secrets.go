package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/locale"
)

// Secrets vault HTTP API (pentest fork addition, #37).
//
//	GET    /api/tasks/{id}/secrets            masked list
//	POST   /api/tasks/{id}/secrets            add manual secret {kind,label,value}
//	POST   /api/tasks/{id}/secrets/{sid}/reveal  audited plaintext reveal
//	DELETE /api/tasks/{id}/secrets/{sid}      delete (audited)
//	GET    /api/tasks/{id}/secrets/audit      audit log
//	GET    /api/settings/secret-key           {configured}
//	POST   /api/settings/secret-key           {"key":"..."} | {"generate":true}
//	DELETE /api/settings/secret-key           clear persisted key (env still applies)

const maxSecretBodyBytes = 64 << 10

func writeSecretError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrSecretKeyMissing):
		writeError(w, http.StatusServiceUnavailable, err)
	case errors.Is(err, db.ErrSecretNotFound):
		writeError(w, http.StatusNotFound, err)
	case errors.Is(err, db.ErrSecretValueEmpty), errors.Is(err, db.ErrSecretKindInvalid):
		writeError(w, http.StatusBadRequest, err)
	default:
		writeError(w, http.StatusBadRequest, err)
	}
}

func (s *Server) taskSecretsList(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	items, err := s.m.pg.ListSecrets(taskID)
	if err != nil {
		writeSecretError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secrets":        items,
		"key_configured": s.m.pg.SecretKeyConfigured(),
	})
}

func (s *Server) taskSecretsCreate(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	r.Body = http.MaxBytesReader(w, r.Body, maxSecretBodyBytes)
	var req struct {
		Kind  string `json:"kind"`
		Label string `json:"label"`
		Value string `json:"value"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	res, err := s.m.pg.CreateSecret(taskID, req.Kind, req.Label, req.Value, "user")
	if err != nil {
		writeSecretError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) taskSecretReveal(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	sid, ok := pathInt(r, "sid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad secret id")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	plain, meta, err := s.m.pg.RevealSecret(taskID, sid, "user")
	if err != nil {
		writeSecretError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": plain, "secret": meta})
}

func (s *Server) taskSecretDelete(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	sid, ok := pathInt(r, "sid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad secret id")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	deleted, err := s.m.pg.DeleteSecret(taskID, sid, "user")
	if err != nil {
		writeSecretError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func (s *Server) taskSecretsAudit(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	rows, err := s.m.pg.ListSecretAudit(taskID, limit)
	if err != nil {
		writeSecretError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit": rows})
}

func (s *Server) getSecretKeyStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"configured": s.m.pg.SecretKeyConfigured()})
}

func (s *Server) setSecretKey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSecretBodyBytes)
	var req struct {
		Key      string `json:"key"`
		Generate bool   `json:"generate"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	key := strings.TrimSpace(req.Key)
	generated := req.Generate || key == ""
	if generated {
		gen, err := db.GenerateSecretKeyValue()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, locale.ErrorMessage(locale.ServerDefault(), err))
			return
		}
		key = gen
	}
	if err := s.m.pg.SetSecretKey(key); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	// Return a generated key ONCE so the operator can back it up; a custom key is
	// not echoed back. The value is never written to logs.
	resp := map[string]any{"configured": true, "generated": generated}
	if generated {
		resp["key"] = key
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) clearSecretKey(w http.ResponseWriter, r *http.Request) {
	if err := s.m.pg.ClearSecretKey(); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": s.m.pg.SecretKeyConfigured()})
}

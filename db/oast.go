package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"github.com/cskwork/scopeweaver/locale"
	"time"
)

// Out-of-band (OAST) callback store (pentest fork addition, #41).
//
// The platform exposes a public unauthenticated endpoint /oast/{token} that
// records any hit (method, path, query, headers, body, remote address) against
// a per-task token. Agents create tokens with oast_create and read hits with
// oast_poll; the callback URL is built from the oast_base_url setting.

// OASTToken is a callback token bound to one task.
type OASTToken struct {
	Token     string    `json:"token"`
	TaskID    int64     `json:"task_id"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
}

// OASTEvent is one recorded callback hit.
type OASTEvent struct {
	ID         int64     `json:"id"`
	Token      string    `json:"token"`
	TaskID     int64     `json:"task_id,omitempty"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Query      string    `json:"query"`
	Headers    string    `json:"headers"` // JSON object of captured headers
	Body       string    `json:"body"`
	RemoteAddr string    `json:"remote_addr"`
	CreatedAt  time.Time `json:"created_at"`
}

var ErrOASTTokenUnknown = locale.NewError("unknown OAST token")

// NewOASTTokenValue returns a fresh random 24-hex-char token.
func NewOASTTokenValue() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CreateOASTToken allocates a new callback token for the task.
func (d *DB) CreateOASTToken(taskID int64, label string) (*OASTToken, error) {
	if taskID <= 0 {
		return nil, locale.NewError("task id is required")
	}
	tok, err := NewOASTTokenValue()
	if err != nil {
		return nil, err
	}
	if len(label) > 200 {
		label = label[:200]
	}
	if _, err := d.Exec(`INSERT INTO oast_tokens(token, task_id, label) VALUES($1,$2,$3)`, tok, taskID, label); err != nil {
		return nil, err
	}
	return &OASTToken{Token: tok, TaskID: taskID, Label: label, CreatedAt: time.Now()}, nil
}

// ListOASTTokens returns the task's tokens (newest first).
func (d *DB) ListOASTTokens(taskID int64) ([]OASTToken, error) {
	rows, err := d.Query(`SELECT token, task_id, label, created_at FROM oast_tokens WHERE task_id=$1 ORDER BY created_at DESC LIMIT 200`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OASTToken{}
	for rows.Next() {
		var t OASTToken
		if err := rows.Scan(&t.Token, &t.TaskID, &t.Label, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RecordOASTEvent stores a callback hit for a known token. Returns
// ErrOASTTokenUnknown when the token does not exist.
func (d *DB) RecordOASTEvent(token, method, path, query, headersJSON, body, remote string) (*OASTEvent, error) {
	var taskID int64
	err := d.QueryRow(`SELECT task_id FROM oast_tokens WHERE token=$1`, token).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOASTTokenUnknown
	}
	if err != nil {
		return nil, err
	}
	if len(body) > 16<<10 {
		body = body[:16<<10]
	}
	if headersJSON == "" {
		headersJSON = "{}"
	}
	var id int64
	var createdAt time.Time
	err = d.QueryRow(`INSERT INTO oast_events(token, task_id, method, path, query, headers, body, remote_addr)
VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id, created_at`,
		token, taskID, method, path, query, headersJSON, body, remote).Scan(&id, &createdAt)
	if err != nil {
		return nil, err
	}
	ev := &OASTEvent{ID: id, Token: token, TaskID: taskID, Method: method, Path: path, Query: query, Headers: headersJSON, Body: body, RemoteAddr: remote, CreatedAt: createdAt}
	return ev, nil
}

// ListOASTEvents returns recorded hits for a task, optionally filtered by token
// and only ids greater than sinceID (incremental polling).
func (d *DB) ListOASTEvents(taskID int64, token string, sinceID int64, limit int) ([]OASTEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `SELECT id, token, COALESCE(task_id,0), method, path, query, COALESCE(headers::text,'{}'), body, remote_addr, created_at
FROM oast_events WHERE task_id=$1`
	args := []any{taskID}
	if token != "" {
		args = append(args, token)
		q += ` AND token=$` + itoa(int64(len(args)))
	}
	if sinceID > 0 {
		args = append(args, sinceID)
		q += ` AND id>$` + itoa(int64(len(args)))
	}
	args = append(args, limit)
	q += ` ORDER BY id ASC LIMIT $` + itoa(int64(len(args)))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OASTEvent{}
	for rows.Next() {
		var e OASTEvent
		if err := rows.Scan(&e.ID, &e.Token, &e.TaskID, &e.Method, &e.Path, &e.Query, &e.Headers, &e.Body, &e.RemoteAddr, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteOASTToken removes a token (recorded events stay for audit).
func (d *DB) DeleteOASTToken(taskID int64, token string) (bool, error) {
	res, err := d.Exec(`DELETE FROM oast_tokens WHERE token=$1 AND task_id=$2`, token, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

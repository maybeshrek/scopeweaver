package db

import (
	"database/sql"
	"errors"
	"github.com/cskwork/scopeweaver/locale"
	"time"
)

// Scope-expansion audit queue (pentest fork addition, #11/#12).
//
// Rows are written by the add_task_scope tool when an LLM/deterministic audit
// cannot approve immediately (ask_human) or rejects the request. A human
// decision later moves a pending row to approved (which materializes the scope
// entry) or rejected. Rows never enter task_scope or coverage unless approved.

// ScopePending is one queued scope-expansion request.
type ScopePending struct {
	ID            int64      `json:"id"`
	TaskID        int64      `json:"task_id"`
	Kind          string     `json:"kind"`
	Value         string     `json:"value"`
	Reason        string     `json:"reason"`
	Evidence      string     `json:"evidence"`
	Candidate     string     `json:"candidate"`
	Port          *int       `json:"port,omitempty"`
	ArtifactID    string     `json:"artifact_id,omitempty"`
	IntentID      *int64     `json:"intent_id,omitempty"`
	Status        string     `json:"status"`
	Verdict       string     `json:"verdict"`
	VerdictReason string     `json:"verdict_reason"`
	DecidedBy     string     `json:"decided_by,omitempty"`
	DecidedAt     *time.Time `json:"decided_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

const scopePendingCols = `id, task_id, kind, value, reason, evidence, candidate, port, artifact_id, intent_id, status, verdict, verdict_reason, decided_by, decided_at, created_at`

func scanScopePending(sc interface{ Scan(...any) error }) (*ScopePending, error) {
	var p ScopePending
	var port sql.NullInt64
	var intent sql.NullInt64
	var decided sql.NullTime
	var decidedBy sql.NullString
	if err := sc.Scan(&p.ID, &p.TaskID, &p.Kind, &p.Value, &p.Reason, &p.Evidence, &p.Candidate,
		&port, &p.ArtifactID, &intent, &p.Status, &p.Verdict, &p.VerdictReason, &decidedBy, &decided, &p.CreatedAt); err != nil {
		return nil, err
	}
	if port.Valid {
		v := int(port.Int64)
		p.Port = &v
	}
	if intent.Valid {
		v := intent.Int64
		p.IntentID = &v
	}
	if decidedBy.Valid {
		p.DecidedBy = decidedBy.String
	}
	if decided.Valid {
		t := decided.Time
		p.DecidedAt = &t
	}
	return &p, nil
}

// CreateScopePending records a scope-expansion audit row. status must be
// "pending" (ask_human), "approved" or "rejected".
func (d *DB) CreateScopePending(taskID int64, kind, value, reason, evidence, candidate string, port int,
	artifactID string, intentID int64, status, verdict, verdictReason string) (*ScopePending, error) {
	if taskID <= 0 {
		return nil, locale.NewError("task id is required")
	}
	switch status {
	case "pending", "approved", "rejected":
	default:
		status = "pending"
	}
	var portArg, intentArg any
	if port > 0 {
		portArg = port
	}
	if intentID > 0 {
		intentArg = intentID
	}
	var decidedBy string
	var decidedAt any
	if status != "pending" {
		decidedBy = "scope-auditor"
		decidedAt = time.Now()
	}
	var id int64
	err := d.QueryRow(`INSERT INTO scope_pending(task_id, kind, value, reason, evidence, candidate, port, artifact_id, intent_id, status, verdict, verdict_reason, decided_by, decided_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id`,
		taskID, kind, value, reason, evidence, candidate, portArg, artifactID, intentArg, status, verdict, verdictReason, decidedBy, decidedAt).Scan(&id)
	if err != nil {
		return nil, err
	}
	return d.GetScopePending(taskID, id)
}

// GetScopePending returns one row scoped to its task.
func (d *DB) GetScopePending(taskID, id int64) (*ScopePending, error) {
	p, err := scanScopePending(d.QueryRow(`SELECT `+scopePendingCols+` FROM scope_pending WHERE id=$1 AND task_id=$2`, id, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

// ListScopePending returns queued rows for a task; status "" = all statuses.
func (d *DB) ListScopePending(taskID int64, status string) ([]ScopePending, error) {
	q := `SELECT ` + scopePendingCols + ` FROM scope_pending WHERE task_id=$1`
	args := []any{taskID}
	if status != "" {
		q += ` AND status=$2`
		args = append(args, status)
	}
	q += ` ORDER BY id DESC LIMIT 500`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScopePending{}
	for rows.Next() {
		p, err := scanScopePending(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// DecideScopePending moves a pending row to approved/rejected. Only pending
// rows can be decided (a second decision returns an error).
func (d *DB) DecideScopePending(taskID, id int64, approve bool, actor, note string) (*ScopePending, error) {
	status, verdict := "rejected", "reject"
	if approve {
		status, verdict = "approved", "approve"
	}
	if actor == "" {
		actor = "user"
	}
	var newID int64
	err := d.QueryRow(`UPDATE scope_pending SET status=$1, verdict=$2, verdict_reason=$3, decided_by=$4, decided_at=now()
WHERE id=$5 AND task_id=$6 AND status='pending' RETURNING id`, status, verdict, note, actor, id, taskID).Scan(&newID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, locale.NewError("pending scope request not found or already decided")
	}
	if err != nil {
		return nil, err
	}
	return d.GetScopePending(taskID, newID)
}

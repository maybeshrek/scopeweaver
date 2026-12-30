package db

import (
	"database/sql"
	"errors"
	"github.com/cskwork/scopeweaver/locale"
	"time"
)

// Task execution windows (pentest fork addition, #43).
//
// A window restricts when a task may run. The scheduler ticks every interval:
// outside the window a running task is paused (PausedByWindow=true), inside the
// window it is resumed — user-paused tasks are never auto-resumed because the
// flag is only set when the platform paused them. Window times use the server's
// local clock and weekdays are 0=Sunday … 6=Saturday (Go time.Weekday).

// TaskWindow is one task's execution window. Zero/empty parts mean "unbounded".
type TaskWindow struct {
	TaskID         int64      `json:"task_id"`
	Enabled        bool       `json:"enabled"`
	StartAt        *time.Time `json:"start_at,omitempty"`
	EndAt          *time.Time `json:"end_at,omitempty"`
	Weekdays       []int      `json:"weekdays,omitempty"`
	DayStartMin    int        `json:"day_start_min"`
	DayEndMin      int        `json:"day_end_min"`
	PausedByWindow bool       `json:"paused_by_window"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

var ErrTaskWindowInvalid = locale.NewError("invalid task window")

func normalizeWindow(w *TaskWindow) error {
	if w.TaskID <= 0 {
		return ErrTaskWindowInvalid
	}
	if w.DayStartMin < 0 || w.DayStartMin > 1439 || w.DayEndMin < 0 || w.DayEndMin > 1439 {
		return locale.NewError("day_start_min/day_end_min must be within 0..1439")
	}
	if w.StartAt != nil && w.EndAt != nil && !w.EndAt.After(*w.StartAt) {
		return locale.NewError("end_at must be after start_at")
	}
	seen := map[int]bool{}
	out := w.Weekdays[:0]
	for _, d := range w.Weekdays {
		if d < 0 || d > 6 {
			return locale.NewError("weekdays must be 0 (Sunday) .. 6 (Saturday)")
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	w.Weekdays = out
	return nil
}

// SetTaskWindow creates or replaces a task's window.
func (d *DB) SetTaskWindow(w TaskWindow) (*TaskWindow, error) {
	if err := normalizeWindow(&w); err != nil {
		return nil, err
	}
	_, err := d.Exec(`INSERT INTO task_windows(task_id, enabled, start_at, end_at, weekdays, day_start_min, day_end_min)
VALUES($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (task_id) DO UPDATE SET enabled=EXCLUDED.enabled, start_at=EXCLUDED.start_at, end_at=EXCLUDED.end_at,
  weekdays=EXCLUDED.weekdays, day_start_min=EXCLUDED.day_start_min, day_end_min=EXCLUDED.day_end_min, updated_at=now()`,
		w.TaskID, w.Enabled, w.StartAt, w.EndAt, w.Weekdays, w.DayStartMin, w.DayEndMin)
	if err != nil {
		return nil, err
	}
	return d.GetTaskWindow(w.TaskID)
}

// GetTaskWindow returns the task's window, or nil when none is configured.
func (d *DB) GetTaskWindow(taskID int64) (*TaskWindow, error) {
	w := &TaskWindow{TaskID: taskID}
	var start, end sql.NullTime
	var wd string
	err := d.QueryRow(`SELECT enabled, start_at, end_at, COALESCE(array_to_string(weekdays, ','),''), day_start_min, day_end_min, paused_by_window, updated_at
FROM task_windows WHERE task_id=$1`, taskID).Scan(&w.Enabled, &start, &end, &wd, &w.DayStartMin, &w.DayEndMin, &w.PausedByWindow, &w.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if start.Valid {
		t := start.Time
		w.StartAt = &t
	}
	if end.Valid {
		t := end.Time
		w.EndAt = &t
	}
	w.Weekdays = parseIntCSV(wd)
	return w, nil
}

func parseIntCSV(s string) []int {
	if s == "" {
		return nil
	}
	out := []int{}
	n := 0
	neg := false
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if neg {
				n = -n
			}
			out = append(out, n)
			n, neg = 0, false
			continue
		}
		if s[i] == '-' {
			neg = true
			continue
		}
		if s[i] >= '0' && s[i] <= '9' {
			n = n*10 + int(s[i]-'0')
		}
	}
	return out
}

// ListTaskWindows returns all configured windows.
func (d *DB) ListTaskWindows() ([]TaskWindow, error) {
	rows, err := d.Query(`SELECT task_id, enabled, start_at, end_at, COALESCE(array_to_string(weekdays, ','),''), day_start_min, day_end_min, paused_by_window, updated_at FROM task_windows ORDER BY task_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskWindow{}
	for rows.Next() {
		var w TaskWindow
		var start, end sql.NullTime
		var wd string
		if err := rows.Scan(&w.TaskID, &w.Enabled, &start, &end, &wd, &w.DayStartMin, &w.DayEndMin, &w.PausedByWindow, &w.UpdatedAt); err != nil {
			return nil, err
		}
		if start.Valid {
			t := start.Time
			w.StartAt = &t
		}
		if end.Valid {
			t := end.Time
			w.EndAt = &t
		}
		w.Weekdays = parseIntCSV(wd)
		out = append(out, w)
	}
	return out, rows.Err()
}

// SetTaskWindowPausedByWindow records whether the platform paused this task
// because it left its execution window.
func (d *DB) SetTaskWindowPausedByWindow(taskID int64, paused bool) error {
	_, err := d.Exec(`UPDATE task_windows SET paused_by_window=$2 WHERE task_id=$1`, taskID, paused)
	return err
}

// DeleteTaskWindow removes a task's window.
func (d *DB) DeleteTaskWindow(taskID int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM task_windows WHERE task_id=$1`, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

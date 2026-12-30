package db

import (
	"github.com/cskwork/scopeweaver/locale"
)

// Task priority queue (pentest fork addition, #44).
//
// Queued tasks are normally admitted FIFO (queued_at). A non-zero priority
// makes admission pick higher-priority tasks first; ties fall back to FIFO.
// Priority lives in its own table so the Task scan/insert paths are untouched.
// Range is clamped to [-1000, 1000]; 0 is the default (normal FIFO).

const (
	TaskPriorityMin = -1000
	TaskPriorityMax = 1000
)

// SetTaskPriority sets (or clears, with 0) the queue priority of a task.
func (d *DB) SetTaskPriority(taskID int64, priority int) error {
	if taskID <= 0 {
		return locale.NewError("task id is required")
	}
	if priority < TaskPriorityMin {
		priority = TaskPriorityMin
	}
	if priority > TaskPriorityMax {
		priority = TaskPriorityMax
	}
	if priority == 0 {
		_, err := d.Exec(`DELETE FROM task_priorities WHERE task_id=$1`, taskID)
		return err
	}
	_, err := d.Exec(`INSERT INTO task_priorities(task_id, priority) VALUES($1,$2)
ON CONFLICT (task_id) DO UPDATE SET priority=EXCLUDED.priority, updated_at=now()`, taskID, priority)
	return err
}

// GetTaskPriority returns the task's queue priority (0 when unset).
func (d *DB) GetTaskPriority(taskID int64) (int, error) {
	var p int
	err := d.QueryRow(`SELECT priority FROM task_priorities WHERE task_id=$1`, taskID).Scan(&p)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return 0, nil
		}
		return 0, err
	}
	return p, nil
}

// ListTaskPriorities returns taskID -> priority for all tasks that have one.
func (d *DB) ListTaskPriorities() (map[int64]int, error) {
	rows, err := d.Query(`SELECT task_id, priority FROM task_priorities`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var p int
		if err := rows.Scan(&id, &p); err != nil {
			return nil, err
		}
		out[id] = p
	}
	return out, rows.Err()
}

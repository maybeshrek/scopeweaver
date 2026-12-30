package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cskwork/scopeweaver/agent"
	"github.com/cskwork/scopeweaver/db"
)

// Task execution windows + priority queue API and scheduler logic
// (pentest fork additions #43 and #44).

// taskWindowActiveAt reports whether a task may run at `now` given its window.
// Zero/empty window parts mean "unbounded". Weekdays use Go numbering
// (0=Sunday..6=Saturday). A same-day daily interval is [start, end); when
// end < start the interval crosses midnight (active on an allowed day from
// start to 24:00 and on the day after an allowed day from 00:00 to end).
func taskWindowActiveAt(w *db.TaskWindow, now time.Time) bool {
	if w == nil || !w.Enabled {
		return true
	}
	if w.StartAt != nil && now.Before(*w.StartAt) {
		return false
	}
	if w.EndAt != nil && now.After(*w.EndAt) {
		return false
	}
	weekdayAllowed := func(d int) bool {
		if len(w.Weekdays) == 0 {
			return true
		}
		for _, x := range w.Weekdays {
			if x == d {
				return true
			}
		}
		return false
	}
	mins := now.Hour()*60 + now.Minute()
	today := int(now.Weekday())
	yesterday := (today + 6) % 7
	start, end := w.DayStartMin, w.DayEndMin
	switch {
	case start == 0 && end == 0:
		return weekdayAllowed(today)
	case end > start:
		return weekdayAllowed(today) && mins >= start && mins < end
	case end < start:
		return (weekdayAllowed(today) && mins >= start) || (weekdayAllowed(yesterday) && mins < end)
	default: // start == end != 0: full day on allowed weekdays
		return weekdayAllowed(today)
	}
}

// applyTaskWindows enforces execution windows: tasks outside their window are
// paused (paused_by_window=true) and tasks the platform paused are resumed when
// the window opens again. Tasks the user paused are never auto-resumed.
func (sc *Scheduler) applyTaskWindows() {
	if sc == nil || sc.pg == nil || sc.s == nil {
		return
	}
	wins, err := sc.pg.ListTaskWindows()
	if err != nil || len(wins) == 0 {
		return
	}
	now := time.Now()
	for i := range wins {
		w := &wins[i]
		t, ok := sc.s.m.Task(strconv.FormatInt(w.TaskID, 10))
		if !ok {
			continue
		}
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			continue
		}
		if !taskWindowActiveAt(w, now) {
			if lifecycle.Paused || lifecycle.Queued || sc.s.engine.IsPaused(t.ID) {
				continue
			}
			cause := agent.Causef("outside_window", "Outside the task execution window",
				"The scheduler paused this task because the current time is outside its configured execution window; it resumes automatically when the window opens.")
			if _, err := sc.s.applyTaskControlWithCause(t, "pause", cause); err == nil {
				_ = sc.pg.SetTaskWindowPausedByWindow(w.TaskID, true)
			}
			continue
		}
		if w.PausedByWindow && lifecycle.Paused {
			if _, err := sc.s.applyTaskControlWithCause(t, "resume", nil); err == nil {
				_ = sc.pg.SetTaskWindowPausedByWindow(w.TaskID, false)
			}
		} else if w.PausedByWindow && !lifecycle.Paused {
			_ = sc.pg.SetTaskWindowPausedByWindow(w.TaskID, false)
		}
	}
}

// --- HTTP API ---

func (s *Server) taskWindowGet(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	win, err := s.m.pg.GetTaskWindow(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"window": win})
}

func parseWindowTime(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return &t
	}
	return nil
}

func (s *Server) taskWindowSet(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var req struct {
		Enabled     *bool    `json:"enabled"`
		StartAt     string   `json:"start_at"`
		EndAt       string   `json:"end_at"`
		Weekdays    []int    `json:"weekdays"`
		DayStartMin *int     `json:"day_start_min"`
		DayEndMin   *int     `json:"day_end_min"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	win := db.TaskWindow{TaskID: taskID, Enabled: true}
	if req.Enabled != nil {
		win.Enabled = *req.Enabled
	}
	win.StartAt = parseWindowTime(req.StartAt)
	win.EndAt = parseWindowTime(req.EndAt)
	win.Weekdays = req.Weekdays
	if req.DayStartMin != nil {
		win.DayStartMin = *req.DayStartMin
	}
	if req.DayEndMin != nil {
		win.DayEndMin = *req.DayEndMin
	}
	updated, err := s.m.pg.SetTaskWindow(win)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"window": updated})
}

func (s *Server) taskWindowDelete(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	deleted, err := s.m.pg.DeleteTaskWindow(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func (s *Server) taskPriorityGet(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	p, err := s.m.pg.GetTaskPriority(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"priority": p})
}

func (s *Server) taskPrioritySet(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Priority int `json:"priority"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.m.pg.SetTaskPriority(taskID, req.Priority); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	p, _ := s.m.pg.GetTaskPriority(taskID)
	writeJSON(w, http.StatusOK, map[string]any{"priority": p})
}

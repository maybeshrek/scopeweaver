package server

import (
	"testing"
	"time"

	"github.com/cskwork/scopeweaver/db"
)

func TestTaskWindowActiveAt(t *testing.T) {
	// 2026-12-30 is a Wednesday (3).
	wed10 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.Local)
	wed23 := time.Date(2026, 12, 30, 23, 0, 0, 0, time.Local)
	thu01 := time.Date(2026, 12, 31, 1, 0, 0, 0, time.Local)

	if !taskWindowActiveAt(nil, wed10) {
		t.Error("nil window must be always active")
	}
	if !taskWindowActiveAt(&db.TaskWindow{Enabled: false, Weekdays: []int{0}}, wed10) {
		t.Error("disabled window must be always active")
	}
	// Weekday restriction: Wednesday allowed, Thursday not.
	w := &db.TaskWindow{Enabled: true, Weekdays: []int{3}}
	if !taskWindowActiveAt(w, wed10) || taskWindowActiveAt(w, thu01) {
		t.Error("weekday restriction failed")
	}
	// Same-day window 09:00-18:00.
	w = &db.TaskWindow{Enabled: true, DayStartMin: 9 * 60, DayEndMin: 18 * 60}
	if !taskWindowActiveAt(w, wed10) || taskWindowActiveAt(w, wed23) {
		t.Error("same-day window failed")
	}
	// Cross-midnight 22:00-02:00: active Wed 23:00 and Thu 01:00, inactive Wed 10:00.
	w = &db.TaskWindow{Enabled: true, DayStartMin: 22 * 60, DayEndMin: 2 * 60}
	if !taskWindowActiveAt(w, wed23) || !taskWindowActiveAt(w, thu01) || taskWindowActiveAt(w, wed10) {
		t.Error("cross-midnight window failed")
	}
	// Cross-midnight with weekday=Wednesday: Wed 23:00 active, Thu 01:00 active (carry-over), Fri 01:00 inactive.
	w = &db.TaskWindow{Enabled: true, Weekdays: []int{3}, DayStartMin: 22 * 60, DayEndMin: 2 * 60}
	fri01 := time.Date(2027, 1, 1, 1, 0, 0, 0, time.Local)
	if !taskWindowActiveAt(w, wed23) || !taskWindowActiveAt(w, thu01) || taskWindowActiveAt(w, fri01) {
		t.Error("cross-midnight + weekday carry-over failed")
	}
	// Absolute start/end bounds.
	start := wed10
	end := wed10.Add(2 * time.Hour)
	w = &db.TaskWindow{Enabled: true, StartAt: &start, EndAt: &end}
	if taskWindowActiveAt(w, wed10.Add(-time.Minute)) || !taskWindowActiveAt(w, wed10.Add(time.Hour)) || taskWindowActiveAt(w, wed10.Add(3*time.Hour)) {
		t.Error("absolute bounds failed")
	}
}

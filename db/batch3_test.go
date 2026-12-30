package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestTaskPriorityDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("priority test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	if p, err := d.GetTaskPriority(task.ID); err != nil || p != 0 {
		t.Fatalf("default priority: %d err=%v", p, err)
	}
	if err := d.SetTaskPriority(task.ID, 50); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.GetTaskPriority(task.ID); p != 50 {
		t.Fatalf("priority=%d want 50", p)
	}
	m, err := d.ListTaskPriorities()
	if err != nil || m[task.ID] != 50 {
		t.Fatalf("list priorities: %v err=%v", m[task.ID], err)
	}
	if err := d.SetTaskPriority(task.ID, 0); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.GetTaskPriority(task.ID); p != 0 {
		t.Fatalf("cleared priority=%d want 0", p)
	}
}

func TestTaskWindowDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("window test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	w, err := d.SetTaskWindow(TaskWindow{TaskID: task.ID, Enabled: true, Weekdays: []int{1, 3}, DayStartMin: 9 * 60, DayEndMin: 18 * 60})
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Weekdays) != 2 || w.Weekdays[0] != 1 || w.DayStartMin != 540 {
		t.Fatalf("window roundtrip: %+v", w)
	}
	if _, err := d.SetTaskWindow(TaskWindow{TaskID: task.ID, Enabled: true, Weekdays: []int{9}}); err == nil {
		t.Fatal("invalid weekday must fail")
	}
	if _, err := d.SetTaskWindow(TaskWindow{TaskID: task.ID, Enabled: true, DayStartMin: -1}); err == nil {
		t.Fatal("invalid minutes must fail")
	}
	if err := d.SetTaskWindowPausedByWindow(task.ID, true); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetTaskWindow(task.ID)
	if err != nil || !got.PausedByWindow {
		t.Fatalf("paused_by_window not persisted: %+v err=%v", got, err)
	}
	wins, err := d.ListTaskWindows()
	if err != nil || len(wins) == 0 {
		t.Fatalf("list windows: %v err=%v", len(wins), err)
	}
	ok, err := d.DeleteTaskWindow(task.ID)
	if err != nil || !ok {
		t.Fatalf("delete window: %v err=%v", ok, err)
	}
	if w, _ := d.GetTaskWindow(task.ID); w != nil {
		t.Fatalf("window still present: %+v", w)
	}
}

func TestOASTDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("oast test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	tok, err := d.CreateOASTToken(task.ID, "ssrf probe")
	if err != nil || len(tok.Token) != 24 {
		t.Fatalf("token: %+v err=%v", tok, err)
	}
	ev, err := d.RecordOASTEvent(tok.Token, "GET", "/x", "a=1", `{"User-Agent":"t"}`, "hello", "10.0.0.5:1234")
	if err != nil || ev.TaskID != task.ID {
		t.Fatalf("record event: %+v err=%v", ev, err)
	}
	if _, err := d.RecordOASTEvent("nope", "GET", "/", "", "", "", ""); err != ErrOASTTokenUnknown {
		t.Fatalf("unknown token err=%v", err)
	}
	evs, err := d.ListOASTEvents(task.ID, tok.Token, 0, 10)
	if err != nil || len(evs) != 1 || evs[0].RemoteAddr == "" || !strings.Contains(evs[0].Headers, "User-Agent") {
		t.Fatalf("events: %+v err=%v", evs, err)
	}
	if evs2, _ := d.ListOASTEvents(task.ID, "", ev.ID, 10); len(evs2) != 0 {
		t.Fatalf("since_id should skip older events, got %d", len(evs2))
	}
	toks, err := d.ListOASTTokens(task.ID)
	if err != nil || len(toks) != 1 {
		t.Fatalf("tokens: %+v err=%v", toks, err)
	}
	if del, err := d.DeleteOASTToken(task.ID, tok.Token); err != nil || !del {
		t.Fatalf("delete token: %v err=%v", del, err)
	}
}

func TestFindingFamilyQuotaDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("family quota test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	_ = d.SetSetting(SettingFindingFamilyQuota, "1")
	t.Cleanup(func() { _ = d.SetSetting(SettingFindingFamilyQuota, "0") })

	expID := task.ExplorationID
	store := d.Exploration(expID)
	ctx := context.Background()
	base := RecordFindingInput{TaskID: task.ID, ExplorationID: expID, VulnClass: "XSS", Name: "XSS", Severity: "high",
		Summary: "first", Evidence: "poc", Worker: "worker", FamilyKey: "login-xss-2026"}
	if _, err := store.RecordFinding(ctx, base); err != nil {
		t.Fatal(err)
	}
	second := base
	second.Summary = "second same family"
	second.Endpoint = "/other"
	if _, err := store.RecordFinding(ctx, second); err == nil {
		t.Fatal("second finding must be refused by family quota=1")
	} else if !strings.Contains(err.Error(), "family") {
		t.Fatalf("unexpected quota error: %v", err)
	}
	second.OverrideReason = "separate admin login form, needs its own report"
	if _, err := store.RecordFinding(ctx, second); err != nil {
		t.Fatalf("override_reason must bypass quota: %v", err)
	}
	_ = time.Now
}

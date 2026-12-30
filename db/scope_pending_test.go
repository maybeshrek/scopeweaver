package db

import "testing"

func TestScopePendingDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("scope pending test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	p, err := d.CreateScopePending(task.ID, "subdomain", "api.example.test", "linked from app", "https://app.example.test", "api.example.test:443", 443, "", 0, "pending", "ask_human", "evidence unclear")
	if err != nil {
		t.Fatal(err)
	}
	if p.Status != "pending" || p.Port == nil || *p.Port != 443 {
		t.Fatalf("unexpected pending row: %+v", p)
	}
	list, err := d.ListScopePending(task.ID, "pending")
	if err != nil || len(list) != 1 || list[0].ID != p.ID {
		t.Fatalf("list: %+v err=%v", list, err)
	}
	upd, err := d.DecideScopePending(task.ID, p.ID, true, "user", "ok")
	if err != nil || upd.Status != "approved" || upd.DecidedBy != "user" {
		t.Fatalf("decide: %+v err=%v", upd, err)
	}
	if _, err := d.DecideScopePending(task.ID, p.ID, false, "user", ""); err == nil {
		t.Fatal("second decision must fail")
	}
	// Pending rows never enter task_scope unless approved via the server path.
	scopes, err := d.Assets().ListTaskScope(task.ID)
	if err != nil || len(scopes) != 0 {
		t.Fatalf("scope must not be materialized by DecideScopePending: %+v err=%v", scopes, err)
	}
}

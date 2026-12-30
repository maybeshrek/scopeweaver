package db

import (
	"context"
	"testing"
)

func nil2ctx() context.Context { return context.Background() }

func TestNormalizeEndpoint(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://app.example.test/api/v1/users/123/profile?x=1", "/api/v1/users/{id}/profile"},
		{"/api/v1/users/550e8400-e29b-41d4-a716-446655440000", "/api/v1/users/{id}"},
		{"POST /login/", "/login"},
		{"/a//b/", "/a/b"},
		{"", ""},
		{"/", "/"},
		{"app.example.test/api/orders/42", "/api/orders/{id}"},
		{"/api/files/abcdef0123456789abcdef", "/api/files/{id}"},
		{"/admin/panel?debug=1#frag", "/admin/panel"},
	}
	for _, c := range cases {
		if got := NormalizeEndpoint(c.in); got != c.want {
			t.Errorf("NormalizeEndpoint(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRootCauseSignature(t *testing.T) {
	a := RootCauseSignature("XSS", "https://x.test/search?q=1", "q", "reflected")
	b := RootCauseSignature("xss", "/search", "Q", "reflected")
	if a == "" || a != b {
		t.Fatalf("signature not stable across normalized variants: %q vs %q", a, b)
	}
	c := RootCauseSignature("XSS", "/search", "id", "reflected")
	if a == c {
		t.Fatal("different param must change signature")
	}
	d := RootCauseSignature("SQLi", "/search", "q", "reflected")
	if a == d {
		t.Fatal("different vulnclass must change signature")
	}
	if RootCauseSignature("XSS", "", "", "") != "" {
		t.Fatal("empty route/param/kindTag should disable dedupe")
	}
}

func TestFindingDedupeDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("dedupe test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	expID := task.ExplorationID
	store := d.Exploration(expID)

	in := RecordFindingInput{
		TaskID: task.ID, ExplorationID: expID, VulnClass: "XSS", Name: "Reflected XSS",
		Severity: "high", Summary: "q reflects", Evidence: "poc", Worker: "worker",
		Endpoint: "https://app.example.test/search?q=1", Param: "q", KindTag: "reflected",
	}
	first, err := store.RecordFinding(nil2ctx(), in)
	if err != nil {
		t.Fatal(err)
	}
	if first.Duplicate || first.RootCauseSig == "" {
		t.Fatalf("first finding unexpected: %+v", first)
	}
	in.Summary = "same sink on /search again"
	second, err := store.RecordFinding(nil2ctx(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Duplicate || second.DupOf != first.FindingID || second.InstanceID == 0 || second.FindingID != first.FindingID {
		t.Fatalf("expected duplicate instance: %+v", second)
	}
	insts, err := d.ListFindingInstances(first.FindingID)
	if err != nil || len(insts) != 1 || insts[0].Param != "q" {
		t.Fatalf("instances=%+v err=%v", insts, err)
	}
	in.ForceNew = true
	third, err := store.RecordFinding(nil2ctx(), in)
	if err != nil || third.Duplicate || third.FindingID == first.FindingID {
		t.Fatalf("force_new should create a new finding: %+v err=%v", third, err)
	}
	sig, _, _, _, _, dupOf, err := d.FindingRootCauseInfo(first.FindingID)
	if err != nil || sig != first.RootCauseSig || dupOf != 0 {
		t.Fatalf("root cause info: sig=%q dupOf=%d err=%v", sig, dupOf, err)
	}
}

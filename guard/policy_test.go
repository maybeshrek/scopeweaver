package guard

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func TestCompileAndCheckPolicyPacks(t *testing.T) {
	ps, err := CompilePolicyPacks([]string{"web-safe"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompilePolicyPacks([]string{"nope"}); err == nil {
		t.Fatal("unknown pack must fail")
	}
	blocked := []string{
		`{"command":"sqlmap -u https://x.test/?id=1 --dump-all"}`,
		`{"command":"curl -X POST https://x.test/api/wipe"}`,
	}
	for _, in := range blocked {
		action, id, msg := ps.Check("Bash", []byte(in))
		if action != "deny" || id == "" || msg == "" {
			t.Errorf("input %s not blocked: %s %s %s", in, action, id, msg)
		}
	}
	ok := []string{
		`{"command":"nmap -sV 10.0.0.1"}`,
		`{"command":"curl https://x.test/api/users?id=1"}`,
	}
	for _, in := range ok {
		if action, id, _ := ps.Check("Bash", []byte(in)); action != "" {
			t.Errorf("input %s unexpectedly blocked by %s", in, id)
		}
	}
	if action, _, _ := ps.Check("Read", []byte(`{"command":"sqlmap --dump-all"}`)); action != "" {
		t.Error("tool name must be respected")
	}
}

func TestGuardPolicyBlocksToolCall(t *testing.T) {
	prev := PolicyProvider
	t.Cleanup(func() { PolicyProvider = prev })
	PolicyProvider = func() []string { return []string{"web-safe"} }

	g := New()
	res := g.preToolUse(context.Background(), hook.Event{
		ToolName: "Bash",
		Input:    []byte(`{"command":"sqlmap -u https://x.test --os-shell"}`),
	})
	if res.Decision != "block" {
		t.Fatalf("expected block, got %+v", res)
	}
	// Disabled provider → allowed again.
	PolicyProvider = func() []string { return nil }
	res = g.preToolUse(context.Background(), hook.Event{
		ToolName: "Bash",
		Input:    []byte(`{"command":"sqlmap -u https://x.test --os-shell"}`),
	})
	if res.Decision == "block" {
		t.Fatalf("policy should be off when no pack is enabled: %+v", res)
	}
}

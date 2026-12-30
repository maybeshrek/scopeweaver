package report

import (
	"strings"
	"testing"

	"github.com/cskwork/scopeweaver/db"
)

func TestSynthesizeWAFRuleXSS(t *testing.T) {
	rule, err := SynthesizeWAFRule(WAFRuleInput{
		FindingID: 12, VulnClass: "Reflected XSS",
		Endpoint: "https://app.example.test/search?q=1", Param: "q", Severity: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rule.RuleID != WAFRuleIDBase+12 || rule.Target != "ARGS:q" || rule.Endpoint != "/search" {
		t.Fatalf("unexpected rule: %+v", rule)
	}
	for _, want := range []string{"SecRule ARGS:q", "@rx", "id:1000012", "phase:2", "block", "tag:'attack-xss'", "severity:'HIGH'", "/search", "param q"} {
		if !strings.Contains(rule.ModSecurity, want) {
			t.Errorf("rule missing %q:\n%s", want, rule.ModSecurity)
		}
	}
}

func TestSynthesizeWAFRuleClasses(t *testing.T) {
	for _, class := range []string{"SQL injection", "SSRF", "Path traversal", "Remote Code Execution", "Open redirect"} {
		if _, err := SynthesizeWAFRule(WAFRuleInput{FindingID: 1, VulnClass: class, Endpoint: "/x", Param: "id"}); err != nil {
			t.Errorf("class %q rejected: %v", class, err)
		}
	}
}

func TestSynthesizeWAFRuleFallbackPayload(t *testing.T) {
	rule, err := SynthesizeWAFRule(WAFRuleInput{FindingID: 2, VulnClass: "custom-class", Endpoint: "/x", Param: "p", Payload: "a+b*c"})
	if err != nil {
		t.Fatal(err)
	}
	if rule.Pattern != `(?i)a\+b\*c` {
		t.Fatalf("payload fallback pattern = %q", rule.Pattern)
	}
	if _, err := SynthesizeWAFRule(WAFRuleInput{FindingID: 2, VulnClass: "custom-class", Endpoint: "/x"}); err == nil {
		t.Fatal("expected error without class signature or payload")
	}
}

func TestWAFRuleForFindingUsesFirstEvidenceLine(t *testing.T) {
	f := &db.DBFinding{ID: 7, VulnClass: "weird", Evidence: "GET /x?p=abc123\nlong second line that must not be part of the regex"}
	rule, err := WAFRuleForFinding(f, "https://h/x", "p")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rule.Pattern, "second line") || !strings.Contains(rule.Pattern, "abc123") {
		t.Fatalf("pattern = %q", rule.Pattern)
	}
}

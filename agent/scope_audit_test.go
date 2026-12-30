package agent

import (
	"context"
	"testing"
)

func TestPrecheckScopeAuditRequiresMaterials(t *testing.T) {
	if r, decided := precheckScopeAudit(ScopeAuditRequest{Kind: "subdomain", Value: "a.example.test"}); !decided || r.Verdict != ScopeVerdictAskHuman {
		t.Fatalf("expected ask_human without materials, got %+v decided=%v", r, decided)
	}
	if _, decided := precheckScopeAudit(ScopeAuditRequest{Kind: "subdomain", Value: "a.example.test", Reason: "linked from the authorized app"}); decided {
		t.Fatal("reason should satisfy the precheck")
	}
}

func TestAuditScopeRequestFailClosed(t *testing.T) {
	prev := ScopeAuditor
	t.Cleanup(func() { ScopeAuditor = prev })
	req := ScopeAuditRequest{Kind: "subdomain", Value: "a.example.test", Reason: "page links it"}

	ScopeAuditor = nil
	if r := AuditScopeRequest(context.Background(), req); r.Verdict != ScopeVerdictAskHuman {
		t.Fatalf("missing auditor must ask_human, got %+v", r)
	}
	ScopeAuditor = func(context.Context, ScopeAuditRequest) (ScopeAuditResult, error) {
		return ScopeAuditResult{Verdict: "maybe"}, nil
	}
	if r := AuditScopeRequest(context.Background(), req); r.Verdict != ScopeVerdictAskHuman {
		t.Fatalf("unknown verdict must ask_human, got %+v", r)
	}
	ScopeAuditor = func(context.Context, ScopeAuditRequest) (ScopeAuditResult, error) {
		return ScopeAuditResult{Verdict: ScopeVerdictApprove, Reason: "owned"}, nil
	}
	if r := AuditScopeRequest(context.Background(), req); r.Verdict != ScopeVerdictApprove {
		t.Fatalf("approve passthrough failed: %+v", r)
	}
}

func TestParseScopeAuditVerdictShape(t *testing.T) {
	// Mirrors server.parseScopeAuditVerdict: tolerates prose around the JSON object.
	for _, v := range []ScopeAuditVerdict{ScopeVerdictApprove, ScopeVerdictApproveExact, ScopeVerdictReject, ScopeVerdictAskHuman} {
		if !ValidScopeVerdict(v) {
			t.Errorf("verdict %q should be valid", v)
		}
	}
	if ValidScopeVerdict("approved") {
		t.Error("unknown verdict accepted")
	}
}

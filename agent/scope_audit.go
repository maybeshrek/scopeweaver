package agent

import (
	"context"
	"github.com/cskwork/scopeweaver/locale"
	"strings"
)

// Scope-expansion audit hooks (pentest fork addition, #11/#12 from the fork survey).
//
// When the setting scope_expansion_audit_enabled is on, add_task_scope runs each
// request through ScopeAuditor (wired by the server to an LLM judge) and maps the
// verdict to one of four outcomes:
//
//	approve / approve_exact -> the scope entry is added as before
//	reject                  -> recorded as rejected, the tool reports an error entry
//	ask_human               -> queued in scope_pending (NOT added to task_scope/coverage)
//
// Failure is fail-closed: an auditor error, a missing auditor, an unknown verdict
// or a request without any reason/evidence material all become ask_human.

type ScopeAuditVerdict string

const (
	ScopeVerdictApprove      ScopeAuditVerdict = "approve"
	ScopeVerdictApproveExact ScopeAuditVerdict = "approve_exact"
	ScopeVerdictReject       ScopeAuditVerdict = "reject"
	ScopeVerdictAskHuman     ScopeAuditVerdict = "ask_human"
)

// ScopeAuditRequest is the material a scope addition is judged on.
type ScopeAuditRequest struct {
	TaskID    int64  `json:"task_id"`
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Reason    string `json:"reason"`
	Evidence  string `json:"evidence,omitempty"`
	Candidate string `json:"candidate,omitempty"`
	Port      int    `json:"port,omitempty"`
	Source    string `json:"source"`
}

// ScopeAuditResult is the auditor's answer.
type ScopeAuditResult struct {
	Verdict ScopeAuditVerdict `json:"verdict"`
	Reason  string            `json:"reason"`
}

// ScopeAuditEnabled reports whether the audit gate is enabled; wired by the server.
var ScopeAuditEnabled func() bool

// ScopeAuditor evaluates one scope-expansion request; wired by the server.
var ScopeAuditor func(ctx context.Context, req ScopeAuditRequest) (ScopeAuditResult, error)

// ValidScopeVerdict reports whether v is one of the four accepted verdicts.
func ValidScopeVerdict(v ScopeAuditVerdict) bool {
	switch v {
	case ScopeVerdictApprove, ScopeVerdictApproveExact, ScopeVerdictReject, ScopeVerdictAskHuman:
		return true
	}
	return false
}

// precheckScopeAudit enforces the minimal-materials rule without a model call:
// a request with no reason, no evidence and no candidate is never auto-approved.
func precheckScopeAudit(req ScopeAuditRequest) (ScopeAuditResult, bool) {
	if strings.TrimSpace(req.Kind) == "" || strings.TrimSpace(req.Value) == "" {
		return ScopeAuditResult{Verdict: ScopeVerdictAskHuman, Reason: "scope request is missing kind or value"}, true
	}
	if strings.TrimSpace(req.Reason) == "" && strings.TrimSpace(req.Evidence) == "" && strings.TrimSpace(req.Candidate) == "" {
		return ScopeAuditResult{Verdict: ScopeVerdictAskHuman, Reason: "insufficient materials: provide a reason, evidence or candidate description"}, true
	}
	return ScopeAuditResult{}, false
}

// AuditScopeRequest runs the configured auditor with a deterministic fail-closed
// fallback: errors and unknown verdicts become ask_human.
func AuditScopeRequest(ctx context.Context, req ScopeAuditRequest) ScopeAuditResult {
	if r, decided := precheckScopeAudit(req); decided {
		return r
	}
	if ScopeAuditor == nil {
		return ScopeAuditResult{Verdict: ScopeVerdictAskHuman, Reason: "scope auditor is not configured"}
	}
	res, err := ScopeAuditor(ctx, req)
	if err != nil {
		return ScopeAuditResult{Verdict: ScopeVerdictAskHuman, Reason: locale.Text(locale.FromContext(ctx), "scope audit failed; human confirmation required: ") + err.Error()}
	}
	if !ValidScopeVerdict(res.Verdict) {
		return ScopeAuditResult{Verdict: ScopeVerdictAskHuman, Reason: "scope audit returned an unknown verdict; human confirmation required"}
	}
	if strings.TrimSpace(res.Reason) == "" {
		res.Reason = string(res.Verdict)
	}
	return res
}

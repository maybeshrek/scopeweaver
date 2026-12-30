package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/llm"
	"github.com/cskwork/scopeweaver/agent"
	"github.com/cskwork/scopeweaver/guard"
	"github.com/cskwork/scopeweaver/llmrec"
	"github.com/cskwork/scopeweaver/locale"
)

// Scope-expansion audit (pentest fork addition, #11/#12 from the fork survey).
//
// With scope_expansion_audit_enabled the add_task_scope tool no longer adds
// agent-requested scope blindly: each request is judged into
// approve / approve_exact / reject / ask_human. ask_human requests are stored
// in scope_pending and only materialize into task_scope after a human approves
// them (see db/scope_pending.go + agent/scope_audit.go).

const (
	settingGuardPolicyPacks  = "guard_policy_packs"
	settingScopeAuditEnabled = "scope_expansion_audit_enabled"
	settingScopeAuditProfile = "scope_expansion_audit_profile_id"
	settingScopeAuditPrompt  = "scope_expansion_audit_prompt"
)

const defaultScopeAuditPrompt = `You audit scope-expansion requests for an authorized penetration test.
Context: a task has a goal, an approved scope baseline (domains/IPs/CIDRs already
declared), and assets mapped so far. An agent now asks to ADD a new scope entry
(kind + value) that is outside the approved baseline.
Decide exactly one verdict:
- approve: the supplied reason/evidence clearly shows the target belongs to the
  authorized task scope.
- approve_exact: only the exact candidate given is in scope (no broader network
  or domain expansion).
- reject: the target clearly does not belong to the authorized scope (third
  party, explicitly excluded asset, unrelated system).
- ask_human: evidence is missing, contradictory, or ownership is not verifiable.
Never guess. Respond ONLY with a JSON object, no markdown:
{"verdict":"approve|approve_exact|reject|ask_human","reason":"short justification"}`

// wireScopeAudit installs the audit hooks into the agent package.
func (s *Server) wireScopeAudit() {
	agent.ScopeAuditEnabled = func() bool {
		return s.m.pg != nil && s.m.pg.GetBool(settingScopeAuditEnabled, false)
	}
	guard.PolicyProvider = func() []string {
		if s.m.pg == nil {
			return nil
		}
		raw, ok, _ := s.m.pg.GetSetting(settingGuardPolicyPacks)
		if !ok || strings.TrimSpace(raw) == "" {
			return nil
		}
		return strings.Split(raw, ",")
	}
	agent.ScopeAuditor = func(ctx context.Context, req agent.ScopeAuditRequest) (agent.ScopeAuditResult, error) {
		return s.auditScopeWithLLM(ctx, req)
	}
}

func (s *Server) scopeAuditPrompt() string {
	if v, ok, _ := s.m.pg.GetSetting(settingScopeAuditPrompt); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return defaultScopeAuditPrompt
}

func (s *Server) scopeAuditProfileID() int64 {
	raw, ok, _ := s.m.pg.GetSetting(settingScopeAuditProfile)
	if ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// parseScopeAuditVerdict extracts the JSON verdict from a model reply.
func parseScopeAuditVerdict(text string) (agent.ScopeAuditResult, error) {
	i := strings.Index(text, "{")
	j := strings.LastIndex(text, "}")
	if i < 0 || j <= i {
		return agent.ScopeAuditResult{}, locale.NewError("scope audit response is not JSON")
	}
	var v struct {
		Verdict string `json:"verdict"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(text[i:j+1]), &v); err != nil {
		return agent.ScopeAuditResult{}, locale.Errorf("scope audit JSON is invalid: %w", err)
	}
	res := agent.ScopeAuditResult{
		Verdict: agent.ScopeAuditVerdict(strings.ToLower(strings.TrimSpace(v.Verdict))),
		Reason:  strings.TrimSpace(v.Reason),
	}
	if !agent.ValidScopeVerdict(res.Verdict) {
		return agent.ScopeAuditResult{}, locale.Errorf("scope audit returned unknown verdict %q", v.Verdict)
	}
	return res, nil
}

func (s *Server) auditScopeWithLLM(ctx context.Context, req agent.ScopeAuditRequest) (agent.ScopeAuditResult, error) {
	profileID := s.scopeAuditProfileID()
	if profileID == 0 {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			profileID = p.ID
		}
	}
	if profileID == 0 {
		return agent.ScopeAuditResult{}, locale.NewError("no LLM profile is configured for scope audit")
	}
	prov, cfg, ok := s.providerForProfile(profileID)
	if !ok {
		return agent.ScopeAuditResult{}, locale.Errorf("scope audit profile %d is unavailable", profileID)
	}
	if cfg.Format == llm.Format("ollama") {
		cfg = s.applyLLMPolicy(cfg)
		cfg.JSONOutput = true
		cfg.JSONSchema = map[string]any{
			"type": "object",
			"properties": map[string]any{
				"verdict": map[string]any{"type": "string", "enum": []string{"approve", "approve_exact", "reject", "ask_human"}},
				"reason":  map[string]any{"type": "string", "minLength": 3},
			},
			"required":             []string{"verdict", "reason"},
			"additionalProperties": false,
		}
		var err error
		prov, err = cfg.NewProvider()
		if err != nil {
			return agent.ScopeAuditResult{}, err
		}
		prov = s.profileConcurrencyProvider(prov, cfg)
	}

	payload := map[string]any{
		"request": req,
	}
	if task, err := s.m.pg.GetTask(req.TaskID); err == nil && task != nil {
		payload["task_goal"] = task.Goal
		payload["task_description"] = task.Description
	}
	if rows, err := s.m.Assets().ListTaskScope(req.TaskID); err == nil {
		scope := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			scope = append(scope, map[string]any{"kind": r.Kind, "domain": r.Domain, "net": r.Net, "value": r.Value})
		}
		payload["approved_scope"] = scope
	}
	userJSON, _ := json.Marshal(payload)

	ctx = withNativeRole(ctx, "judge")
	ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
	text, err := streamCollectText(ctx, prov, s.scopeAuditPrompt(), string(userJSON))
	if err != nil {
		return agent.ScopeAuditResult{}, err
	}
	return parseScopeAuditVerdict(text)
}

// --- HTTP API ---

func (s *Server) taskScopePendingList(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	rows, err := s.m.pg.ListScopePending(taskID, status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pending": rows,
		"enabled": s.m.pg.GetBool(settingScopeAuditEnabled, false),
	})
}

func (s *Server) taskScopePendingDecide(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	pid, ok := pathInt(r, "pid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad pending id")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Approve bool   `json:"approve"`
		Reason  string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	p, err := s.m.pg.GetScopePending(taskID, pid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if p == nil {
		writeErr(w, http.StatusNotFound, "pending scope request not found")
		return
	}
	if p.Status != "pending" {
		writeErr(w, http.StatusConflict, "pending scope request was already decided")
		return
	}
	if req.Approve {
		if _, err := s.m.Assets().AddAgentScopeForLanguage(locale.ServerDefault(), taskID, p.Kind, p.Value, p.Reason, "agent"); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	updated, err := s.m.pg.DecideScopePending(taskID, pid, req.Approve, "user", req.Reason)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": updated})
}

func (s *Server) getScopeAuditSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":    s.m.pg.GetBool(settingScopeAuditEnabled, false),
		"profile_id": s.scopeAuditProfileID(),
		"prompt":     s.scopeAuditPrompt(),
	})
}

func (s *Server) setScopeAuditSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req struct {
		Enabled   *bool   `json:"enabled"`
		ProfileID *int64  `json:"profile_id"`
		Prompt    *string `json:"prompt"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Enabled != nil {
		if err := s.m.pg.SetBool(settingScopeAuditEnabled, *req.Enabled); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	if req.ProfileID != nil {
		v := *req.ProfileID
		if v < 0 {
			writeErr(w, http.StatusBadRequest, "profile_id must be >= 0")
			return
		}
		if err := s.m.pg.SetSetting(settingScopeAuditProfile, strconv.FormatInt(v, 10)); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	if req.Prompt != nil {
		if err := s.m.pg.SetSetting(settingScopeAuditPrompt, *req.Prompt); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	s.getScopeAuditSettings(w, r)
}

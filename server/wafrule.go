package server

import (
	"net/http"
	"strings"

	"github.com/cskwork/scopeweaver/report"
)

// findingWAFRule returns a synthesized ModSecurity SecRule ("virtual patch")
// for a confirmed finding; optional ?endpoint=&param= override the stored ones.
func (s *Server) findingWAFRule(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	_, _, endpoint, param, _, _, err := s.m.pg.FindingRootCauseInfo(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	q := r.URL.Query()
	if v := strings.TrimSpace(q.Get("endpoint")); v != "" {
		endpoint = v
	}
	if v := strings.TrimSpace(q.Get("param")); v != "" {
		param = v
	}
	rule, err := report.WAFRuleForFinding(f, endpoint, param)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

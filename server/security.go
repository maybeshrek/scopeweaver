package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/guard"
)

// Entrance path + anti-fingerprint settings (pentest fork addition, #16).
//
//	security_entrance_path  — when set (e.g. "/8jh443ns"), HTML/SPA routes are
//	                          only served under this prefix; everything else
//	                          gets a bare IIS-style 404 page. /api/* and static
//	                          assets (/…/file.ext) are unaffected so the API and
//	                          the exported frontend keep working.
//	hide_health_version     — /api/health returns only {"ok":true} to
//	                          unauthenticated callers (no service name/version).
//
// Both are off by default and applied without restart.

const (
	settingSecurityEntrancePath = "security_entrance_path"
	settingHideHealthVersion    = "hide_health_version"
)

func (s *Server) entrancePath() string {
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	raw, ok, _ := s.m.pg.GetSetting(settingSecurityEntrancePath)
	if !ok {
		return ""
	}
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	return p
}

// iisStyleNotFound writes a plain IIS-like 404 body with no platform headers.
func iisStyleNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>404 - Not Found</title></head><body><h1>Server Error</h1><div class="content"><fieldset><h2>404 - File or directory not found.</h2><h3>The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable.</h3></fieldset></div></body></html>`))
}

// entranceGate hides SPA HTML routes unless the configured entrance path is
// used. /api/* and static asset requests (paths with a file extension or
// /_next/, /assets/) pass through untouched.
func (s *Server) entranceGate(next http.Handler) http.Handler {
	// The prefix is read per request: the setting is toggled at runtime and
	// Handler() is built once at startup.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entranceGateFor(s.entrancePath(), next).ServeHTTP(w, r)
	})
}

// entranceGateFor applies the entrance-path rule for a fixed prefix ("" = off).
// Kept separate from the Server so it is unit-testable without a database.
func entranceGateFor(prefix string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if prefix == "" {
			next.ServeHTTP(w, r)
			return
		}
		p := r.URL.Path
		switch {
		case strings.HasPrefix(p, prefix+"/"), p == prefix:
			rest := strings.TrimPrefix(p, prefix)
			if rest == "" {
				rest = "/"
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = rest
			next.ServeHTTP(w, r2)
		case strings.HasPrefix(p, "/api/"), strings.HasPrefix(p, "/oast/"),
			strings.HasPrefix(p, "/_next/"), strings.HasPrefix(p, "/assets/"),
			strings.HasPrefix(p, "/favicon"), strings.Contains(lastSegment(p), "."):
			next.ServeHTTP(w, r)
		default:
			iisStyleNotFound(w)
		}
	})
}

func lastSegment(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// healthHidden reports whether /api/health should hide service/version for an
// unauthenticated caller: only when hide_health_version is on AND the request
// carries no valid JWT.
func (s *Server) healthHidden(r *http.Request) bool {
	if s.m == nil || s.m.pg == nil {
		return false
	}
	if !s.m.pg.GetBool(settingHideHealthVersion, false) {
		return false
	}
	tok := extractToken(r)
	if tok != "" && verifyJWT(tok, s.jwtKey) {
		return false
	}
	return true
}

// getSecuritySettings returns the security/policy settings (JWT-protected).
func (s *Server) getSecuritySettings(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	packs, _, _ := pg.GetSetting(settingGuardPolicyPacks)
	quota, _, _ := pg.GetSetting(db.SettingFindingFamilyQuota)
	writeJSON(w, http.StatusOK, map[string]any{
		"entrance_path":        s.entrancePath(),
		"hide_health_version":  pg.GetBool(settingHideHealthVersion, false),
		"guard_policy_packs":   packs,
		"finding_family_quota": quota,
	})
}

func (s *Server) setSecuritySettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		EntrancePath      *string `json:"entrance_path"`
		HideHealthVersion *bool   `json:"hide_health_version"`
		GuardPolicyPacks  *string `json:"guard_policy_packs"`
		FindingFamilyQuota *int   `json:"finding_family_quota"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	pg := s.m.pg
	if req.EntrancePath != nil {
		v := strings.TrimSpace(*req.EntrancePath)
		if v != "" {
			if !strings.HasPrefix(v, "/") {
				v = "/" + v
			}
			v = strings.TrimRight(v, "/")
			if len(v) < 2 || len(v) > 64 {
				writeErr(w, http.StatusBadRequest, "entrance_path must be 1..63 characters after the leading slash")
				return
			}
			if strings.ContainsAny(v, " \t?#") {
				writeErr(w, http.StatusBadRequest, "entrance_path must not contain spaces, '?', '#'")
				return
			}
		}
		if err := pg.SetSetting(settingSecurityEntrancePath, v); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	if req.HideHealthVersion != nil {
		if err := pg.SetBool(settingHideHealthVersion, *req.HideHealthVersion); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	if req.GuardPolicyPacks != nil {
		v := strings.TrimSpace(*req.GuardPolicyPacks)
		if v != "" {
			// Validate pack names up front so an unknown pack never silently disables policy.
			for _, n := range strings.Split(v, ",") {
				if n = strings.TrimSpace(n); n == "" {
					continue
				}
				if !guard.ValidPolicyPackName(n) {
					writeErr(w, http.StatusBadRequest, "unknown policy pack: "+n)
					return
				}
			}
		}
		if err := pg.SetSetting(settingGuardPolicyPacks, v); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	if req.FindingFamilyQuota != nil {
		if *req.FindingFamilyQuota < 0 || *req.FindingFamilyQuota > 1000 {
			writeErr(w, http.StatusBadRequest, "finding_family_quota must be 0..1000")
			return
		}
		if err := pg.SetSetting(db.SettingFindingFamilyQuota, strconv.Itoa(*req.FindingFamilyQuota)); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	s.getSecuritySettings(w, r)
}

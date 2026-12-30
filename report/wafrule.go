package report

import (
	"fmt"
	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/locale"
	"regexp"
	"strings"
)

// WAF rule synthesis (pentest fork addition, #30 from the ARTEX fork survey).
//
// A confirmed exploit is turned into a "virtual patch": a portable ModSecurity
// (Coraza/CRS compatible) SecRule that blocks the exploit pattern on the exact
// endpoint/parameter while the real fix ships. The rule id is derived from the
// finding id so re-generating it is stable.

// WAFRuleInput carries what synthesis needs. Endpoint is the affected URL/path;
// Param is the vulnerable parameter (empty → all ARGS). Payload may hold a
// concrete payload from the evidence and is used as a fallback pattern for
// classes without a built-in signature.
type WAFRuleInput struct {
	FindingID int64
	VulnClass string
	Endpoint  string
	Param     string
	Payload   string
	Severity  string
}

// WAFRule is the synthesized virtual patch.
type WAFRule struct {
	FindingID int64  `json:"finding_id"`
	RuleID    int    `json:"rule_id"`
	VulnClass string `json:"vuln_class"`
	Endpoint  string `json:"endpoint"`
	Param     string `json:"param"`
	Target    string `json:"target"`
	Operator  string `json:"operator"`
	Pattern   string `json:"pattern"`
	// ModSecurity is the full SecRule text (comment + rule).
	ModSecurity string `json:"modsecurity"`
}

// WAFRuleIDBase keeps generated ids clear of CRS's reserved 900000-999999 range.
const WAFRuleIDBase = 1000000

type wafSignature struct {
	class   string
	pattern string
	tag     string
}

var wafSignatures = []wafSignature{
	{"xss", `(?i)(<\s*script\b|<\s*img[^>]+on\w+\s*=|javascript\s*:|%3c\s*script|"\s*on\w+\s*=|\bon(error|load|click)\s*=)`, "attack-xss"},
	{"sql", `(?i)(union\s+(all\s+)?select\b|'\s*(or|and)\s+['\d]|sleep\s*\(\s*\d|benchmark\s*\(\s*\d|information_schema|extractvalue\s*\(|updatexml\s*\()`, "attack-sqli"},
	{"ssrf", `(?i)(^|[\W])(127\.0\.0\.1|localhost|169\.254\.169\.254|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.|\[::1\]|metadata\.google\.internal)`, "attack-ssrf"},
	{"fi", `(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e%5c|/etc/passwd|boot\.ini|win\.ini)`, "attack-lfi"},
	{"rce", `(?i)(;\s*(cat|id|whoami|uname|curl|wget|nc|bash|sh)\b|\|\s*(cat|id|whoami|nc)\b|\$\(|\x60|&&\s*(cat|id|whoami))`, "attack-rce"},
	{"redirect", `(?i)(^|\s)(//|https?://)`, "attack-open-redirect"},
}

func wafClassKey(vulnClass string) string {
	c := strings.ToLower(strings.TrimSpace(vulnClass))
	switch {
	case strings.Contains(c, "xss"), strings.Contains(c, "cross-site scripting"), strings.Contains(c, "cross site scripting"):
		return "xss"
	case strings.Contains(c, "sql"):
		return "sql"
	case strings.Contains(c, "ssrf"), strings.Contains(c, "server-side request"):
		return "ssrf"
	case strings.Contains(c, "traversal"), strings.Contains(c, "lfi"), strings.Contains(c, "file inclusion"):
		return "fi"
	case strings.Contains(c, "rce"), strings.Contains(c, "remote code"), strings.Contains(c, "code execution"), strings.Contains(c, "command"), strings.Contains(c, "cmdi"), strings.Contains(c, "os injection"):
		return "rce"
	case strings.Contains(c, "redirect"):
		return "redirect"
	}
	return ""
}

func wafSignatureFor(vulnClass, payload string) (pattern, tag string, ok bool) {
	key := wafClassKey(vulnClass)
	for _, sig := range wafSignatures {
		if sig.class == key {
			return sig.pattern, sig.tag, true
		}
	}
	if p := strings.TrimSpace(payload); p != "" {
		// Fallback: literal payload pattern, regex-escaped.
		return "(?i)" + regexp.QuoteMeta(p), "attack-generic", true
	}
	return "", "", false
}

func wafSeverityLabel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "CRITICAL"
	case "high":
		return "HIGH"
	case "medium":
		return "WARNING"
	case "low":
		return "NOTICE"
	}
	return "WARNING"
}

// SynthesizeWAFRule builds a ModSecurity SecRule (Coraza/CRS compatible) from a
// confirmed finding. Class must be XSS/SQLi/SSRF/LFI-RCE/redirect, or a
// non-empty payload must be available as the fallback pattern.
func SynthesizeWAFRule(in WAFRuleInput) (WAFRule, error) {
	if in.FindingID <= 0 {
		return WAFRule{}, locale.NewError("waf rule synthesis requires a finding id")
	}
	pattern, tag, ok := wafSignatureFor(in.VulnClass, in.Payload)
	if !ok {
		return WAFRule{}, locale.Errorf("no WAF signature for vulnerability class %q; provide a concrete payload", in.VulnClass)
	}
	endpoint := db.NormalizeEndpoint(in.Endpoint)
	if endpoint == "" {
		endpoint = "/"
	}
	param := strings.TrimSpace(in.Param)
	target := "ARGS"
	if param != "" {
		target = "ARGS:" + param
	}
	ruleID := WAFRuleIDBase + int(in.FindingID%1000000)
	sev := wafSeverityLabel(in.Severity)
	msg := fmt.Sprintf("ScopeWeaver virtual patch: %s on %s%s", strings.TrimSpace(in.VulnClass), endpoint, pfParam(param))
	lines := []string{
		fmt.Sprintf("# ScopeWeaver virtual patch — finding #%d", in.FindingID),
		fmt.Sprintf("# affected endpoint: %s%s", endpoint, pfParam(param)),
		fmt.Sprintf("SecRule %s %q \\", target, "@rx "+pattern),
		fmt.Sprintf("    \"id:%d,phase:2,block,status:403,log,msg:'%s',severity:'%s',tag:'%s',tag:'scopeweaver-rule'\"",
			ruleID, strings.ReplaceAll(msg, "'", "''"), sev, tag),
	}
	ruleText := strings.Join(lines, "\n") + "\n"
	return WAFRule{
		FindingID:   in.FindingID,
		RuleID:      ruleID,
		VulnClass:   in.VulnClass,
		Endpoint:    endpoint,
		Param:       param,
		Target:      target,
		Operator:    "@rx " + pattern,
		Pattern:     pattern,
		ModSecurity: ruleText,
	}, nil
}

func pfParam(param string) string {
	if param == "" {
		return ""
	}
	return " (param " + param + ")"
}

// WAFRuleForFinding builds the virtual patch from a DB finding plus the
// server-side root-cause metadata (endpoint/param stored on the row).
func WAFRuleForFinding(f *db.DBFinding, endpoint, param string) (WAFRule, error) {
	if f == nil {
		return WAFRule{}, locale.NewError("finding is nil")
	}
	payload := ""
	if ev := strings.TrimSpace(f.Evidence); ev != "" {
		// Fallback pattern uses only the first evidence line, capped, so the
		// generated regex stays portable instead of matching whole PoC dumps.
		if i := strings.IndexByte(ev, '\n'); i > 0 {
			ev = ev[:i]
		}
		ev = strings.TrimSpace(ev)
		if len(ev) > 120 {
			ev = ev[:120]
		}
		payload = ev
	}
	return SynthesizeWAFRule(WAFRuleInput{
		FindingID: f.ID,
		VulnClass: f.VulnClass,
		Endpoint:  endpoint,
		Param:     param,
		Payload:   payload,
		Severity:  f.Severity,
	})
}

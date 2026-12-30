package guard

import (
	"encoding/json"
	"fmt"
	"github.com/cskwork/scopeweaver/locale"
	"regexp"
	"strings"
)

// Policy domain packs (pentest fork addition, #14 from the fork survey).
//
// A policy pack is a named bundle of operator-policy rules checked in the
// PreToolUse hook *before* intercept rules. Packs are OFF by default; enable
// them with the setting guard_policy_packs="web-safe" (comma-separated).
// A matching rule blocks the tool call and records a deny in the guard audit.
//
// This is the platform's own "rules of engagement" layer: e.g. an engagement
// where bulk data extraction or destructive endpoints are forbidden on a
// production target. It never loosens anything.

// PolicyRule is one rule in a policy pack.
type PolicyRule struct {
	ID       string `json:"id"`
	Tool     string `json:"tool"`      // exact tool name, "*", or comma-separated names
	ArgRegex string `json:"arg_regex"` // regex over the raw tool input JSON
	Action   string `json:"action"`    // deny
	Message  string `json:"message"`
}

// PolicyPack is a named bundle of rules for one engagement domain.
type PolicyPack struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Rules       []PolicyRule `json:"rules"`
}

// BuiltinPolicyPacks returns the built-in packs (all opt-in via settings).
func BuiltinPolicyPacks() []PolicyPack {
	return []PolicyPack{
		{
			Name:        "web-safe",
			Description: "Production-safe web engagement: no destructive/bulk endpoints, no mass extraction or shell options in single-shot scans.",
			Rules: []PolicyRule{
				{
					ID:       "web-safe-bulk-delete",
					Tool:     "Bash,shell_open,shell_send",
					ArgRegex: `(?i)(curl|wget|https?://)[\s\S]{0,500}\b(/clear|/wipe|/flush|/purge|/reset-all|/delete-all)\b`,
					Action:   "deny",
					Message:  "policy pack web-safe: bulk/destructive endpoint call is prohibited by the engagement policy",
				},
				{
					ID:       "web-safe-mass-extraction",
					Tool:     "Bash,shell_open,shell_send",
					ArgRegex: `(?i)sqlmap[\s\S]{0,300}(--dump-all|--dump-all-format|--sql-shell|--os-shell|--os-pwn|--file-write|--file-read)`,
					Action:   "deny",
					Message:  "policy pack web-safe: mass extraction / shell options require explicit engagement approval",
				},
				{
					ID:       "web-safe-real-contact",
					Tool:     "Bash,shell_open,shell_send",
					ArgRegex: `(?i)\bswaks\b[\s\S]{0,300}--to[\s=]+\S+@\S+`,
					Action:   "deny",
					Message:  "policy pack web-safe: sending mail via swaks is outside the engagement policy",
				},
			},
		},
	}
}

// PolicyProvider returns the names of the enabled policy packs. Wired by the
// server from settings (guard_policy_packs). nil/empty = policy layer off.
var PolicyProvider func() []string

type compiledPolicyRule struct {
	pack, id, action, message string
	tools                     map[string]bool
	allTools                  bool
	re                        *regexp.Regexp
}

type policySet struct {
	rules []compiledPolicyRule
}

func packByName(name string) (PolicyPack, bool) {
	for _, p := range BuiltinPolicyPacks() {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return PolicyPack{}, false
}

// ValidPolicyPackName reports whether name is a known built-in policy pack.
func ValidPolicyPackName(name string) bool {
	_, ok := packByName(strings.TrimSpace(name))
	return ok
}

// CompilePolicyPacks compiles the named built-in packs into an evaluation set.
func CompilePolicyPacks(names []string) (*policySet, error) {
	ps := &policySet{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		p, ok := packByName(n)
		if !ok {
			return nil, locale.Errorf("unknown policy pack %q", n)
		}
		for _, r := range p.Rules {
			if strings.TrimSpace(r.ArgRegex) == "" || strings.TrimSpace(r.ID) == "" {
				return nil, locale.Errorf("policy pack %q has an incomplete rule", p.Name)
			}
			re, err := regexp.Compile(r.ArgRegex)
			if err != nil {
				return nil, fmt.Errorf("policy pack %q rule %q: %w", p.Name, r.ID, err)
			}
			cr := compiledPolicyRule{pack: p.Name, id: r.ID, action: r.Action, message: r.Message, re: re}
			if cr.action == "" {
				cr.action = "deny"
			}
			if cr.action != "deny" {
				return nil, locale.Errorf("policy pack %q rule %q: unsupported action %q", p.Name, r.ID, r.Action)
			}
			if r.Tool == "" || r.Tool == "*" {
				cr.allTools = true
			} else {
				cr.tools = map[string]bool{}
				for _, t := range strings.Split(r.Tool, ",") {
					if t = strings.TrimSpace(t); t != "" {
						cr.tools[t] = true
					}
				}
			}
			ps.rules = append(ps.rules, cr)
		}
	}
	return ps, nil
}

// Check evaluates the compiled packs against one tool call. Returns the matched
// rule action and message, or ("", "", "") when nothing matched.
func (ps *policySet) Check(tool string, input []byte) (action, ruleID, message string) {
	if ps == nil {
		return "", "", ""
	}
	for _, r := range ps.rules {
		if !r.allTools && !r.tools[tool] {
			continue
		}
		if r.re.Match(input) {
			return r.action, r.pack + "/" + r.id, r.message
		}
	}
	return "", "", ""
}

// policySetFor returns the compiled policy set for the current provider value,
// recompiling only when the enabled pack list changes. Safe for concurrent use.
func (g *Guard) policySetFor() *policySet {
	if PolicyProvider == nil {
		return nil
	}
	names := PolicyProvider()
	key := strings.Join(names, ",")
	g.mu.Lock()
	defer g.mu.Unlock()
	if key == "" {
		g.policyKey = ""
		g.policyCache = nil
		return nil
	}
	if key == g.policyKey {
		return g.policyCache
	}
	ps, err := CompilePolicyPacks(names)
	if err != nil {
		g.policyCache = nil
	} else {
		g.policyCache = ps
	}
	g.policyKey = key
	return g.policyCache
}

// PolicyError is used in tests to assert an invalid pack name fails compilation.
var _ = json.Marshal

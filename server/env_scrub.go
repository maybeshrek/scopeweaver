package server

import (
	"regexp"
	"strings"
)

// sensitiveEnvPattern matches environment variable names that commonly carry
// platform secrets: LLM API keys, database DSNs, tokens, signing keys, proxy
// credentials. The list is intentionally name-based: values are never logged.
//
// Note: PWD is deliberately NOT matched (it is the shell's working directory);
// only PASSWORD/PASSWD are. HTTP_PROXY/HTTPS_PROXY/ALL_PROXY are kept because
// the session egress proxy is configured through them (and the agent's target
// traffic is expected to flow through that proxy).
var sensitiveEnvPattern = regexp.MustCompile(`(?i)(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|DSN|DATABASE_URL|LLM_PROXY|_KEY$|AUTH|COOKIE|SESSION_?ID)`)

// scrubEnv returns a copy of environ with platform-secret variables removed.
// names listed in keep (case-insensitive) are retained even if they match the
// sensitive pattern. The input slice is not modified.
func scrubEnv(environ []string, keep ...string) []string {
	keepSet := make(map[string]bool, len(keep))
	for _, k := range keep {
		keepSet[strings.ToUpper(k)] = true
	}
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if sensitiveEnvPattern.MatchString(name) && !keepSet[strings.ToUpper(name)] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

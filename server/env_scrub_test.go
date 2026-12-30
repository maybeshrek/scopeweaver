package server

import (
	"strings"
	"testing"
)

func envMap(env []string) map[string]string {
	m := map[string]string{}
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i >= 0 {
			m[kv[:i]] = kv[i+1:]
		}
	}
	return m
}

func TestScrubEnvDropsPlatformSecrets(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"HOME=/root",
		"PWD=/app",
		"LANG=C.UTF-8",
		"HTTP_PROXY=http://127.0.0.1:8080",
		"SCOPEWEAVER_PG_DSN=postgres://u:p@db/x",
		"POSTGRES_PASSWORD=hunter2",
		"ANTHROPIC_API_KEY=sk-ant-xxx",
		"OPENAI_API_KEY=sk-xxx",
		"SCOPEWEAVER_LLM_PROXY=http://u:p@proxy",
		"JWT_KEY=deadbeef",
		"AWS_SECRET_ACCESS_KEY=abc",
		"AUTH_TOKEN=tok",
		"SESSION_ID=sess",
		"ARTEX_SECRET_KEY=feedface",
	}
	got := envMap(scrubEnv(in))
	for _, keep := range []string{"PATH", "HOME", "PWD", "LANG", "HTTP_PROXY"} {
		if _, ok := got[keep]; !ok {
			t.Errorf("expected %s to be kept", keep)
		}
	}
	for _, drop := range []string{"SCOPEWEAVER_PG_DSN", "POSTGRES_PASSWORD", "ANTHROPIC_API_KEY",
		"OPENAI_API_KEY", "SCOPEWEAVER_LLM_PROXY", "JWT_KEY", "AWS_SECRET_ACCESS_KEY", "AUTH_TOKEN",
		"SESSION_ID", "ARTEX_SECRET_KEY"} {
		if _, ok := got[drop]; ok {
			t.Errorf("expected %s to be scrubbed", drop)
		}
	}
	if len(in) != 15 {
		t.Fatalf("input slice must not be modified, got len %d", len(in))
	}
}

func TestScrubEnvKeepOverride(t *testing.T) {
	got := envMap(scrubEnv([]string{"AUTH_TOKEN=keepme", "OPENAI_API_KEY=drop"}, "auth_token"))
	if got["AUTH_TOKEN"] != "keepme" {
		t.Fatalf("keep override failed: %v", got)
	}
	if _, ok := got["OPENAI_API_KEY"]; ok {
		t.Fatalf("non-kept secret leaked")
	}
}

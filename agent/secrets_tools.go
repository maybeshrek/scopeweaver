package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/locale"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// Secrets vault tools (pentest fork addition, #37).
//
// store_secret   — encrypt a credential into the task vault; returns mask + ref, never the value
// list_secrets   — masked metadata only
// use_secret     — server-side {{secret}} substitution: the model supplies headers/body
//                  templates, the platform decrypts in memory, sends the request (no
//                  redirects, host must be in the task allowlist) and returns a
//                  redacted receipt. Plaintext never enters the transcript.

const secretPlaceholder = "{{secret}}"

// SecretUseTimeout bounds one use_secret HTTP request.
const SecretUseTimeout = 25 * time.Second

// secretDB returns the DB behind the task-bound exploration store, or nil.
func (t *ToolSet) secretDB() *db.DB {
	if t == nil || t.ts == nil {
		return nil
	}
	return t.ts.DB()
}

// StoreSecretTool records a credential in the task-scoped encrypted vault.
func (t *ToolSet) StoreSecretTool() actool.CoreTool {
	return t.writeExpTool("store_secret",
		locale.Text(t.language, "Store a credential (password/token/api_key/hash/key) in the task's encrypted vault. Returns only a mask and a secret_ref (secret_ref:#<id>); the value is never echoed back and never enters context. Use it instead of pasting credentials into commands when the same secret will be reused."),
		obj(map[string]any{
			"kind":  map[string]any{"type": "string", "enum": []string{"password", "token", "api_key", "hash", "key", "other"}, "description": locale.Text(t.language, "Secret kind")},
			"label": str(locale.Text(t.language, "Human label, e.g. 'admin login for app.example'")),
			"value": str(locale.Text(t.language, "Secret value to encrypt")),
		}, "value"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind  string `json:"kind"`
				Label string `json:"label"`
				Value string `json:"value"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			d := t.secretDB()
			if d == nil || t.taskID <= 0 {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "store_secret requires task context")), nil
			}
			res, err := d.CreateSecret(t.taskID, a.Kind, a.Label, a.Value, t.worker)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			out := map[string]any{
				"secret_ref": fmt.Sprintf("secret_ref:#%d", res.Secret.ID),
				"id":         res.Secret.ID,
				"kind":       res.Secret.Kind,
				"label":      res.Secret.Label,
				"mask":       res.Secret.Mask,
				"duplicate":  res.Duplicate,
				"note":       "value stored encrypted; not echoed. Reference it in use_secret as {{secret}} (headers/body).",
			}
			if res.Duplicate {
				out["note"] = "an identical value already existed in this task; the existing secret is returned (duplicate=true)."
			}
			raw, _ := json.Marshal(out)
			return actool.Text(string(raw)), nil
		})
}

// ListSecretsTool lists masked metadata for the task vault.
func (t *ToolSet) ListSecretsTool() actool.CoreTool {
	return t.readExpTool("list_secrets",
		locale.Text(t.language, "List the task's stored credentials: id, kind, label, mask and usage counters. Values are never returned."),
		obj(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			d := t.secretDB()
			if d == nil || t.taskID <= 0 {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "list_secrets requires task context")), nil
			}
			items, err := d.ListSecrets(t.taskID)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			raw, _ := json.Marshal(map[string]any{"secrets": items})
			return actool.Text(string(raw)), nil
		})
}

// UseSecretTool sends a request with the secret substituted server-side.
func (t *ToolSet) UseSecretTool() actool.CoreTool {
	return t.writeExpTool("use_secret",
		locale.Text(t.language, "Authenticated request with a stored credential: the server substitutes {{secret}} in headers and body in memory, refuses hosts outside this task's assets/scope and never follows redirects. Returns a redacted receipt (secret masked) plus the HTTP status/headers/body truncated."),
		obj(map[string]any{
			"secret_id": idp(locale.Text(t.language, "Secret ID from store_secret/list_secrets")),
			"method":    str(locale.Text(t.language, "HTTP method, default GET")),
			"url":       str(locale.Text(t.language, "Target URL (host must be a task asset/scope)")),
			"headers":   map[string]any{"type": "object", "description": locale.Text(t.language, "Optional request headers; may contain {{secret}}"), "additionalProperties": map[string]any{"type": "string"}},
			"body":      str(locale.Text(t.language, "Optional request body; may contain {{secret}}")),
			"note":      str(locale.Text(t.language, "Optional reason recorded in the secret usage audit")),
		}, "secret_id", "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SecretID json.RawMessage   `json:"secret_id"`
				Method   string            `json:"method"`
				URL      string            `json:"url"`
				Headers  map[string]string `json:"headers"`
				Body     string            `json:"body"`
				Note     string            `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			d := t.secretDB()
			if d == nil || t.taskID <= 0 {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "use_secret requires task context")), nil
			}
			secretID := pid(a.SecretID)
			if secretID <= 0 {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "secret_id is required (use the id returned by store_secret/list_secrets)")), nil
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = http.MethodGet
			}
			if strings.Contains(a.URL, secretPlaceholder) {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "do not place {{secret}} in the URL; put it in headers or body so it stays out of request logs")), nil
			}
			u, err := url.Parse(strings.TrimSpace(a.URL))
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "url must be an absolute http:// or https:// URL")), nil
			}
			host := db.NormalizeHost(u.Hostname())
			al, err := d.TaskAllowlist(t.taskID)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			if !al.Allows(host) {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "host %s is not a registered asset or in scope for this task; register the asset first (insert_assets/add_task_scope)", host)), nil
			}
			if !containsPlaceholder(a.Headers, a.Body) {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "no {{secret}} placeholder found in headers or body")), nil
			}
			plain, meta, err := d.SecretValueForUse(t.taskID, secretID)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			receipt, err := doSecretUse(ctx, secretID, method, a.URL, a.Headers, a.Body, plain, meta.Mask)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			detail := method + " " + u.Scheme + "://" + u.Host + u.Path
			if n := strings.TrimSpace(a.Note); n != "" {
				detail += " :: " + n
			}
			if err := d.RecordSecretUse(t.taskID, secretID, t.worker, detail); err != nil {
				// Usage was already sent; surface the audit failure without discarding the receipt.
				receipt["audit_warning"] = locale.ErrorMessage(locale.FromContext(ctx), err)
			}
			raw, _ := json.Marshal(receipt)
			return actool.Text(string(raw)), nil
		})
}

func containsPlaceholder(headers map[string]string, body string) bool {
	if strings.Contains(body, secretPlaceholder) {
		return true
	}
	for _, v := range headers {
		if strings.Contains(v, secretPlaceholder) {
			return true
		}
	}
	return false
}

// doSecretUse performs the substituted request. Exposed to tests for redaction
// and no-redirect behavior.
func doSecretUse(ctx context.Context, secretID int64, method, rawURL string, headers map[string]string, body, plain, mask string) (map[string]any, error) {
	sub := func(s string) string { return strings.ReplaceAll(s, secretPlaceholder, plain) }
	reqBody := sub(body)
	var rdr io.Reader
	if reqBody != "" {
		rdr = strings.NewReader(reqBody)
	}
	runCtx, cancel := context.WithTimeout(ctx, SecretUseTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			return nil, locale.NewError("Host header override is not allowed in use_secret")
		}
		req.Header.Set(k, sub(v))
	}
	client := &http.Client{
		Timeout: SecretUseTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // never follow redirects: would leak headers to another host
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	redact := func(s string) string {
		if plain == "" {
			return s
		}
		return strings.ReplaceAll(s, plain, mask)
	}
	respHeaders := map[string]string{}
	for k, vs := range resp.Header {
		respHeaders[k] = redact(strings.Join(vs, ", "))
	}
	return map[string]any{
		"status":         resp.StatusCode,
		"headers":        respHeaders,
		"body":           redact(string(raw)),
		"body_truncated": len(raw) >= 64*1024,
		"secret_ref":     fmt.Sprintf("secret_ref:#%d", secretID),
		"note":           "secret redacted in receipt; request went out with the real value",
	}, nil
}

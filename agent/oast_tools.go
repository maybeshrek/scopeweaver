package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/locale"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// Out-of-band interaction tools (pentest fork addition, #41).
//
//	oast_create — allocate a callback token for this task; returns the URL
//	              (from the oast_base_url setting) to embed in payloads.
//	oast_poll   — read recorded callback hits (method/path/query/headers/body/
//	              remote addr), optionally for one token and only after since_id.

const settingOASTBaseURL = "oast_base_url"

// OASTCreateTool allocates a callback token bound to the current task.
func (t *ToolSet) OASTCreateTool() actool.CoreTool {
	return t.writeExpTool("oast_create",
		locale.Text(t.language, "Create an out-of-band callback token for this task. Returns {token, url}; put the URL in SSRF/XXE/command-injection/email payloads and read interactions with oast_poll. The callback endpoint is public (no auth) so targets can reach it."),
		obj(map[string]any{
			"label": str(locale.Text(t.language, "Optional label describing where this token will be planted")),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			d := t.secretDB()
			if d == nil || t.taskID <= 0 {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "oast_create requires task context")), nil
			}
			var a struct {
				Label string `json:"label"`
			}
			_ = json.Unmarshal(in, &a)
			tok, err := d.CreateOASTToken(t.taskID, a.Label)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			base, _, _ := d.GetSetting(settingOASTBaseURL)
			base = strings.TrimRight(strings.TrimSpace(base), "/")
			url := "/oast/" + tok.Token
			if base != "" {
				url = base + "/oast/" + tok.Token
			}
			out := map[string]any{
				"token": tok.Token,
				"url":   url,
				"note":  "embed this URL in payloads; hits are visible via oast_poll",
			}
			if base == "" {
				out["warning"] = "oast_base_url is not set; prefix the path with the externally reachable platform host"
			}
			raw, _ := json.Marshal(out)
			return actool.Text(string(raw)), nil
		})
}

// OASTPollTool returns recorded out-of-band interactions.
func (t *ToolSet) OASTPollTool() actool.CoreTool {
	return t.readExpTool("oast_poll",
		locale.Text(t.language, "Read out-of-band callback hits recorded for this task (newest last, incremental by since_id). Filter by token to see hits for one planted payload. A hit is real evidence that the target made an out-of-band request; explain what it proves."),
		obj(map[string]any{
			"token":    str(locale.Text(t.language, "Optional token from oast_create to filter one callback")),
			"since_id": intp(locale.Text(t.language, "Optional: only return hits with id greater than this (incremental polling)")),
			"limit":    intp(locale.Text(t.language, "Maximum hits to return (default 50, max 200)")),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			d := t.secretDB()
			if d == nil || t.taskID <= 0 {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "oast_poll requires task context")), nil
			}
			var a struct {
				Token   string `json:"token"`
				SinceID int64  `json:"since_id"`
				Limit   int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			events, err := d.ListOASTEvents(t.taskID, strings.TrimSpace(a.Token), a.SinceID, a.Limit)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			lastID := a.SinceID
			if n := len(events); n > 0 {
				lastID = events[n-1].ID
			}
			raw, _ := json.Marshal(map[string]any{"events": events, "count": len(events), "last_id": lastID, "next_since_id": lastID})
			_ = fmt.Sprintf
			return actool.Text(string(raw)), nil
		})
}

var _ = db.ErrOASTTokenUnknown

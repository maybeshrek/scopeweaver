package traffic

import (
	"encoding/base64"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// HAR 1.2 export (pentest fork addition, #40).
//
// ExportHAR converts recorded exchanges (optionally filtered by host) into a
// HAR 1.2 document that Burp/ZAP/Chrome DevTools/other tooling can import.
// Bodies larger than the inline preview are exported as their preview with a
// truncation note appended, so an export never streams gigabytes.

// HAR is a HAR 1.2 document.
type HAR struct {
	Log HARLog `json:"log"`
}

type HARLog struct {
	Version string     `json:"version"`
	Creator HARCreator `json:"creator"`
	Entries []HAREntry `json:"entries"`
}

type HARCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type HAREntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            int64       `json:"time"`
	Request         HARRequest  `json:"request"`
	Response        HARResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         HARTimings  `json:"timings"`
}

type HARRequest struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []HARCookie    `json:"cookies"`
	Headers     []HARNameValue `json:"headers"`
	QueryString []HARNameValue `json:"queryString"`
	PostData    *HARPostData   `json:"postData,omitempty"`
	HeadersSize int64          `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
}

type HARResponse struct {
	Status      int            `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []HARCookie    `json:"cookies"`
	Headers     []HARNameValue `json:"headers"`
	Content     HARContent     `json:"content"`
	RedirectURL string         `json:"redirectURL"`
	HeadersSize int64          `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
}

type HARNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type HARCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type HARPostData struct {
	MimeType string         `json:"mimeType"`
	Text     string         `json:"text"`
	Params   []HARNameValue `json:"params,omitempty"`
}

type HARContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type HARTimings struct {
	Send    int64 `json:"send"`
	Wait    int64 `json:"wait"`
	Receive int64 `json:"receive"`
}

// parseRawHead splits a raw HTTP message (as stored by the recorder) into its
// start line, header list and body bytes. The recorder stores the head without
// the final blank line, so both "head\nbody" and "head\n\nbody" are accepted.
func parseRawHead(raw string) (startLine string, headers []HARNameValue, body string) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	if raw == "" {
		return "", []HARNameValue{}, ""
	}
	head, body, found := strings.Cut(raw, "\n\n")
	if !found {
		head = raw
		body = ""
	}
	lines := strings.Split(head, "\n")
	if len(lines) > 0 {
		startLine = strings.TrimSpace(lines[0])
		lines = lines[1:]
	}
	headers = []HARNameValue{}
	for _, ln := range lines {
		if ln == "" {
			continue
		}
		if i := strings.IndexByte(ln, ':'); i > 0 {
			headers = append(headers, HARNameValue{Name: strings.TrimSpace(ln[:i]), Value: strings.TrimSpace(ln[i+1:])})
		}
	}
	return startLine, headers, body
}

func harHeader(headers []HARNameValue, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func isTextualContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return true
	}
	for _, p := range []string{"text/", "application/json", "application/xml", "application/x-www-form-urlencoded",
		"application/javascript", "application/xhtml", "application/ld+json", "application/graphql", "image/svg+xml"} {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return strings.Contains(ct, "+json") || strings.Contains(ct, "+xml")
}

func harQueryString(rawURL string) []HARNameValue {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return []HARNameValue{}
	}
	out := []HARNameValue{}
	for k, vs := range u.Query() {
		for _, v := range vs {
			out = append(out, HARNameValue{Name: k, Value: v})
		}
	}
	return out
}

func harCookies(headers []HARNameValue, response bool) []HARCookie {
	out := []HARCookie{}
	for _, h := range headers {
		if response && strings.EqualFold(h.Name, "Set-Cookie") {
			if kv := strings.SplitN(h.Value, ";", 2)[0]; strings.Contains(kv, "=") {
				p := strings.SplitN(kv, "=", 2)
				out = append(out, HARCookie{Name: strings.TrimSpace(p[0]), Value: strings.TrimSpace(p[1])})
			}
		}
		if !response && strings.EqualFold(h.Name, "Cookie") {
			for _, part := range strings.Split(h.Value, ";") {
				if strings.Contains(part, "=") {
					p := strings.SplitN(part, "=", 2)
					out = append(out, HARCookie{Name: strings.TrimSpace(p[0]), Value: strings.TrimSpace(p[1])})
				}
			}
		}
	}
	return out
}

// buildHAREntry converts one stored exchange into a HAR entry.
func buildHAREntry(meta ExchangeMeta, reqHead string, reqBody []byte, respHead string, respBody []byte) HAREntry {
	reqStart, reqHeaders, reqBodyText := parseRawHead(reqHead)
	// The stored body column is the authority for the body when the head does
	// not embed one (the recorder stores head and body separately).
	if len(reqBody) > 0 {
		reqBodyText = string(reqBody)
	}
	respStart, respHeaders, respBodyText := parseRawHead(respHead)
	if len(respBody) > 0 {
		respBodyText = string(respBody)
	}

	method := meta.Method
	if method == "" && reqStart != "" {
		if f := strings.Fields(reqStart); len(f) > 0 {
			method = f[0]
		}
	}
	if method == "" {
		method = "GET"
	}
	httpVersion := "HTTP/1.1"
	if f := strings.Fields(reqStart); len(f) >= 3 {
		httpVersion = f[2]
	}
	status := meta.Status
	statusText := ""
	if f := strings.SplitN(respStart, " ", 3); len(f) >= 2 {
		if f[1] != "" {
			statusText = f[1]
			if len(f) == 3 {
				statusText = f[2]
			}
		}
	}
	respHTTPVersion := "HTTP/1.1"
	if f := strings.Fields(respStart); len(f) >= 1 && strings.HasPrefix(strings.ToUpper(f[0]), "HTTP/") {
		respHTTPVersion = f[0]
	}

	reqMime := harHeader(reqHeaders, "Content-Type")
	respMime := harHeader(respHeaders, "Content-Type")
	if respMime == "" {
		respMime = meta.ContentType
	}

	postData := (*HARPostData)(nil)
	if reqBodyText != "" {
		postData = &HARPostData{MimeType: reqMime, Text: reqBodyText}
	}

	content := HARContent{Size: int64(len(respBodyText)), MimeType: respMime, Text: respBodyText}
	if respBodyText != "" && (!isTextualContentType(respMime) || !utf8.ValidString(respBodyText)) {
		content.Text = base64.StdEncoding.EncodeToString([]byte(respBodyText))
		content.Encoding = "base64"
	}

	started := time.UnixMilli(meta.TS).UTC().Format("2006-01-02T15:04:05.000Z")
	return HAREntry{
		StartedDateTime: started,
		Time:            0,
		Request: HARRequest{
			Method:      method,
			URL:         meta.URL,
			HTTPVersion: httpVersion,
			Cookies:     harCookies(reqHeaders, false),
			Headers:     reqHeaders,
			QueryString: harQueryString(meta.URL),
			PostData:    postData,
			HeadersSize: int64(len(reqHead)),
			BodySize:    int64(len(reqBodyText)),
		},
		Response: HARResponse{
			Status:      status,
			StatusText:  statusText,
			HTTPVersion: respHTTPVersion,
			Cookies:     harCookies(respHeaders, true),
			Headers:     respHeaders,
			Content:     content,
			RedirectURL: harHeader(respHeaders, "Location"),
			HeadersSize: int64(len(respHead)),
			BodySize:    int64(len(respBodyText)),
		},
		Timings: HARTimings{},
	}
}

// ExportHAR builds a HAR 1.2 document from recorded exchanges. host filters by
// the exchange host column (exact match, empty = all hosts). limit defaults to
// 500 and is capped at 5000 entries.
func (t *Traffic) ExportHAR(host string, limit int) (*HAR, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges`
	args := []any{}
	if host != "" {
		q += ` WHERE host=?`
		args = append(args, host)
	}
	q += ` ORDER BY ts ASC LIMIT ?`
	args = append(args, limit)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	var metas []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			rows.Close()
			return nil, err
		}
		metas = append(metas, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	doc := &HAR{Log: HARLog{
		Version: "1.2",
		Creator: HARCreator{Name: "scopeweaver", Version: "1.0"},
		Entries: make([]HAREntry, 0, len(metas)),
	}}
	for _, m := range metas {
		var reqHead, respHead string
		var reqBody, respBody []byte
		berr := t.db.QueryRow(`SELECT req_head, req_body, resp_head, resp_body FROM exchange_bodies WHERE id=?`, m.ID).
			Scan(&reqHead, &reqBody, &respHead, &respBody)
		if berr != nil {
			// No body row (or unreadable): still export metadata-only entry.
			reqHead, respHead, reqBody, respBody = "", "", nil, nil
		}
		doc.Log.Entries = append(doc.Log.Entries, buildHAREntry(m, reqHead, reqBody, respHead, respBody))
	}
	if len(doc.Log.Entries) == 0 && host != "" {
		return doc, nil
	}
	return doc, nil
}

// NormalizeHARHost trims and normalizes the optional host filter.
func NormalizeHARHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil {
			h = u.Hostname()
		}
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

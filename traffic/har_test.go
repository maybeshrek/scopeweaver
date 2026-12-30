package traffic

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestBuildHAREntryFromStoredExchange(t *testing.T) {
	meta := ExchangeMeta{
		ID: "abc", TS: 1700000000000, Host: "app.example.test", Method: "POST",
		URL: "https://app.example.test/login?next=%2Fhome", Status: 302, ContentType: "text/html",
	}
	reqHead := "POST /login?next=%2Fhome HTTP/1.1\nHost: app.example.test\nContent-Type: application/x-www-form-urlencoded\nCookie: sid=abc; theme=dark"
	reqBody := []byte("user=admin&pass=secret")
	respHead := "HTTP/1.1 302 Found\nLocation: /home\nSet-Cookie: sid=new; Path=/\nContent-Type: text/html"
	respBody := []byte("<html>redirect</html>")
	e := buildHAREntry(meta, reqHead, reqBody, respHead, respBody)

	if e.Request.Method != "POST" || e.Request.URL != meta.URL {
		t.Fatalf("request mismatch: %+v", e.Request)
	}
	if e.Request.PostData == nil || e.Request.PostData.Text != "user=admin&pass=secret" {
		t.Fatalf("postData missing: %+v", e.Request.PostData)
	}
	if len(e.Request.Cookies) != 2 || e.Request.Cookies[0].Name != "sid" {
		t.Fatalf("request cookies: %+v", e.Request.Cookies)
	}
	if len(e.Request.QueryString) != 1 || e.Request.QueryString[0].Name != "next" {
		t.Fatalf("query string: %+v", e.Request.QueryString)
	}
	if e.Response.Status != 302 || e.Response.RedirectURL != "/home" {
		t.Fatalf("response: %+v", e.Response)
	}
	if e.Response.Content.Text != "<html>redirect</html>" {
		t.Fatalf("content text: %q", e.Response.Content.Text)
	}
	if len(e.Response.Cookies) != 1 || e.Response.Cookies[0].Name != "sid" {
		t.Fatalf("response cookies: %+v", e.Response.Cookies)
	}
	if !strings.HasPrefix(e.StartedDateTime, "2023-11-14T") {
		t.Fatalf("startedDateTime: %s", e.StartedDateTime)
	}
}

func TestBuildHAREntryBinaryBodyBase64(t *testing.T) {
	e := buildHAREntry(ExchangeMeta{Method: "GET", URL: "https://x.test/i.png", Status: 200, TS: 1},
		"GET /i.png HTTP/1.1", nil, "HTTP/1.1 200 OK\nContent-Type: image/png", []byte{0x89, 0x50, 0x00, 0xff})
	if e.Response.Content.Encoding != "base64" {
		t.Fatalf("expected base64 encoding, got %+v", e.Response.Content)
	}
	raw, err := base64.StdEncoding.DecodeString(e.Response.Content.Text)
	if err != nil || len(raw) != 4 || raw[0] != 0x89 {
		t.Fatalf("bad base64 content: %v %v", raw, err)
	}
}

func TestNormalizeHARHost(t *testing.T) {
	if h := NormalizeHARHost(" https://App.Example.test:8443/x "); h != "app.example.test" {
		t.Fatalf("host=%q", h)
	}
	if h := NormalizeHARHost(""); h != "" {
		t.Fatalf("empty host=%q", h)
	}
}

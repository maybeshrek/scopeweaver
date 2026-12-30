package db

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/cskwork/scopeweaver/locale"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// Task-scoped secrets vault (pentest fork addition).
//
// Threat model: LLM context, transcripts, facts, findings and reports must never
// contain a secret value. Tools see only SecretMeta (id, kind, label, mask,
// fingerprint hash, usage counters) and refer to a secret by id; the server-side
// use_secret executor substitutes {{secret}} in headers/body in memory and
// returns a receipt with the value redacted. Every reveal/use/delete is audited.
//
// Encryption: AES-256-GCM with a 32-byte key from settings.secret_key or the
// SCOPEWEAVER_SECRET_KEY / ARTEX_SECRET_KEY environment variable. The key is
// required to store or read secrets; without it the secret endpoints return an
// explicit "not configured" error instead of silently writing plaintext.

// SecretKeySetting is the settings table key holding the vault key (base64/hex).
const SecretKeySetting = "secret_key"

// Secret kinds accepted by CreateSecret.
const (
	SecretKindPassword = "password"
	SecretKindToken    = "token"
	SecretKindAPIKey   = "api_key"
	SecretKindHash     = "hash"
	SecretKindKey      = "key"
	SecretKindOther    = "other"
)

var (
	ErrSecretKeyMissing  = locale.NewError("secret vault key is not configured; set one in system settings or SCOPEWEAVER_SECRET_KEY")
	ErrSecretNotFound    = locale.NewError("secret not found")
	ErrSecretValueEmpty  = locale.NewError("secret value is required")
	ErrSecretKindInvalid = locale.NewError("invalid secret kind")
)

// ValidSecretKind reports whether kind is an accepted secret kind.
func ValidSecretKind(kind string) bool {
	switch kind {
	case SecretKindPassword, SecretKindToken, SecretKindAPIKey, SecretKindHash, SecretKindKey, SecretKindOther:
		return true
	}
	return false
}

// NormalizeSecretKeyValue parses a vault key given as 64 hex chars or base64
// (standard/URL, padded or raw) of exactly 32 bytes.
func NormalizeSecretKeyValue(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, locale.NewError("secret key is empty")
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, locale.NewError("secret key must be 32 bytes encoded as base64 or 64 hex characters")
}

// GenerateSecretKeyValue returns a fresh random vault key (base64 of 32 bytes).
func GenerateSecretKeyValue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// secretMask keeps the first 2 and last 4 runes of values long enough to be
// meaningfully masked; shorter values get a fixed mask so nothing leaks.
func secretMask(v string) string {
	r := []rune(v)
	if len(r) >= 10 {
		return string(r[:2]) + "…" + string(r[len(r)-4:])
	}
	return "****"
}

// secretFingerprint is a task-scoped HMAC-SHA256 of the value, used to dedupe
// identical secrets within one task without storing the value itself. Tasks
// are isolated: the same value in two tasks yields two different fingerprints
// and the secrets are not visible across tasks.
func secretFingerprint(key []byte, taskID int64, value string) string {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "task:%d|%s", taskID, value)
	return hex.EncodeToString(mac.Sum(nil))
}

func sealSecret(key []byte, plaintext string) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, gcm.Seal(nil, nonce, []byte(plaintext), nil), nil
}

func openSecret(key []byte, nonce, ciphertext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", locale.NewError("secret payload is corrupted")
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", locale.NewError("secret could not be decrypted with the current key")
	}
	return string(plain), nil
}

// SecretMeta is the model-visible view of a secret: never contains the value.
type SecretMeta struct {
	ID         int64      `json:"id"`
	TaskID     int64      `json:"task_id"`
	Kind       string     `json:"kind"`
	Label      string     `json:"label"`
	Mask       string     `json:"mask"`
	Verified   bool       `json:"verified"`
	UseCount   int64      `json:"use_count"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// SecretCreateResult is returned by CreateSecret; Duplicate is true when an
// identical value already existed in the task and the existing secret is
// returned instead of a second row.
type SecretCreateResult struct {
	Secret    *SecretMeta `json:"secret"`
	Duplicate bool        `json:"duplicate"`
}

// SecretAuditEntry is one row of the secret audit log (no values).
type SecretAuditEntry struct {
	ID        int64     `json:"id"`
	SecretID  *int64    `json:"secret_id,omitempty"`
	TaskID    int64     `json:"task_id"`
	Action    string    `json:"action"`
	Actor     string    `json:"actor"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// SecretKey resolves the vault key: environment first (SCOPEWEAVER_SECRET_KEY,
// then ARTEX_SECRET_KEY), then settings.secret_key. Returns ErrSecretKeyMissing
// when no key is configured.
func (d *DB) SecretKey() ([]byte, error) {
	for _, env := range []string{"SCOPEWEAVER_SECRET_KEY", "ARTEX_SECRET_KEY"} {
		if raw := strings.TrimSpace(os.Getenv(env)); raw != "" {
			return NormalizeSecretKeyValue(raw)
		}
	}
	if d == nil {
		return nil, ErrSecretKeyMissing
	}
	raw, ok, err := d.GetSetting(SecretKeySetting)
	if err != nil {
		return nil, err
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, ErrSecretKeyMissing
	}
	return NormalizeSecretKeyValue(raw)
}

// SecretKeyConfigured reports whether a usable vault key exists.
func (d *DB) SecretKeyConfigured() bool {
	k, err := d.SecretKey()
	return err == nil && len(k) == 32
}

// SetSecretKey validates and persists the vault key (normalized to base64).
func (d *DB) SetSecretKey(raw string) error {
	key, err := NormalizeSecretKeyValue(raw)
	if err != nil {
		return err
	}
	if len(key) != 32 {
		return locale.NewError("secret key must be 32 bytes encoded as base64 or 64 hex characters")
	}
	return d.SetSetting(SecretKeySetting, base64.StdEncoding.EncodeToString(key))
}

// ClearSecretKey removes the persisted vault key (environment key still applies).
func (d *DB) ClearSecretKey() error {
	return d.SetSetting(SecretKeySetting, "")
}

const secretMetaCols = `id, task_id, kind, label, mask, verified, use_count, last_used_at, created_at`

func scanSecretMeta(sc interface{ Scan(...any) error }) (*SecretMeta, error) {
	var m SecretMeta
	var last sql.NullTime
	if err := sc.Scan(&m.ID, &m.TaskID, &m.Kind, &m.Label, &m.Mask, &m.Verified, &m.UseCount, &last, &m.CreatedAt); err != nil {
		return nil, err
	}
	if last.Valid {
		t := last.Time
		m.LastUsedAt = &t
	}
	return &m, nil
}

// CreateSecret encrypts and stores a value for the task. An identical value
// already stored for the task returns the existing secret with Duplicate=true
// (HMAC fingerprint, so no plaintext comparison happens in the database).
func (d *DB) CreateSecret(taskID int64, kind, label, value, actor string) (*SecretCreateResult, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, ErrSecretValueEmpty
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		kind = SecretKindPassword
	}
	if !ValidSecretKind(kind) {
		return nil, ErrSecretKindInvalid
	}
	label = strings.TrimSpace(label)
	if len(label) > 200 {
		label = label[:200]
	}
	key, err := d.SecretKey()
	if err != nil {
		return nil, err
	}
	fp := secretFingerprint(key, taskID, value)
	nonce, cipherText, err := sealSecret(key, value)
	if err != nil {
		return nil, err
	}
	mask := secretMask(value)
	var id int64
	err = d.QueryRow(`INSERT INTO task_secrets(task_id, kind, label, value_nonce, value_cipher, fingerprint, mask)
VALUES($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (task_id, fingerprint) DO NOTHING
RETURNING id`, taskID, kind, label, nonce, cipherText, fp, mask).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		// Duplicate value for this task: surface the existing secret.
		m, gerr := scanSecretMeta(d.QueryRow(`SELECT `+secretMetaCols+` FROM task_secrets WHERE task_id=$1 AND fingerprint=$2`, taskID, fp))
		if gerr != nil {
			return nil, gerr
		}
		return &SecretCreateResult{Secret: m, Duplicate: true}, nil
	}
	if err != nil {
		return nil, err
	}
	m, err := scanSecretMeta(d.QueryRow(`SELECT `+secretMetaCols+` FROM task_secrets WHERE id=$1`, id))
	if err != nil {
		return nil, err
	}
	d.auditSecret(taskID, &id, "created", actor, fmt.Sprintf("kind=%s mask=%s", kind, mask))
	return &SecretCreateResult{Secret: m}, nil
}

// ListSecrets returns masked metadata for all secrets of the task.
func (d *DB) ListSecrets(taskID int64) ([]SecretMeta, error) {
	rows, err := d.Query(`SELECT `+secretMetaCols+` FROM task_secrets WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecretMeta{}
	for rows.Next() {
		m, err := scanSecretMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// RevealSecret decrypts one secret and records an audited reveal. The caller
// must be an explicit human/API action; agent tools never call this.
func (d *DB) RevealSecret(taskID, secretID int64, actor string) (string, *SecretMeta, error) {
	key, err := d.SecretKey()
	if err != nil {
		return "", nil, err
	}
	var nonce, cipherText []byte
	var m *SecretMeta
	row := d.QueryRow(`SELECT `+secretMetaCols+`, value_nonce, value_cipher FROM task_secrets WHERE id=$1 AND task_id=$2`, secretID, taskID)
	var mm SecretMeta
	var last sql.NullTime
	if err := row.Scan(&mm.ID, &mm.TaskID, &mm.Kind, &mm.Label, &mm.Mask, &mm.Verified, &mm.UseCount, &last, &mm.CreatedAt, &nonce, &cipherText); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil, ErrSecretNotFound
		}
		return "", nil, err
	}
	if last.Valid {
		t := last.Time
		mm.LastUsedAt = &t
	}
	m = &mm
	plain, err := openSecret(key, nonce, cipherText)
	if err != nil {
		return "", nil, err
	}
	d.auditSecret(taskID, &secretID, "revealed", actor, fmt.Sprintf("mask=%s", m.Mask))
	return plain, m, nil
}

// DeleteSecret removes a secret from the task and audits the deletion.
func (d *DB) DeleteSecret(taskID, secretID int64, actor string) (bool, error) {
	var mask string
	err := d.QueryRow(`SELECT mask FROM task_secrets WHERE id=$1 AND task_id=$2`, secretID, taskID).Scan(&mask)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	d.auditSecret(taskID, &secretID, "deleted", actor, fmt.Sprintf("mask=%s", mask))
	res, err := d.Exec(`DELETE FROM task_secrets WHERE id=$1 AND task_id=$2`, secretID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListSecretAudit returns the newest audit rows for a task.
func (d *DB) ListSecretAudit(taskID int64, limit int) ([]SecretAuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, secret_id, task_id, action, actor, detail, created_at FROM secret_audit WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecretAuditEntry{}
	for rows.Next() {
		var e SecretAuditEntry
		var sid sql.NullInt64
		if err := rows.Scan(&e.ID, &sid, &e.TaskID, &e.Action, &e.Actor, &e.Detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		if sid.Valid {
			v := sid.Int64
			e.SecretID = &v
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SecretValueForUse loads and decrypts a secret for the server-side use_secret
// executor. It does NOT record an audit row by itself; RecordSecretUse does.
func (d *DB) SecretValueForUse(taskID, secretID int64) (string, *SecretMeta, error) {
	key, err := d.SecretKey()
	if err != nil {
		return "", nil, err
	}
	var nonce, cipherText []byte
	var mm SecretMeta
	var last sql.NullTime
	err = d.QueryRow(`SELECT `+secretMetaCols+`, value_nonce, value_cipher FROM task_secrets WHERE id=$1 AND task_id=$2`, secretID, taskID).
		Scan(&mm.ID, &mm.TaskID, &mm.Kind, &mm.Label, &mm.Mask, &mm.Verified, &mm.UseCount, &last, &mm.CreatedAt, &nonce, &cipherText)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrSecretNotFound
	}
	if err != nil {
		return "", nil, err
	}
	if last.Valid {
		t := last.Time
		mm.LastUsedAt = &t
	}
	plain, err := openSecret(key, nonce, cipherText)
	if err != nil {
		return "", nil, err
	}
	return plain, &mm, nil
}

// RecordSecretUse bumps the usage counters and writes the "used" audit row.
func (d *DB) RecordSecretUse(taskID, secretID int64, actor, detail string) error {
	if _, err := d.Exec(`UPDATE task_secrets SET use_count=use_count+1, last_used_at=now() WHERE id=$1 AND task_id=$2`, secretID, taskID); err != nil {
		return err
	}
	d.auditSecret(taskID, &secretID, "used", actor, detail)
	return nil
}

// auditSecret writes one audit row. Audit writes are best-effort: a failure
// must not block the primary action (the secret itself is already persisted).
func (d *DB) auditSecret(taskID int64, secretID *int64, action, actor, detail string) {
	if len(detail) > 500 {
		detail = detail[:500]
	}
	_, _ = d.Exec(`INSERT INTO secret_audit(secret_id, task_id, action, actor, detail) VALUES($1,$2,$3,$4,$5)`,
		secretID, taskID, action, actor, detail)
}

// TaskAllowlist is the set of hosts (domains / IPs / CIDRs) a task is allowed
// to touch — task assets plus task/company scope. use_secret refuses to send
// credentials to any host outside it.
type TaskAllowlist struct {
	domains []string
	ips     []string
	nets    []*net.IPNet
}

// NormalizeHost lowercases, trims a trailing dot and strips a port if present.
func NormalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = strings.TrimSuffix(h, ".")
	}
	return host
}

// HostFromURL returns the normalized hostname of an http(s) URL, or "".
func HostFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return NormalizeHost(u.Hostname())
}

func (a *TaskAllowlist) addDomain(d string) {
	d = NormalizeHost(d)
	d = strings.TrimPrefix(d, "*.")
	if d == "" {
		return
	}
	for _, x := range a.domains {
		if x == d {
			return
		}
	}
	a.domains = append(a.domains, d)
}

func (a *TaskAllowlist) addIP(ip string) {
	ip = NormalizeHost(ip)
	if ip == "" {
		return
	}
	for _, x := range a.ips {
		if x == ip {
			return
		}
	}
	a.ips = append(a.ips, ip)
}

func (a *TaskAllowlist) addNet(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	if _, n, err := net.ParseCIDR(raw); err == nil {
		a.nets = append(a.nets, n)
		return
	}
	if ip := net.ParseIP(raw); ip != nil {
		a.addIP(ip.String())
	}
}

// Allows reports whether host (domain or IP) is inside the allowlist. Domain
// entries cover their subdomains; CIDRs cover their IPs.
func (a *TaskAllowlist) Allows(host string) bool {
	host = NormalizeHost(host)
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, x := range a.ips {
			if xip := net.ParseIP(x); xip != nil && xip.Equal(ip) {
				return true
			}
		}
		for _, n := range a.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, d := range a.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// TaskAllowlist builds the allowlist for a task from its linked assets and its
// task/company scope entries.
func (d *DB) TaskAllowlist(taskID int64) (*TaskAllowlist, error) {
	al := &TaskAllowlist{}
	if taskID <= 0 {
		return al, nil
	}
	rows, err := d.Query(`SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM task_asset_links l JOIN assets a ON a.id=l.asset_id WHERE l.task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var domain, ip, rawURL string
		if err := rows.Scan(&domain, &ip, &rawURL); err != nil {
			rows.Close()
			return nil, err
		}
		if domain != "" {
			al.addDomain(domain)
		}
		if ip != "" {
			al.addIP(ip)
		}
		if h := HostFromURL(rawURL); h != "" {
			if net.ParseIP(h) != nil {
				al.addIP(h)
			} else {
				al.addDomain(h)
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	srows, err := d.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,'') FROM task_scope WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	for srows.Next() {
		var kind, domain, netText string
		if err := srows.Scan(&kind, &domain, &netText); err != nil {
			srows.Close()
			return nil, err
		}
		switch kind {
		case "root_domain", "subdomain":
			al.addDomain(domain)
		case "ip", "cidr":
			al.addNet(netText)
		}
	}
	if err := srows.Err(); err != nil {
		srows.Close()
		return nil, err
	}
	srows.Close()

	crows, err := d.Query(`SELECT COALESCE(cs.domain,''), COALESCE(cs.net::text,'')
FROM task_scope ts JOIN company_scope cs ON cs.company_id = ts.company_id
WHERE ts.task_id=$1 AND ts.kind='company'`, taskID)
	if err != nil {
		return nil, err
	}
	for crows.Next() {
		var domain, netText string
		if err := crows.Scan(&domain, &netText); err != nil {
			crows.Close()
			return nil, err
		}
		if domain != "" {
			al.addDomain(domain)
		}
		if netText != "" {
			al.addNet(netText)
		}
	}
	if err := crows.Err(); err != nil {
		crows.Close()
		return nil, err
	}
	crows.Close()
	return al, nil
}

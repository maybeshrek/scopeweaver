package db

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestNormalizeSecretKeyValue(t *testing.T) {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	if b, err := NormalizeSecretKeyValue(hex.EncodeToString(raw)); err != nil || len(b) != 32 {
		t.Fatalf("hex key rejected: %v", err)
	}
	if b, err := NormalizeSecretKeyValue(base64.StdEncoding.EncodeToString(raw)); err != nil || string(b) != string(raw) {
		t.Fatalf("base64 key rejected: %v", err)
	}
	if b, err := NormalizeSecretKeyValue(base64.RawURLEncoding.EncodeToString(raw)); err != nil || len(b) != 32 {
		t.Fatalf("raw-url base64 key rejected: %v", err)
	}
	if _, err := NormalizeSecretKeyValue("short"); err == nil {
		t.Fatal("short key must be rejected")
	}
	if _, err := NormalizeSecretKeyValue(""); err == nil {
		t.Fatal("empty key must be rejected when explicitly normalized")
	}
}

func TestSealOpenSecretRoundTripAndTamper(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	nonce, ct, err := sealSecret(key, "P@ssw0rd-very-long-value")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ct), "P@ssw0rd") {
		t.Fatal("ciphertext leaks plaintext")
	}
	got, err := openSecret(key, nonce, ct)
	if err != nil || got != "P@ssw0rd-very-long-value" {
		t.Fatalf("round-trip failed: %q %v", got, err)
	}
	// Wrong key must fail (GCM auth).
	other := make([]byte, 32)
	_, _ = rand.Read(other)
	if _, err := openSecret(other, nonce, ct); err == nil {
		t.Fatal("decryption with wrong key unexpectedly succeeded")
	}
	// Tampered ciphertext must fail.
	ct[0] ^= 0xff
	if _, err := openSecret(key, nonce, ct); err == nil {
		t.Fatal("tampered ciphertext unexpectedly decrypted")
	}
}

func TestSecretMask(t *testing.T) {
	if got := secretMask("Sup3rS3cretPass"); got != "Su…Pass" {
		t.Errorf("mask = %q", got)
	}
	if got := secretMask("short"); got != "****" {
		t.Errorf("short mask = %q", got)
	}
	if got := secretMask("0123456789"); got != "01…6789" {
		t.Errorf("10-char mask = %q", got)
	}
}

func TestSecretFingerprintTaskScoped(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	a := secretFingerprint(key, 1, "hunter2")
	b := secretFingerprint(key, 2, "hunter2")
	if a == b {
		t.Fatal("same value in different tasks must not share fingerprint")
	}
	if a != secretFingerprint(key, 1, "hunter2") {
		t.Fatal("fingerprint is not deterministic")
	}
	if a == secretFingerprint(key, 1, "hunter3") {
		t.Fatal("different values must not share fingerprint")
	}
}

func TestTaskAllowlistAllows(t *testing.T) {
	al := &TaskAllowlist{}
	al.addDomain("example.test")
	al.addIP("203.0.113.10")
	al.addNet("198.51.100.0/24")
	al.addDomain("*.wild.test")

	cases := []struct {
		host string
		want bool
	}{
		{"example.test", true},
		{"api.example.test", true},
		{"EXAMPLE.TEST.", true},
		{"example.test:8443", true},
		{"evilexample.test", false},
		{"example.test.evil.com", false},
		{"203.0.113.10", true},
		{"203.0.113.11", false},
		{"198.51.100.77", true},
		{"198.51.101.1", false},
		{"a.wild.test", true},
		{"", false},
	}
	for _, c := range cases {
		if got := al.Allows(c.host); got != c.want {
			t.Errorf("Allows(%q) = %v, want %v", c.host, got, c.want)
		}
	}
	if h := HostFromURL("https://API.Example.test:9443/login?a=1"); h != "api.example.test" {
		t.Errorf("HostFromURL = %q", h)
	}
}

// DB-backed tests skip automatically when no test DSN is configured.
func TestSecretsVaultDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	key, err := GenerateSecretKeyValue()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCOPEWEAVER_SECRET_KEY", "")
	t.Setenv("ARTEX_SECRET_KEY", "")
	if err := d.SetSecretKey(key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.ClearSecretKey() })

	task, err := d.CreateTask("secret vault test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	res, err := d.CreateSecret(task.ID, SecretKindPassword, "admin", "P@ssw0rd-12345!", "tester")
	if err != nil {
		t.Fatal(err)
	}
	if res.Duplicate || res.Secret == nil || res.Secret.Mask != "P@…345!" {
		t.Fatalf("unexpected create result: %+v", res)
	}
	dup, err := d.CreateSecret(task.ID, SecretKindPassword, "again", "P@ssw0rd-12345!", "tester")
	if err != nil || !dup.Duplicate || dup.Secret.ID != res.Secret.ID {
		t.Fatalf("expected duplicate: %+v err=%v", dup, err)
	}
	list, err := d.ListSecrets(task.ID)
	if err != nil || len(list) != 1 || list[0].Mask != res.Secret.Mask {
		t.Fatalf("list=%+v err=%v", list, err)
	}
	plain, meta, err := d.RevealSecret(task.ID, res.Secret.ID, "tester")
	if err != nil || plain != "P@ssw0rd-12345!" || meta.ID != res.Secret.ID {
		t.Fatalf("reveal failed: %q %v", plain, err)
	}
	if err := d.RecordSecretUse(task.ID, res.Secret.ID, "worker", "POST https://example.test/login"); err != nil {
		t.Fatal(err)
	}
	audit, err := d.ListSecretAudit(task.ID, 10)
	if err != nil || len(audit) < 3 {
		t.Fatalf("audit=%+v err=%v", audit, err)
	}
	ok, err := d.DeleteSecret(task.ID, res.Secret.ID, "tester")
	if err != nil || !ok {
		t.Fatalf("delete failed: %v %v", ok, err)
	}
}

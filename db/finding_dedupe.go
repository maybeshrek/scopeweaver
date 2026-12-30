package db

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"errors"
	"github.com/cskwork/scopeweaver/locale"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Finding dedupe by root-cause signature (pentest fork addition, #38).
//
// The model may supply root_cause / endpoint / param / kind_tag on
// report_finding. The server derives root_cause_sig =
// sha1(vulnclass | normalized route | param | kindTag). If the same task
// already has a non-duplicate finding with the same signature, no second
// finding is created: a finding_instances row records the new location
// (host/endpoint/param/note) and the tool returns duplicate=true, dup_of,
// instance_id. force_new=true overrides.

// SettingFindingFamilyQuota enables the soft quota on findings per family_key
// (0 = disabled). Stored in the settings KV table as a decimal integer.
const SettingFindingFamilyQuota = "finding_family_quota"

// checkFindingFamilyQuotaTx enforces the soft family quota inside the finding
// transaction: when family_key is set and the number of active (non-terminal,
// non-duplicate) findings with the same family_key reaches the quota, the new
// finding is refused unless override_reason is supplied.
func checkFindingFamilyQuotaTx(tx *sql.Tx, taskID int64, familyKey string) error {
	if taskID <= 0 || strings.TrimSpace(familyKey) == "" {
		return nil
	}
	var raw string
	if err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, SettingFindingFamilyQuota).Scan(&raw); err != nil {
		return nil // unset or read failure → quota disabled
	}
	quota, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || quota <= 0 {
		return nil
	}
	var count int
	var ids string
	if err := tx.QueryRow(`SELECT count(*), COALESCE(string_agg(id::text, ',' ORDER BY id), '') FROM findings
WHERE task_id=$1 AND family_key=$2 AND status NOT IN ('duplicate','fixed','false_positive','ignored','resolved')`, taskID, familyKey).Scan(&count, &ids); err != nil {
		return err
	}
	if count >= quota {
		return locale.Errorf("finding family %q already has %d active finding(s) (ids: %s), quota is %d; pass override_reason to add another", familyKey, count, ids, quota)
	}
	return nil
}

var (
	findingDynamicSeg = regexp.MustCompile(`^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$`)
	findingSlashRun   = regexp.MustCompile(`/{2,}`)
)

// NormalizeEndpoint reduces an endpoint/URL to a route signature: scheme+host
// stripped, query/fragment dropped, lowercase, numeric / UUID / long-hex path
// segments replaced with {id}, duplicate slashes collapsed, trailing slash
// trimmed. Returns "" for an empty input.
func NormalizeEndpoint(endpoint string) string {
	e := strings.TrimSpace(endpoint)
	if e == "" {
		return ""
	}
	// Accept "METHOD /path" input from the model.
	if i := strings.IndexAny(e, " \t"); i > 0 && strings.HasPrefix(strings.TrimSpace(e[i+1:]), "/") {
		switch strings.ToUpper(e[:i]) {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			e = strings.TrimSpace(e[i+1:])
		}
	}
	if strings.Contains(e, "://") {
		if u, err := url.Parse(e); err == nil && u.Path != "" {
			e = u.Path
		}
	} else if i := strings.IndexAny(e, "?#"); i >= 0 {
		e = e[:i]
	}
	if i := strings.IndexAny(e, "?#"); i >= 0 {
		e = e[:i]
	}
	e = strings.ToLower(e)
	if !strings.HasPrefix(e, "/") {
		// Could be a raw "host/path" or "path". Treat the first segment as a host
		// if it looks like one (contains a dot and no wildcard).
		if i := strings.IndexByte(e, '/'); i > 0 {
			first := e[:i]
			if strings.Contains(first, ".") && !strings.ContainsAny(first, "{}") {
				e = e[i:]
			}
		} else if strings.Contains(e, ".") && !strings.Contains(e, "/") {
			return ""
		}
		if !strings.HasPrefix(e, "/") {
			e = "/" + e
		}
	}
	parts := strings.Split(e, "/")
	for i, seg := range parts {
		if findingDynamicSeg.MatchString(seg) {
			parts[i] = "{id}"
		}
	}
	out := strings.Join(parts, "/")
	out = findingSlashRun.ReplaceAllString(out, "/")
	out = strings.TrimRight(out, "/")
	if out == "" {
		out = "/"
	}
	return out
}

// RootCauseSignature computes the dedupe key. vulnClass and kindTag are
// lowercased; endpoint is normalized; param is lowercased. An empty route and
// empty param and empty kindTag yield "" (dedupe disabled).
func RootCauseSignature(vulnClass, endpoint, param, kindTag string) string {
	route := NormalizeEndpoint(endpoint)
	param = strings.ToLower(strings.TrimSpace(param))
	kindTag = strings.ToLower(strings.TrimSpace(kindTag))
	vulnClass = strings.ToLower(strings.TrimSpace(vulnClass))
	if route == "" && param == "" && kindTag == "" {
		return ""
	}
	h := sha1.Sum([]byte(vulnClass + "|" + route + "|" + param + "|" + kindTag))
	return hex.EncodeToString(h[:])
}

// FindingInstance is one additional location of the same root cause.
type FindingInstance struct {
	ID        int64     `json:"id"`
	FindingID int64     `json:"finding_id"`
	Host      string    `json:"host"`
	Endpoint  string    `json:"endpoint"`
	Param     string    `json:"param"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

func hostOfEndpoint(endpoint string) string {
	e := strings.TrimSpace(endpoint)
	if e == "" {
		return ""
	}
	// Accept "METHOD /path" input from the model.
	if i := strings.IndexAny(e, " \t"); i > 0 && strings.HasPrefix(strings.TrimSpace(e[i+1:]), "/") {
		switch strings.ToUpper(e[:i]) {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			e = strings.TrimSpace(e[i+1:])
		}
	}
	if strings.Contains(e, "://") {
		if u, err := url.Parse(e); err == nil {
			return NormalizeHost(u.Hostname())
		}
	}
	return ""
}

func findDuplicateFindingTx(tx *sql.Tx, taskID int64, sig string) (findingID, nodeID int64, err error) {
	if taskID <= 0 || sig == "" {
		return 0, 0, nil
	}
	err = tx.QueryRow(`SELECT id, COALESCE(node_id, 0) FROM findings
WHERE task_id=$1 AND root_cause_sig=$2 AND status <> 'duplicate' AND COALESCE(dup_of, 0) = 0
ORDER BY id ASC LIMIT 1`, taskID, sig).Scan(&findingID, &nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	return findingID, nodeID, nil
}

func appendFindingInstanceTx(tx *sql.Tx, findingID int64, host, endpoint, param, note string) (int64, error) {
	if len(note) > 1000 {
		note = note[:1000]
	}
	var id int64
	err := tx.QueryRow(`INSERT INTO finding_instances(finding_id, host, endpoint, param, note)
VALUES($1,$2,$3,$4,$5) RETURNING id`, findingID, host, endpoint, param, note).Scan(&id)
	return id, err
}

// ListFindingInstances returns the "same root cause" instances for a finding.
func (d *DB) ListFindingInstances(findingID int64) ([]FindingInstance, error) {
	rows, err := d.Query(`SELECT id, finding_id, host, endpoint, param, note, created_at FROM finding_instances WHERE finding_id=$1 ORDER BY id ASC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingInstance{}
	for rows.Next() {
		var fi FindingInstance
		if err := rows.Scan(&fi.ID, &fi.FindingID, &fi.Host, &fi.Endpoint, &fi.Param, &fi.Note, &fi.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, fi)
	}
	return out, rows.Err()
}

// MergeFindingInto marks sourceID as a duplicate of targetID, moves its
// instances to the target and records dup_of. Used by the manual merge action.
func (d *DB) MergeFindingInto(sourceID, targetID int64) error {
	if sourceID <= 0 || targetID <= 0 || sourceID == targetID {
		return locale.NewError("merge requires two distinct finding ids")
	}
	return d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		var ok bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1) AND EXISTS(SELECT 1 FROM findings WHERE id=$2)`, sourceID, targetID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrFindingNotFound
		}
		if _, err := tx.Exec(`UPDATE finding_instances SET finding_id=$1 WHERE finding_id=$2`, targetID, sourceID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE findings SET status='duplicate', dup_of=$1 WHERE id=$2`, targetID, sourceID); err != nil {
			return err
		}
		return nil
	})
}

// FindingRootCauseInfo returns the dedupe metadata stored on a finding.
func (d *DB) FindingRootCauseInfo(findingID int64) (sig, rootCause, endpoint, param, familyKey string, dupOf int64, err error) {
	var dup sql.NullInt64
	err = d.QueryRow(`SELECT COALESCE(root_cause_sig,''), COALESCE(root_cause,''), COALESCE(endpoint,''), COALESCE(param,''), COALESCE(family_key,''), dup_of FROM findings WHERE id=$1`, findingID).
		Scan(&sig, &rootCause, &endpoint, &param, &familyKey, &dup)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", "", "", 0, nil
	}
	if err != nil {
		return "", "", "", "", "", 0, err
	}
	if dup.Valid {
		dupOf = dup.Int64
	}
	return sig, rootCause, endpoint, param, familyKey, dupOf, nil
}

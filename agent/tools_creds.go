package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Task credential tools (#3, #766): a per-task record of test accounts and of
// secrets recovered from the target. User-declared accounts are injected into
// the worker's graph overview; accounts the agent registers itself are recorded
// via save_task_credential. A recovered secret is source=target and is only for
// the domain on its row.

// TargetCredentialUseLimit is the instruction attached to a secret recovered
// from the target. It is not permission to try that secret anywhere else.
const TargetCredentialUseLimit = "target-supplied: use this secret only against the domain on this row. Do not send it to an identity provider, a cloud API, or a package index."

func (t *ToolSet) saveTaskCredential() actool.CoreTool {
	return writeTool(
		"save_task_credential",
		"Record (or update) a test account for this task's target. ALWAYS call this immediately after registering an account on the target, with the exact username and password you chose, so the account is not lost. Also use it to update a known account whose password changed. Set recovered=true when the secret was found on the target (a token, a seed, a password in a response) rather than chosen by you; that row is only for its own domain and must not be sent to an identity provider, a cloud API, or a package index. Set recovered=false for a secret you chose. Existing operator-provided passwords cannot be overwritten by an agent. Same (domain, username) is overwritten in place, not duplicated.\n"+
			"Returns: {saved, id, domain, username, source}. saved is false when an operator-declared account was left unchanged; that result includes reason and does not include the password. A recovered secret also returns use_limit.",
		obj(map[string]any{
			"domain":    str("domain or host the account belongs to (e.g. target.example.com)"),
			"username":  str("login name / email used"),
			"password":  str("the exact password that was set — required"),
			"note":      str("optional context, e.g. which registration flow created it"),
			"recovered": map[string]any{"type": "boolean", "description": "true when this secret was found on the target, false when chosen by you"},
		}, "domain", "username", "password", "recovered"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Domain    string `json:"domain"`
				Username  string `json:"username"`
				Password  string `json:"password"`
				Note      string `json:"note"`
				Recovered *bool  `json:"recovered"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.Recovered == nil {
				return actool.Errorf("invalid input: recovered must be explicitly true or false"), nil
			}
			if t.ts == nil {
				return actool.Errorf("save_task_credential is not enabled: task store is not initialized"), nil
			}
			taskID := t.taskID
			if taskID <= 0 {
				var err error
				taskID, err = t.ts.TaskID()
				if err != nil || taskID <= 0 {
					return actool.Errorf("save_task_credential is only available inside a task"), nil
				}
				t.taskID = taskID
			}
			source := db.TaskCredentialSourceAgent
			if *a.Recovered {
				source = db.TaskCredentialSourceTarget
			}
			c, err := t.ts.UpsertTaskCredential(taskID, db.TaskCredentialInput{
				Domain: a.Domain, Username: a.Username, Password: a.Password,
				Source: source, Note: a.Note,
			})
			return taskCredentialSaveResult(c, err)
		})
}

func taskCredentialSaveResult(c db.TaskCredential, err error) (actool.Result, error) {
	if errors.Is(err, db.ErrTaskCredentialKept) {
		return jsonResult(map[string]any{
			"saved": false, "id": c.ID, "domain": c.Domain, "username": c.Username, "source": c.Source,
			"reason": "operator-declared account was left unchanged",
		})
	}
	if err != nil {
		return actool.Errorf("save_task_credential failed: " + err.Error()), nil
	}
	out := map[string]any{
		"saved": true, "id": c.ID, "domain": c.Domain, "username": c.Username, "source": c.Source,
	}
	if c.Source == db.TaskCredentialSourceTarget {
		out["use_limit"] = TargetCredentialUseLimit
	}
	return jsonResult(out)
}

func (t *ToolSet) listTaskCredentials() actool.CoreTool {
	return writeTool(
		"list_task_credentials",
		"List task credential metadata. Pass domain to restrict results to that domain; without a domain, only metadata is returned. DOMAIN-BINDING RULE: NEVER send credentials to an unrelated domain. Target-supplied passwords are omitted.",
		obj(map[string]any{
			"domain": str("optional: filter accounts to a specific domain or host (recommended — request only the domain you are actively testing)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Domain string `json:"domain"`
			}
			if len(bytes.TrimSpace(in)) > 0 {
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("invalid input: " + err.Error()), nil
				}
			}
			if t.ts == nil {
				return actool.Errorf("list_task_credentials is not enabled: task store is not initialized"), nil
			}
			taskID := t.taskID
			if taskID <= 0 {
				var err error
				taskID, err = t.ts.TaskID()
				if err != nil || taskID <= 0 {
					return actool.Errorf("list_task_credentials is only available inside a task"), nil
				}
				t.taskID = taskID
			}
			domainFilter := strings.TrimSpace(a.Domain)
			list, err := t.ts.TaskCredentialProjections(taskID, domainFilter != "")
			if err != nil {
				return actool.Errorf("list_task_credentials failed: " + err.Error()), nil
			}
			rows := make([]map[string]any, 0, len(list))
			for _, c := range list {
				if domainFilter != "" && !credDomainMatches(c.Domain, domainFilter) {
					continue
				}
				row := map[string]any{
					"id": c.ID, "domain": c.Domain, "username": c.Username,
					"has_password": c.HasPassword, "source": c.Source, "note": c.Note,
				}
				if c.Password != "" {
					row["password"] = c.Password
				}
				if c.SecretSource != "" && c.SecretSource != c.Source {
					row["secret_source"] = c.SecretSource
				}
				if c.Source == db.TaskCredentialSourceTarget || c.SecretSource == db.TaskCredentialSourceTarget {
					row["use_limit"] = TargetCredentialUseLimit
				}
				rows = append(rows, row)
			}
			return jsonResult(map[string]any{"credentials": rows})
		})
}

// parseCredDomain extracts normalized lowercase host (with canonical IP
// literals) and optional port from a credential domain or filter value (bare
// host, host:port, [ipv6]:port, or URL). HTTP/HTTPS URLs without an explicit
// port resolve to their scheme default ("80"/"443"), while bare-host inputs
// leave port empty so they continue to act as port wildcards.
func parseCredDomain(raw string) (host, port string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	var defaultPort string
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			switch strings.ToLower(u.Scheme) {
			case "http":
				defaultPort = "80"
			case "https":
				defaultPort = "443"
			}
			s = u.Host
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if _, after, ok := strings.Cut(s, "@"); ok {
		s = after
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	canonicalHost := func(h string) string {
		h = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(h), "]"), "[")
		h = strings.TrimSuffix(strings.ToLower(h), ".")
		if addr, err := netip.ParseAddr(h); err == nil {
			return addr.Unmap().String()
		}
		return h
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		host = canonicalHost(h)
		port = strings.TrimSpace(p)
		if port == "" {
			port = defaultPort
		}
		return host, port
	}
	return canonicalHost(s), defaultPort
}

// credDomainMatches reports whether a credential stored for entryDomain applies
// to the requested target filter. Exact host matches (without conflicting ports)
// always match; a non-IP multi-label parent domain (e.g. target.example.com)
// also matches its subdomains (e.g. app.target.example.com), while unrelated
// domains and sibling/parent scopes never match.
func credDomainMatches(entryDomain, filter string) bool {
	eh, ep := parseCredDomain(entryDomain)
	fh, fp := parseCredDomain(filter)
	if eh == "" || fh == "" {
		return false
	}
	if ep != "" && fp != "" && ep != fp {
		return false
	}
	if eh == fh {
		return true
	}
	_, eIP := netip.ParseAddr(eh)
	_, fIP := netip.ParseAddr(fh)
	if eIP != nil && fIP != nil && strings.Contains(eh, ".") {
		return strings.HasSuffix(fh, "."+eh)
	}
	return false
}

// taskCredentialOverview renders non-secret credential metadata.
func (t *ToolSet) taskCredentialOverview() []map[string]any {
	if t.ts == nil || t.taskID <= 0 {
		return nil
	}
	list, err := t.ts.TaskCredentialProjections(t.taskID, false)
	if err != nil || len(list) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		m := map[string]any{
			"domain":       c.Domain,
			"username":     c.Username,
			"source":       c.Source,
			"has_password": c.HasPassword,
		}
		if c.Note != "" {
			m["note"] = c.Note
		}
		if !c.HasPassword && c.Source == db.TaskCredentialSourceUser {
			m["instruction"] = "no password yet"
		}
		if c.SecretSource != "" && c.SecretSource != c.Source {
			m["secret_source"] = c.SecretSource
		}
		if c.Source == db.TaskCredentialSourceTarget || c.SecretSource == db.TaskCredentialSourceTarget {
			m["use_limit"] = TargetCredentialUseLimit
		}
		out = append(out, m)
	}
	return out
}

package db

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
)

// Page classes for website knowledge (spec P1).
const (
	PageLogin   = "login"
	PageForm    = "form"
	PageAPI     = "api"
	PageAdmin   = "admin"
	PageError   = "error"
	PageAuthReq = "auth_required"
	PageContent = "content"
	PageStatic  = "static"
	PageUnknown = "unknown"
)

// Form is a discovered HTML form.
type Form struct {
	Action    string   `json:"action"`
	Method    string   `json:"method"`
	Fields    []string `json:"fields"`
	HasSecret bool     `json:"has_secret"` // password/secret field present
}

// Technology is a detected technology with a confidence tier.
type Technology struct {
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	Confidence string `json:"confidence"` // reuses knowledge confidence tiers
}

// WebsiteKnowledge is the accumulated per-URL knowledge snapshot.
type WebsiteKnowledge struct {
	TaskID       int64             `json:"task_id"`
	URL          string            `json:"url"`
	PageClass    string            `json:"page_class"`
	RequiresAuth bool              `json:"requires_auth"`
	StatusCode   int               `json:"status_code"`
	Forms        []Form            `json:"forms"`
	SecHeaders   map[string]string `json:"sec_headers"`
	Technologies []Technology      `json:"technologies"`
	ChangeCount  int64             `json:"change_count"`
	FirstSeenAt  time.Time         `json:"first_seen_at"`
	LastSeenAt   time.Time         `json:"last_seen_at"`
}

// SecurityHeaders are the response headers the configuration analyst assesses.
var SecurityHeaders = []string{
	"content-security-policy",
	"strict-transport-security",
	"x-frame-options",
	"x-content-type-options",
	"referrer-policy",
	"permissions-policy",
}

// AssessSecurityHeaders returns, for each tracked security header, "present" or
// "missing", reading the response headers case-insensitively. It only reports
// presence (a configuration observation), not a judgement — severity and
// confidence are decided downstream from this evidence.
func AssessSecurityHeaders(headers map[string]string) map[string]string {
	lower := make(map[string]struct{}, len(headers))
	for k := range headers {
		lower[strings.ToLower(strings.TrimSpace(k))] = struct{}{}
	}
	out := make(map[string]string, len(SecurityHeaders))
	for _, h := range SecurityHeaders {
		if _, ok := lower[h]; ok {
			out[h] = "present"
		} else {
			out[h] = "missing"
		}
	}
	return out
}

// ClassifyPage derives a page class from observable signals. It is pure and
// conservative. hasSecretField marks a password/secret input; contentType is
// the response Content-Type (any case). Route checks match the URL *path* only,
// never the query string, so a value like ?next=/api/users on a contact page
// cannot misclassify it as an API endpoint.
func ClassifyPage(rawURL string, statusCode int, contentType string, hasSecretField, hasForm bool) string {
	ct := strings.ToLower(contentType)
	routePath := rawURL
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		routePath = u.Path
	}
	p := strings.ToLower(routePath)
	switch {
	case statusCode == 401 || statusCode == 403:
		return PageAuthReq
	case statusCode >= 400:
		return PageError
	case hasSecretField:
		return PageLogin
	case strings.Contains(p, "/api/") || strings.Contains(p, "/v1/") || strings.Contains(ct, "application/json"):
		return PageAPI
	case strings.Contains(p, "admin") || strings.Contains(p, "/wp-admin"):
		return PageAdmin
	case hasForm:
		return PageForm
	case strings.Contains(ct, "text/html"):
		return PageContent
	case ct != "" && !strings.Contains(ct, "text/html"):
		return PageStatic
	default:
		return PageUnknown
	}
}

// UpsertWebsiteKnowledge inserts or updates the knowledge row for (task, url).
// On update it bumps change_count only when the observed page class, auth
// requirement, status, forms, headers or technologies actually changed, so the
// count reflects real change history, not every re-observation.
func (d *DB) UpsertWebsiteKnowledge(k *WebsiteKnowledge) error {
	if k == nil || k.TaskID == 0 || strings.TrimSpace(k.URL) == "" {
		return errors.New("website knowledge requires task id and url")
	}
	if k.PageClass == "" {
		k.PageClass = PageUnknown
	}
	forms, _ := json.Marshal(nonNilForms(k.Forms))
	headers, _ := json.Marshal(nonNilHeaders(k.SecHeaders))
	techs, _ := json.Marshal(nonNilTechs(k.Technologies))
	_, err := d.Exec(`
        INSERT INTO website_knowledge
            (task_id, url, page_class, requires_auth, status_code, forms, sec_headers, technologies, change_count, last_seen_at)
        VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,0,now())
        ON CONFLICT (task_id, url) DO UPDATE SET
            change_count = website_knowledge.change_count + CASE WHEN (
                website_knowledge.page_class    IS DISTINCT FROM EXCLUDED.page_class OR
                website_knowledge.requires_auth IS DISTINCT FROM EXCLUDED.requires_auth OR
                website_knowledge.status_code   IS DISTINCT FROM EXCLUDED.status_code OR
                website_knowledge.forms         IS DISTINCT FROM EXCLUDED.forms OR
                website_knowledge.sec_headers   IS DISTINCT FROM EXCLUDED.sec_headers OR
                website_knowledge.technologies  IS DISTINCT FROM EXCLUDED.technologies
            ) THEN 1 ELSE 0 END,
            page_class=EXCLUDED.page_class,
            requires_auth=EXCLUDED.requires_auth,
            status_code=EXCLUDED.status_code,
            forms=EXCLUDED.forms,
            sec_headers=EXCLUDED.sec_headers,
            technologies=EXCLUDED.technologies,
            last_seen_at=now()`,
		k.TaskID, k.URL, k.PageClass, k.RequiresAuth, k.StatusCode, string(forms), string(headers), string(techs))
	return err
}

// ListWebsiteKnowledge returns a task's knowledge snapshots, most recent first.
func (d *DB) ListWebsiteKnowledge(taskID int64) ([]WebsiteKnowledge, error) {
	rows, err := d.Query(`
        SELECT task_id, url, page_class, requires_auth, status_code,
               forms::text, sec_headers::text, technologies::text, change_count, first_seen_at, last_seen_at
          FROM website_knowledge WHERE task_id=$1 ORDER BY last_seen_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebsiteKnowledge
	for rows.Next() {
		var k WebsiteKnowledge
		var forms, headers, techs string
		if err := rows.Scan(&k.TaskID, &k.URL, &k.PageClass, &k.RequiresAuth, &k.StatusCode,
			&forms, &headers, &techs, &k.ChangeCount, &k.FirstSeenAt, &k.LastSeenAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(forms), &k.Forms)
		_ = json.Unmarshal([]byte(headers), &k.SecHeaders)
		_ = json.Unmarshal([]byte(techs), &k.Technologies)
		out = append(out, k)
	}
	return out, rows.Err()
}

func nonNilForms(f []Form) []Form {
	if f == nil {
		return []Form{}
	}
	return f
}
func nonNilTechs(t []Technology) []Technology {
	if t == nil {
		return []Technology{}
	}
	return t
}
func nonNilHeaders(h map[string]string) map[string]string {
	if h == nil {
		return map[string]string{}
	}
	return h
}

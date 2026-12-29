package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const browserSessionsToolName = "browser_sessions"

// sessionVaultReader is the RAM-only browser session vault surface exposed by
// *traffic.Traffic through WireRecorderFrom(ctx).
type sessionVaultReader interface {
	SessionCredentialsForURL(label, rawURL string) ([]traffic.HARHeader, error)
	SessionSummaries() []traffic.SessionSummary
	RedactSessionHead(raw []byte) []byte
	RedactSessionBytes(raw []byte) []byte
}

var _ sessionVaultReader = (*traffic.Traffic)(nil)

// resolveAuthMatrixSessionIdentity resolves a live browser session label for
// every endpoint URL in the AuthMatrix call so RFC 6265 path-scoped cookies
// match each endpoint accurately.
func resolveAuthMatrixSessionIdentity(ctx context.Context, endpoints []*authMatrixRow, id authMatrixIdentity, rawSession string) (authMatrixIdentity, error) {
	vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
	if !ok {
		return id, errors.New("live browser sessions are not available in this run")
	}
	sessionLabel := strings.TrimSpace(rawSession)
	if sessionLabel == "" {
		return id, fmt.Errorf("identity %s has an empty session label", id.label)
	}
	credsByURL := make(map[string][]traffic.HARHeader, len(endpoints))
	var combined []traffic.HARHeader
	seenCombined := make(map[string]struct{})
	matchedAny := false
	for _, row := range endpoints {
		if _, already := credsByURL[row.source.URL]; already {
			continue
		}
		creds, err := vault.SessionCredentialsForURL(sessionLabel, row.source.URL)
		if err != nil {
			switch {
			case errors.Is(err, traffic.ErrSessionNotFound):
				return id, fmt.Errorf("session %q for identity %s was not found: check browser_sessions", sessionLabel, id.label)
			case errors.Is(err, traffic.ErrSessionScopeMismatch):
				return id, fmt.Errorf("session %q for identity %s does not cover the endpoint host", sessionLabel, id.label)
			case errors.Is(err, traffic.ErrSessionEmpty):
				credsByURL[row.source.URL] = nil
				continue
			default:
				return id, fmt.Errorf("session %q for identity %s: %w", sessionLabel, id.label, err)
			}
		}
		matchedAny = true
		credsByURL[row.source.URL] = creds
		for _, h := range creds {
			key := strings.ToLower(h.Name) + "\x00" + h.Value
			if _, dup := seenCombined[key]; !dup {
				seenCombined[key] = struct{}{}
				combined = append(combined, h)
			}
		}
	}
	if !matchedAny {
		return id, fmt.Errorf("session %q for identity %s matched no cookies or tokens for these endpoints", sessionLabel, id.label)
	}
	id.fromSession = true
	id.credsByURL = credsByURL
	id.credentials = combined
	id.principal = authMatrixPrincipalOf(combined)
	return id, nil
}

// forURL returns a shallow copy of id whose credentials are bound to rawURL
// when id came from a live browser session (so RFC 6265 Path cookies match per
// endpoint).
func (id authMatrixIdentity) forURL(rawURL string) authMatrixIdentity {
	if !id.fromSession || len(id.credsByURL) == 0 {
		return id
	}
	out := id
	out.credentials = id.credsByURL[rawURL]
	return out
}

// recordBlindWireExchange records an exchange that used a live browser session
// after redacting all credential headers and remembered vault secret values
// from RequestHead, RequestBody, ResponseHead, ResponseBody, and URL.
// It fails closed if no session redactor is available.
func recordBlindWireExchange(ctx context.Context, req wire.RawHTTPRequest, res wire.RawHTTPResult, failure string, policyStart ...*db.ConstraintPolicySnapshot) (string, error) {
	vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
	if !ok {
		return "", errors.New("session redactor unavailable; refusing unredacted recording")
	}
	reqHead, reqBody := res.RequestHead, res.RequestBody
	if len(reqHead) == 0 {
		h, b, _, err := req.BuildRequest()
		if err != nil {
			return "", err
		}
		reqHead, reqBody = h, b
	}

	redactedReq := req
	redactedReq.URL = string(vault.RedactSessionBytes([]byte(req.URL)))
	redactedReq.Headers = nil
	redactedReq.Body = nil
	redactedReq.RawWire = nil

	redactedRes := res
	redactedRes.RequestHead = vault.RedactSessionHead(reqHead)
	redactedRes.RequestBody = vault.RedactSessionBytes(reqBody)
	if len(redactedRes.RequestBody) != len(reqBody) {
		redactedRes.RequestHead = rewriteHeadHeaders(redactedRes.RequestHead, false, len(redactedRes.RequestBody))
	}
	redactedRes.ResponseHead = vault.RedactSessionHead(res.ResponseHead)
	redactedRes.ResponseBody = redactBlindResponseBody(vault, res, &redactedRes.ResponseHead)

	return recordWireExchange(ctx, redactedReq, redactedRes, failure, policyStart...)
}

func redactBlindResponseBody(vault sessionVaultReader, res wire.RawHTTPResult, redactedHead *[]byte) []byte {
	if len(res.ResponseBody) == 0 {
		return nil
	}
	if responseNeedsDecodeForRedaction(res.Headers) {
		headers := make([]traffic.HARHeader, 0, len(res.Headers))
		for _, h := range res.Headers {
			headers = append(headers, traffic.HARHeader(h))
		}
		ans := traffic.NewAccessAnswer(res.StatusCode, headers, res.ResponseBody, !res.Truncated)
		if ans.Whole || len(ans.Body) > 0 {
			scrubbed := vault.RedactSessionBytes(ans.Body)
			*redactedHead = rewriteHeadHeaders(*redactedHead, true, len(scrubbed))
			return scrubbed
		}
	}
	scrubbed := vault.RedactSessionBytes(res.ResponseBody)
	if len(scrubbed) != len(res.ResponseBody) {
		*redactedHead = rewriteHeadHeaders(*redactedHead, false, len(scrubbed))
	}
	return scrubbed
}

func responseNeedsDecodeForRedaction(headers []wire.Header) bool {
	for _, h := range headers {
		lower := strings.ToLower(strings.TrimSpace(h.Name))
		val := strings.ToLower(strings.TrimSpace(h.Value))
		if lower == "transfer-encoding" && strings.Contains(val, "chunked") {
			return true
		}
		if lower == "content-encoding" && val != "" && val != "identity" {
			return true
		}
	}
	return false
}

func rewriteHeadHeaders(rawHead []byte, stripEncoding bool, bodyLen int) []byte {
	if len(rawHead) == 0 {
		return rawHead
	}
	s := string(rawHead)
	var out strings.Builder
	out.Grow(len(s))
	lineIdx := 0
	inHeaders := true
	for len(s) > 0 {
		nl := strings.IndexByte(s, '\n')
		var line, eol string
		if nl < 0 {
			line = s
			s = ""
		} else {
			if nl > 0 && s[nl-1] == '\r' {
				line = s[:nl-1]
				eol = "\r\n"
			} else {
				line = s[:nl]
				eol = "\n"
			}
			s = s[nl+1:]
		}
		if lineIdx == 0 || !inHeaders {
			out.WriteString(line)
			out.WriteString(eol)
			lineIdx++
			continue
		}
		if line == "" {
			inHeaders = false
			out.WriteString(eol)
			continue
		}
		name, _, ok := strings.Cut(line, ":")
		if ok {
			lower := strings.ToLower(strings.TrimSpace(name))
			if stripEncoding && (lower == "transfer-encoding" || lower == "content-encoding") {
				continue
			}
			if lower == "content-length" {
				out.WriteString(name)
				out.WriteString(": ")
				out.WriteString(strconv.Itoa(bodyLen))
				out.WriteString(eol)
				continue
			}
		}
		out.WriteString(line)
		out.WriteString(eol)
	}
	return []byte(out.String())
}

func (t *ToolSet) browserSessionsTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: browserSessionsToolName,
		Description: "List live RAM-only browser sessions synced from the ARTEX browser extension (labels, jar type normal or incognito, allowed sites, cookie counts, token header names, and updated_at). " +
			"Never returns cookie or token values. Pass a session label via AuthMatrix owner.session or identities[].session to test access control blindly without exposing live credentials.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
			if !ok {
				return actool.Errorf("browser_sessions: session vault is not available"), nil
			}
			sessions := vault.SessionSummaries()
			if sessions == nil {
				sessions = []traffic.SessionSummary{}
			}
			b, err := json.Marshal(map[string]any{"sessions": sessions})
			if err != nil {
				return actool.Errorf("browser_sessions: failed to encode sessions"), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}

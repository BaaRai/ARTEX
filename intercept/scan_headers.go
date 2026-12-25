package intercept

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/textproto"
	"os"
	"strings"

	"golang.org/x/net/http/httpguts"
)

const (
	// EnvScanHeaders configures optional attribution headers attached to
	// target-facing task requests (Header-Name: value separated by ; or newline).
	EnvScanHeaders = "ARTEX_SCAN_HEADERS"

	maxScanHeadersBytes = 8192
	maxScanHeadersCount = 20
)

// ParseScanHeaders parses and validates ARTEX_SCAN_HEADERS entries
// ("Header-Name: value" separated by ";" or newline). It rejects control
// characters, invalid field names, duplicates, and reserved/hop-by-hop headers.
func ParseScanHeaders(raw string) (http.Header, error) {
	if len(raw) > maxScanHeadersBytes {
		return nil, errors.New("scan headers exceed 8 KiB")
	}
	h := make(http.Header)
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == ';'
	})
	for _, part := range parts {
		part = strings.TrimSuffix(part, "\r")
		if strings.ContainsAny(part, "\r\x00") {
			return nil, errors.New("invalid scan header")
		}
		if strings.TrimSpace(part) == "" {
			continue
		}
		if len(h) >= maxScanHeadersCount {
			return nil, errors.New("too many scan headers")
		}
		name, value, ok := strings.Cut(part, ":")
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if !ok || !httpguts.ValidHeaderFieldName(name) || !validScanHeaderValue(value) {
			return nil, errors.New("invalid scan header")
		}
		lower := strings.ToLower(name)
		if isReservedScanHeader(lower) {
			return nil, fmt.Errorf("scan header %q is reserved", name)
		}
		canonical := textproto.CanonicalMIMEHeaderKey(name)
		if _, exists := h[canonical]; exists {
			return nil, fmt.Errorf("duplicate scan header %q", canonical)
		}
		h.Set(canonical, value)
	}
	return h, nil
}

func validScanHeaderValue(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func isReservedScanHeader(lower string) bool {
	if strings.HasPrefix(lower, "proxy-") {
		return true
	}
	switch lower {
	case "host", "content-length", "transfer-encoding", "connection", "keep-alive", "te", "trailer", "upgrade":
		return true
	}
	return false
}

// ScanHeadersFromEnv parses ARTEX_SCAN_HEADERS from the environment. Invalid
// values are logged and ignored so misconfiguration never blocks startup.
func ScanHeadersFromEnv() http.Header {
	raw := os.Getenv(EnvScanHeaders)
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	h, err := ParseScanHeaders(raw)
	if err != nil {
		slog.Warn("[intercept] invalid ARTEX_SCAN_HEADERS, ignored", "error", err)
		return nil
	}
	return h
}

// ApplyScanHeaders attaches configured attribution headers to target-scoped
// task requests without overwriting headers already set on req.
// It returns a cloned request when modified, or req unchanged otherwise.
func ApplyScanHeaders(req *http.Request, headers http.Header) (*http.Request, bool) {
	if req == nil || len(headers) == 0 {
		return req, false
	}
	scope, ok := TargetScopeFromContext(req.Context())
	if !ok || scope.TaskID == "" || scope.ConversationID != 0 {
		return req, false
	}
	var cloned *http.Request
	for name, vals := range headers {
		if len(vals) == 0 {
			continue
		}
		if hasHeaderCaseInsensitive(req.Header, name) {
			continue
		}
		if cloned == nil {
			cloned = req.Clone(req.Context())
		}
		cloned.Header.Set(name, vals[0])
	}
	if cloned == nil {
		return req, false
	}
	return cloned, true
}

func hasHeaderCaseInsensitive(h http.Header, name string) bool {
	for k := range h {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

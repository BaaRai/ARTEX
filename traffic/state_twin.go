package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	stDefaultLimit          = 30
	stMaxLimit              = 100
	stScanLimit             = 2000
	stBodyReadCap           = 128 << 10 // 128 KiB per request/response body
	stMaxTrackedObjects     = 2000
	stMaxTransitionsPerObj  = 32
	stMaxStateFieldsPerSnap = 24
	stMaxJSONDepth          = 6
	stMaxListItems          = 20
	stMaxObjectsInReport    = 30
	stMaxCandidateFields    = 16
	stMaxStateTokenLen      = 32
)

// StateTwinOptions configures Traffic.StateTwin.
type StateTwinOptions struct {
	Host    string
	Limit   int
	TaskIDs []int64
}

// StateTwinTransition records one observed state snapshot or transition on a
// tracked resource object. Actors are opaque fingerprints and state values are
// strictly filtered short safe scalars/enums (never secrets or PII).
type StateTwinTransition struct {
	Actor      string            `json:"actor"`
	Method     string            `json:"method"`
	Route      string            `json:"route"`
	StatusCode int               `json:"status_code"`
	FromState  map[string]string `json:"from_state,omitempty"`
	ToState    map[string]string `json:"to_state,omitempty"`
	ExchangeID string            `json:"exchange_id"`
}

// StateTwinObject summarizes the reconstructed stateful lifecycle of one
// tracked (route_pattern, object_id) resource instance.
type StateTwinObject struct {
	RoutePattern         string                `json:"route_pattern"`
	ObjectID             string                `json:"object_id"`
	IDField              string                `json:"id_field,omitempty"`
	CreatorActor         string                `json:"creator_actor,omitempty"`
	Actors               []string              `json:"actors,omitempty"`
	CurrentState         map[string]string     `json:"current_state,omitempty"`
	TransitionCount      int                   `json:"transition_count"`
	TransitionsTruncated bool                  `json:"transitions_truncated,omitempty"`
	Transitions          []StateTwinTransition `json:"transitions"`
}

// StateTwinSessionJar exposes non-secret live SessionVault metadata matching
// hosts observed in the scoped task's recorded traffic.
type StateTwinSessionJar struct {
	Label        string   `json:"label"`
	Jar          string   `json:"jar"`
	Sites        []string `json:"sites,omitempty"`
	CookieCount  int      `json:"cookie_count"`
	TokenHeaders []string `json:"token_headers,omitempty"`
}

// StateTwinCandidate is one deterministic business-logic invariant lead.
// Candidates are verification leads, never confirmed findings.
type StateTwinCandidate struct {
	Kind            string   `json:"kind"` // workflow_step_skip | race_window_candidate | mass_assignment_candidate | cross_actor_state_mutation
	Subtype         string   `json:"subtype,omitempty"`
	Severity        string   `json:"severity"` // high | medium | low
	RoutePattern    string   `json:"route_pattern"`
	Route           string   `json:"route"`
	ObjectID        string   `json:"object_id,omitempty"`
	SampleID        string   `json:"sample_id"`
	RelatedIDs      []string `json:"related_ids,omitempty"`
	Actors          []string `json:"actors,omitempty"`
	SessionJars     []string `json:"session_jars,omitempty"`
	Fields          []string `json:"fields,omitempty"`
	FromState       string   `json:"from_state,omitempty"`
	ToState         string   `json:"to_state,omitempty"`
	Delta           string   `json:"delta,omitempty"`
	Detail          string   `json:"detail"`
	RecommendedTool string   `json:"recommended_tool,omitempty"`
	NextStep        string   `json:"next_step"`
}

// StateTwinReport is the bounded, deterministic, read-only output of
// Traffic.StateTwin.
type StateTwinReport struct {
	Host             string                `json:"host"`
	Scanned          int                   `json:"scanned"`
	ScanTruncated    bool                  `json:"scan_truncated,omitempty"`
	ObservedActors   []string              `json:"observed_actors,omitempty"`
	LiveSessionJars  []StateTwinSessionJar `json:"live_session_jars,omitempty"`
	TrackedObjects   int                   `json:"tracked_objects"`
	ObjectsTruncated bool                  `json:"objects_truncated,omitempty"`
	Objects          []StateTwinObject     `json:"objects,omitempty"`
	CandidateCount   int                   `json:"candidate_count"`
	Truncated        bool                  `json:"truncated,omitempty"`
	Candidates       []StateTwinCandidate  `json:"candidates"`
}

var (
	stSafeEnumRe      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	stFormKeyRe       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,63}$`)
	stHexOnlyRe       = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	stCamelBoundary   = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	stShortPrefixedRe = regexp.MustCompile(`^[a-zA-Z]{2,12}[_-][0-9a-zA-Z]{1,36}$`)
	stVersionSuffixRe = regexp.MustCompile(`^[vV][0-9]+$`)
)

// stSecretIDPrefixes blocks credential-like prefixed tokens from being tracked
// as object IDs or surfaced as state tokens.
var stSecretIDPrefixes = []string{
	"sk_", "pk_", "rk_", "tok_", "token_", "key_", "api_", "apikey_",
	"sec_", "secret_", "auth_", "sess_", "session_", "jwt_", "pwd_",
	"pass_", "csrf_", "xsrf_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
	"glpat_", "xoxb_", "xoxp_", "xoxa_", "xoxs_", "akia_", "asia_",
}

// stStateKeys lists normalized state-bearing field names tracked per object.
var stStateKeys = map[string]bool{
	// Lifecycle / workflow
	"status": true, "state": true, "stage": true, "step": true, "phase": true,
	"workflow_state": true, "workflow_status": true, "order_status": true,
	"payment_status": true, "approval_status": true, "fulfillment_status": true,
	"verification_status": true, "onboarding_step": true, "checkout_step": true,
	"approved": true, "is_approved": true, "verified": true, "email_verified": true,
	"is_verified": true, "active": true, "is_active": true, "enabled": true,
	"is_enabled": true, "confirmed": true, "is_confirmed": true, "paid": true,
	"is_paid": true, "completed": true, "is_completed": true, "shipped": true,
	"finalized": true, "locked": true, "published": true, "redeemed": true,
	"used": true, "claimed": true, "refunded": true, "cancelled": true, "canceled": true,
	// Privilege / entitlement
	"role": true, "roles": true, "is_admin": true, "admin": true, "is_staff": true,
	"staff": true, "is_superuser": true, "superuser": true, "permissions": true,
	"scopes": true, "tier": true, "plan": true, "plan_tier": true, "subscription": true,
	"level": true, "privilege": true, "privileges": true, "entitlement": true,
	// Scarcity / balance / financial / quota
	"balance": true, "credits": true, "credit": true, "points": true, "coins": true,
	"amount": true, "total": true, "subtotal": true, "price": true, "discount": true,
	"quantity": true, "qty": true, "stock": true, "inventory": true, "remaining": true,
	"quota": true, "limit": true, "usage": true, "uses": true, "count": true,
	"votes": true, "vote_count": true, "redeem_count": true, "redemptions": true,
	"invites_left": true, "seats": true, "available": true,
	// Ownership / tenant binding
	"owner_id": true, "user_id": true, "account_id": true, "tenant_id": true,
	"org_id": true, "organization_id": true, "company_id": true, "workspace_id": true,
	"team_id": true, "created_by": true, "assigned_to": true,
}

var stOwnershipKeys = map[string]bool{
	"owner_id": true, "user_id": true, "account_id": true, "tenant_id": true,
	"org_id": true, "organization_id": true, "company_id": true,
	"workspace_id": true, "team_id": true, "created_by": true, "assigned_to": true,
}

var stArrayStateKeys = map[string]bool{
	"roles": true, "permissions": true, "scopes": true, "privileges": true,
}

var stWorkflowKeys = map[string]bool{
	"status": true, "state": true, "stage": true, "step": true, "phase": true,
	"workflow_state": true, "workflow_status": true, "order_status": true,
	"payment_status": true, "approval_status": true, "fulfillment_status": true,
	"verification_status": true, "onboarding_step": true, "checkout_step": true,
	"approved": true, "is_approved": true, "verified": true, "email_verified": true,
	"is_verified": true, "active": true, "is_active": true, "confirmed": true,
	"is_confirmed": true, "paid": true, "is_paid": true, "completed": true,
	"is_completed": true, "shipped": true, "finalized": true, "refunded": true,
	"role": true, "is_admin": true, "admin": true,
}

var stStepActionSegments = map[string]bool{
	"approve": true, "confirm": true, "complete": true, "verify": true,
	"finalize": true, "ship": true, "capture": true, "settle": true,
	"activate": true, "elevate": true, "fulfill": true, "publish": true,
	"refund": true, "promote": true, "pay": true, "checkout": true,
	"accept": true, "release": true, "unlock": true, "grant": true,
}

var stActionPathSegments = map[string]bool{
	"approve": true, "confirm": true, "complete": true, "verify": true,
	"finalize": true, "ship": true, "capture": true, "settle": true,
	"activate": true, "elevate": true, "fulfill": true, "publish": true,
	"refund": true, "promote": true, "pay": true, "checkout": true,
	"accept": true, "release": true, "unlock": true, "grant": true,
	"cancel": true, "redeem": true, "claim": true, "submit": true,
	"close": true, "reopen": true, "transfer": true, "withdraw": true,
	"apply": true, "status": true, "state": true, "transition": true,
	"vote": true, "invite": true, "use": true, "deposit": true,
}

var stLifecycleStageMap = map[string]int{
	// Stage 0: initial / draft
	"draft": 0, "new": 0, "created": 0, "init": 0, "initialized": 0,
	"open": 0, "unverified": 0, "inactive": 0, "cart": 0, "started": 0,
	"step_1": 0, "stage_1": 0, "phase_1": 0, "unpaid": 0, "unused": 0,
	// Stage 1: intermediate / pending review / processing
	"pending": 1, "submitted": 1, "queued": 1, "processing": 1,
	"in_progress": 1, "in_review": 1, "review": 1, "pending_approval": 1,
	"pending_payment": 1, "awaiting_payment": 1, "awaiting_approval": 1,
	"authorized": 1, "checkout": 1, "step_2": 1, "stage_2": 1, "phase_2": 1,
	// Stage 2: paid / approved / verified / active
	"paid": 2, "approved": 2, "verified": 2, "confirmed": 2, "active": 2,
	"accepted": 2, "settled": 2, "captured": 2, "enabled": 2, "published": 2,
	"step_3": 2, "stage_3": 2, "phase_3": 2,
	// Stage 3: terminal / fulfilled / privileged
	"shipped": 3, "delivered": 3, "completed": 3, "complete": 3,
	"fulfilled": 3, "finalized": 3, "closed": 3, "refunded": 3,
	"done": 3, "admin": 3, "superuser": 3, "owner": 3, "redeemed": 3,
	"step_4": 3, "stage_4": 3, "phase_4": 3,
}

var stTerminalStates = map[string]bool{
	"paid": true, "approved": true, "verified": true, "shipped": true,
	"completed": true, "complete": true, "confirmed": true, "refunded": true,
	"finalized": true, "fulfilled": true, "delivered": true, "admin": true,
	"superuser": true, "active": true, "settled": true, "captured": true,
}

var stBoolTerminalKeys = map[string]bool{
	"approved": true, "is_approved": true, "verified": true,
	"email_verified": true, "is_verified": true, "confirmed": true,
	"is_confirmed": true, "paid": true, "is_paid": true, "completed": true,
	"is_completed": true, "shipped": true, "finalized": true,
	"refunded": true, "is_admin": true, "admin": true, "active": true, "is_active": true,
}

var stRaceRouteKeywords = []string{
	"coupon", "voucher", "promo", "discount", "redeem", "redemption",
	"credit", "balance", "wallet", "transfer", "withdraw", "payout",
	"deposit", "refund", "claim", "reward", "bonus", "vote", "poll",
	"upvote", "invite", "referral", "quota", "limit", "stock",
	"inventory", "reserve", "checkout", "purchase", "buy", "bid",
	"seat", "ticket", "mint", "gift", "points", "coins",
}

var stRaceFieldKeys = map[string]bool{
	"balance": true, "credits": true, "credit": true, "points": true, "coins": true,
	"amount": true, "total": true, "quantity": true, "qty": true, "stock": true,
	"inventory": true, "remaining": true, "quota": true, "limit": true,
	"redeemed": true, "used": true, "usage": true, "uses": true, "count": true,
	"votes": true, "vote_count": true, "redeem_count": true, "redemptions": true,
	"claimed": true, "refunded": true, "discount": true, "invites_left": true,
	"seats": true, "available": true,
}

var stMassAssignPrivilegedFields = map[string]bool{
	"role": true, "roles": true, "is_admin": true, "admin": true,
	"is_staff": true, "staff": true, "is_superuser": true, "superuser": true,
	"permissions": true, "scopes": true, "tier": true, "plan": true,
	"plan_tier": true, "subscription": true, "verified": true,
	"email_verified": true, "is_verified": true, "approved": true,
	"is_approved": true, "status": true, "state": true, "balance": true,
	"credits": true, "credit": true, "discount": true, "price": true,
	"owner_id": true, "user_id": true, "account_id": true, "tenant_id": true,
	"org_id": true, "organization_id": true, "company_id": true,
	"workspace_id": true, "privilege": true, "privileges": true,
}

var stMassAssignHighSeverityFields = map[string]bool{
	"role": true, "roles": true, "is_admin": true, "admin": true,
	"is_staff": true, "staff": true, "is_superuser": true, "superuser": true,
	"permissions": true, "scopes": true, "balance": true, "credits": true,
	"credit": true, "discount": true, "price": true, "owner_id": true,
	"user_id": true, "account_id": true, "tenant_id": true, "org_id": true,
	"organization_id": true, "company_id": true, "verified": true,
	"email_verified": true, "is_verified": true, "approved": true, "is_approved": true,
}

func stNormalizeKey(k string) string {
	k = strings.TrimSpace(k)
	if idx := strings.LastIndexByte(k, '.'); idx >= 0 {
		k = k[idx+1:]
	}
	// Strip bracket notation like user[role] -> role.
	if i := strings.LastIndexByte(k, '['); i >= 0 && strings.HasSuffix(k, "]") {
		k = k[i+1 : len(k)-1]
	}
	k = stCamelBoundary.ReplaceAllString(k, "${1}_${2}")
	k = strings.ReplaceAll(k, "-", "_")
	return strings.ToLower(strings.TrimSpace(k))
}

func stHasSecretPathSegment(path string) bool {
	for seg := range strings.SplitSeq(path, ".") {
		if pcIsSecretKey(seg) {
			return true
		}
	}
	return false
}

func stIsSecretPrefixedID(val string) bool {
	lv := strings.ToLower(strings.TrimSpace(val))
	for _, pfx := range stSecretIDPrefixes {
		if strings.HasPrefix(lv, pfx) {
			return true
		}
	}
	return false
}

var stNonObjectIDPrefixes = map[string]bool{
	"api": true, "ver": true, "version": true, "step": true, "stage": true,
	"phase": true, "tier": true, "level": true, "utf": true, "iso": true,
	"sha": true, "md": true, "tls": true, "ssl": true, "http": true,
	"oauth": true, "rc": true, "beta": true, "alpha": true,
}

func stClassifyObjectID(raw string, fromIDKey bool, vault *SessionVault) (string, string, bool) {
	val, kind, ok := pcClassifyIDValue(raw, fromIDKey)
	if !ok && fromIDKey {
		trimmed := strings.TrimSpace(raw)
		if len(trimmed) > 0 && len(trimmed) <= 64 && !strings.ContainsAny(trimmed, " \t\r\n.") &&
			stShortPrefixedRe.MatchString(trimmed) && strings.ContainsAny(trimmed, "0123456789") {
			sep := strings.IndexAny(trimmed, "_-")
			pfx := strings.ToLower(trimmed[:sep])
			sfx := trimmed[sep+1:]
			if !stNonObjectIDPrefixes[pfx] && !stVersionSuffixRe.MatchString(sfx) {
				val, kind, ok = trimmed, "prefixed", true
			}
		}
	}
	if !ok {
		return "", "", false
	}
	if stIsSecretPrefixedID(val) {
		return "", "", false
	}
	if strings.HasPrefix(strings.ToLower(val), "eyj") {
		return "", "", false
	}
	if redactSignalText(val) != val {
		return "", "", false
	}
	if vault != nil && string(vault.RedactBytes([]byte(val))) != val {
		return "", "", false
	}
	return val, kind, true
}

func stShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := range len(s) {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func stLooksHighEntropyToken(s string) bool {
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return false
	}
	ls := strings.ToLower(s)
	if _, known := stLifecycleStageMap[ls]; known {
		return false
	}
	if strings.HasPrefix(ls, "eyj") || stIsSecretPrefixedID(ls) {
		return true
	}
	if strings.Count(s, ".") >= 2 {
		return true
	}
	if len(s) >= 16 && stHexOnlyRe.MatchString(s) && strings.ContainsAny(s, "0123456789") && strings.ContainsAny(ls, "abcdef") {
		return true
	}
	var hasUpper, hasLower, hasDigit, hasSep bool
	var caseTransitions int
	prevCase := 0 // 1=upper, 2=lower
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
			if prevCase == 2 {
				caseTransitions++
			}
			prevCase = 1
		case c >= 'a' && c <= 'z':
			hasLower = true
			if prevCase == 1 {
				caseTransitions++
			}
			prevCase = 2
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '_' || c == '-' || c == '.':
			hasSep = true
			prevCase = 0
		}
	}
	if len(s) >= 12 && !hasSep && hasUpper && hasLower && hasDigit {
		return true
	}
	if len(s) >= 16 && hasUpper && hasLower && hasDigit {
		return true
	}
	if len(s) >= 16 && hasDigit && !hasSep && stShannonEntropy(s) >= 3.5 {
		return true
	}
	if len(s) >= 16 && hasUpper && hasLower {
		ent := stShannonEntropy(s)
		if (caseTransitions >= 6 && ent >= 3.7) || (len(s) >= 20 && !hasSep && ent >= 3.8) {
			return true
		}
	}
	return false
}

// stSanitizeStateScalar validates and converts a raw JSON/form scalar value into
// a safe state token strictly matching ^[A-Za-z0-9_.-]{1,32}$ while rejecting
// secrets, JWTs, URLs, emails, long strings, base64 blobs, and high-entropy tokens.
func stSanitizeStateScalar(normKey string, raw any, vault *SessionVault) (string, bool) {
	if pcIsSecretKey(normKey) {
		return "", false
	}
	switch v := raw.(type) {
	case bool:
		if v {
			return "true", true
		}
		return "false", true
	case json.Number:
		s := strings.TrimSpace(v.String())
		if s == "" || len(s) > 24 {
			return "", false
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return "", false
		}
		if !stSafeEnumRe.MatchString(s) {
			return "", false
		}
		return s, true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", false
		}
		s := strconv.FormatFloat(v, 'f', -1, 64)
		if len(s) > 24 || !stSafeEnumRe.MatchString(s) {
			return "", false
		}
		return s, true
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return "", false
		}
		if vault != nil && string(vault.RedactBytes([]byte(s))) != s {
			return "", false
		}
		if redactSignalText(s) != s {
			return "", false
		}
		// Hash UUID ownership identifiers so they stay <= 32 chars and safe.
		if stOwnershipKeys[normKey] && (pcUUIDRe.MatchString(s) || pcHexIDRe.MatchString(s)) {
			return "uuid_" + shortHash(strings.ToLower(s)), true
		}
		if len(s) > stMaxStateTokenLen || !stSafeEnumRe.MatchString(s) {
			return "", false
		}
		if stLooksHighEntropyToken(s) {
			return "", false
		}
		return s, true
	case []any:
		if !stArrayStateKeys[normKey] || len(v) == 0 {
			return "", false
		}
		var parts []string
		seen := map[string]bool{}
		for i := 0; i < len(v) && len(parts) < 4; i++ {
			strVal, ok := v[i].(string)
			if !ok {
				continue
			}
			clean, ok := stSanitizeStateScalar(normKey, strVal, vault)
			if !ok || seen[clean] {
				continue
			}
			seen[clean] = true
			parts = append(parts, clean)
		}
		if len(parts) == 0 {
			return "", false
		}
		slices.Sort(parts)
		joined := strings.Join(parts, ".")
		if len(joined) > stMaxStateTokenLen || !stSafeEnumRe.MatchString(joined) {
			return parts[0], true
		}
		return joined, true
	default:
		return "", false
	}
}

func stMutates(method string) bool {
	switch canonicalMethod(method) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

// stParseRouteAndPathID normalizes a URL path into (routeTemplate, routePattern,
// pathObjectID, stepAction). Any path segment that classifies as an object ID
// (UUID, hex, numeric, or prefixed ID) is collapsed to {id}.
func stParseRouteAndPathID(rawURL, storedTmpl string, vault *SessionVault) (routeTmpl, routePattern, pathObjID, stepAction string) {
	var rawPath string
	if u, err := url.Parse(rawURL); err == nil {
		rawPath = u.EscapedPath()
	}
	if rawPath == "" {
		rawPath = strings.TrimSpace(storedTmpl)
	}
	if rawPath == "" {
		rawPath = "/"
	}
	rawSegs := strings.Split(strings.Trim(rawPath, "/"), "/")
	cleanedSegs := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		if seg != "" {
			cleanedSegs = append(cleanedSegs, seg)
		}
	}
	if len(cleanedSegs) == 0 {
		return "/", "/", "", ""
	}
	normSegs := make([]string, 0, len(cleanedSegs))
	lastSegLower := strings.ToLower(cleanedSegs[len(cleanedSegs)-1])
	for i, seg := range cleanedSegs {
		if seg == "{id}" || seg == "{uuid}" || seg == "{hex}" || seg == "{token}" {
			normSegs = append(normSegs, "{id}")
			continue
		}
		if val, _, ok := stClassifyObjectID(seg, true, vault); ok {
			isLeafID := i == len(cleanedSegs)-1 || (i == len(cleanedSegs)-2 && stActionPathSegments[lastSegLower])
			if isLeafID {
				pathObjID = val
			}
			normSegs = append(normSegs, "{id}")
			continue
		}
		// Fallback to db.TemplatePath for long high-entropy segments.
		if templated := db.TemplatePath("/" + seg); templated != "/"+seg {
			normSegs = append(normSegs, "{id}")
			continue
		}
		normSegs = append(normSegs, seg)
	}
	routeTmpl = "/" + strings.Join(normSegs, "/")
	last := strings.ToLower(normSegs[len(normSegs)-1])
	if stStepActionSegments[last] {
		stepAction = last
	}
	patSegs := normSegs
	if len(patSegs) >= 2 && patSegs[len(patSegs)-2] == "{id}" && stActionPathSegments[last] {
		patSegs = patSegs[:len(patSegs)-2]
	} else if len(patSegs) >= 1 && patSegs[len(patSegs)-1] == "{id}" {
		patSegs = patSegs[:len(patSegs)-1]
	}
	if len(patSegs) == 0 {
		routePattern = "/"
	} else {
		routePattern = "/" + strings.Join(patSegs, "/")
	}
	return routeTmpl, routePattern, pathObjID, stepAction
}

func stExtractFormMap(reqCT string, body []byte) (map[string]any, bool) {
	if len(body) == 0 {
		return nil, false
	}
	isFormCT := strings.Contains(strings.ToLower(reqCT), "application/x-www-form-urlencoded")
	if !isFormCT && !bytes.Contains(body, []byte("=")) {
		return nil, false
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil || len(vals) == 0 {
		return nil, false
	}
	out := make(map[string]any, len(vals))
	for k, vs := range vals {
		if !isFormCT && !stFormKeyRe.MatchString(k) {
			continue
		}
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// stWalkPayload extracts (objectIDs, stateFields, allNormalizedKeys) from a
// decoded JSON map or form map, strictly skipping any secret key subtree.
func stWalkPayload(v any, prefix string, depth int, vault *SessionVault,
	onID func(val, kind, field string),
	onState func(normKey, val string),
	onKey func(normKey string),
) {
	if depth > stMaxJSONDepth || v == nil {
		return
	}
	switch node := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(node))
		for k := range node {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			if pcIsSecretKey(k) || stHasSecretPathSegment(path) {
				continue
			}
			norm := stNormalizeKey(k)
			if norm == "" || pcIsSecretKey(norm) {
				continue
			}
			if onKey != nil {
				onKey(norm)
			}
			child := node[k]
			if onID != nil && pcIsIDKey(k) && !stOwnershipKeys[norm] {
				switch c := child.(type) {
				case string:
					if val, kind, ok := stClassifyObjectID(c, true, vault); ok {
						onID(val, kind, path)
					}
				case json.Number:
					if val, kind, ok := stClassifyObjectID(c.String(), true, vault); ok {
						onID(val, kind, path)
					}
				}
			}
			if onState != nil && stStateKeys[norm] {
				if clean, ok := stSanitizeStateScalar(norm, child, vault); ok {
					onState(norm, clean)
				}
			}
			switch child.(type) {
			case map[string]any, []any:
				stWalkPayload(child, path, depth+1, vault, onID, onState, onKey)
			}
		}
	case []any:
		lim := min(len(node), stMaxListItems)
		for i := range lim {
			stWalkPayload(node[i], prefix, depth+1, vault, onID, onState, onKey)
		}
	}
}

type stExtractedItem struct {
	objectID string
	idField  string
	state    map[string]string
}

// stExtractObjectItems extracts one or more (objectID, state) items from a JSON
// response body. A single-object response (including wrappers like {"data":{...}})
// produces one item; a list response ([{...}] or {"items":[{...}]}) produces up
// to stMaxListItems per-element items.
func stExtractObjectItems(parsed any, vault *SessionVault) []stExtractedItem {
	extractSingle := func(m map[string]any) (stExtractedItem, bool) {
		var item stExtractedItem
		item.state = map[string]string{}
		stWalkPayload(m, "", 0, vault,
			func(val, _, field string) {
				if item.objectID == "" {
					item.objectID = val
					item.idField = field
				}
			},
			func(normKey, val string) {
				if len(item.state) < stMaxStateFieldsPerSnap {
					if _, exists := item.state[normKey]; !exists {
						item.state[normKey] = val
					}
				}
			},
			nil,
		)
		if item.objectID == "" && len(item.state) == 0 {
			return stExtractedItem{}, false
		}
		return item, true
	}

	switch root := parsed.(type) {
	case []any:
		lim := min(len(root), stMaxListItems)
		var out []stExtractedItem
		for i := range lim {
			if m, ok := root[i].(map[string]any); ok {
				if it, ok := extractSingle(m); ok && it.objectID != "" {
					out = append(out, it)
				}
			}
		}
		return out
	case map[string]any:
		// Check if this is a list wrapper (e.g. {"orders":[...]} or {"data":[...]}).
		var listSlice []any
		var hasTopScalarState bool
		keys := slices.Sorted(maps.Keys(root))
		for _, k := range keys {
			if pcIsSecretKey(k) {
				continue
			}
			norm := stNormalizeKey(k)
			if stStateKeys[norm] {
				if _, ok := stSanitizeStateScalar(norm, root[k], vault); ok {
					hasTopScalarState = true
				}
			}
			if arr, ok := root[k].([]any); ok && len(arr) > 0 && listSlice == nil && !stArrayStateKeys[norm] {
				if _, isMap := arr[0].(map[string]any); isMap {
					listSlice = arr
				}
			}
		}
		if listSlice != nil && !hasTopScalarState {
			lim := min(len(listSlice), stMaxListItems)
			var out []stExtractedItem
			for i := range lim {
				if m, ok := listSlice[i].(map[string]any); ok {
					if it, ok := extractSingle(m); ok && it.objectID != "" {
						out = append(out, it)
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		}
		if it, ok := extractSingle(root); ok {
			return []stExtractedItem{it}
		}
	}
	return nil
}

type stObjectKey struct {
	routePattern string
	objectID     string
}

type stObjectAcc struct {
	key             stObjectKey
	host            string
	idField         string
	explicitID      bool
	creatorActor    string
	creatorSampleID string
	actors          map[string]bool
	mutActors2xx    map[string]bool
	mutTriedAuth    map[string]bool
	firstMutActor   string
	firstMutSample  string
	firstObjMutID   string
	firstObjMutRte  string
	crossActorID    string
	crossActorRte   string
	crossActorWho   string
	currentState    map[string]string
	transitionCount int
	transTruncated  bool
	transitions     []StateTwinTransition
	observedStages  map[int]bool
	stepEndpoints   map[string]string // route -> sampleID
}

type stRouteFamilyAcc struct {
	routePattern   string
	respFields     map[string]string            // normField -> sampleID
	mutReqRoutes   map[string]*stMutRouteSchema // "METHOD /tmpl" -> schema
	stepEndpoints  map[string]stStepEndpointHit // "METHOD /tmpl" -> hit
	observedStages map[int]bool
}

type stMutRouteSchema struct {
	route    string
	method   string
	sampleID string
	fields   map[string]bool
}

type stStepEndpointHit struct {
	route      string
	stepAction string
	sampleID   string
	objectID   string
	actor      string
}

type stRaceHit struct {
	routePattern string
	route        string
	objectID     string
	sampleID     string
	relatedID    string
	actor        string
	severity     string
	fields       []string
	delta        string
	detail       string
}

// StateTwin reconstructs per-object stateful lifecycles from recorded HTTP
// traffic for opts.Host (scoped to opts.TaskIDs when set) and runs four
// deterministic business-logic invariant detectors without sending any network
// requests or exposing credentials, cookies, tokens, or PII.
func (t *Traffic) StateTwin(ctx context.Context, opts StateTwinOptions) (StateTwinReport, error) {
	hostName, port, limit, err := t.reportHost(opts.Host, opts.Limit, stDefaultLimit, stMaxLimit)
	if err != nil {
		return StateTwinReport{}, err
	}
	taskIDs := positiveTaskIDs(opts.TaskIDs)
	whereSQL, whereArgs := hostTaskWhere(hostName, port, taskIDs)
	displayHost := hostName
	if port != "" {
		displayHost = net.JoinHostPort(hostName, port)
	}

	q := `SELECT e.id, lower(e.host), e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.req_head, ''), substr(b.req_body, 1, ?), COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?)
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE ` + whereSQL + ` ORDER BY e.ts ASC, e.rowid ASC LIMIT ?`
	rows, err := t.db.QueryContext(ctx, q, bodyScanArgs(stBodyReadCap, whereArgs, stScanLimit+1)...)
	if err != nil {
		return StateTwinReport{}, err
	}
	defer rows.Close()

	vault := t.Sessions()
	actorSet := map[string]bool{}
	authActorSet := map[string]bool{}
	observedHosts := map[string]bool{}
	objects := map[stObjectKey]*stObjectAcc{}
	objectsTruncated := false
	families := map[string]*stRouteFamilyAcc{}
	raceHits := map[string]*stRaceHit{} // key: routePattern + "|" + route
	var directJumpCands []StateTwinCandidate

	getFamily := func(routePattern string) *stRouteFamilyAcc {
		f, ok := families[routePattern]
		if !ok {
			f = &stRouteFamilyAcc{
				routePattern:   routePattern,
				respFields:     map[string]string{},
				mutReqRoutes:   map[string]*stMutRouteSchema{},
				stepEndpoints:  map[string]stStepEndpointHit{},
				observedStages: map[int]bool{},
			}
			families[routePattern] = f
		}
		return f
	}

	getObject := func(routePattern, objID, idField, host string, explicitID bool) *stObjectAcc {
		k := stObjectKey{routePattern: routePattern, objectID: objID}
		if o, ok := objects[k]; ok {
			if o.idField == "" && idField != "" {
				o.idField = idField
			}
			return o
		}
		if len(objects) >= stMaxTrackedObjects {
			objectsTruncated = true
			return nil
		}
		o := &stObjectAcc{
			key:            k,
			host:           host,
			idField:        idField,
			explicitID:     explicitID,
			actors:         map[string]bool{},
			mutActors2xx:   map[string]bool{},
			mutTriedAuth:   map[string]bool{},
			currentState:   map[string]string{},
			observedStages: map[int]bool{},
			stepEndpoints:  map[string]string{},
		}
		objects[k] = o
		return o
	}

	scanned := 0
	scanTruncated := false
	for rows.Next() {
		if scanned == stScanLimit {
			scanTruncated = true
			break
		}
		var (
			id, rowHost, method, tmpl, rawURL, ctype string
			status                                   int
			reqHead, respHead                        string
			reqBody, respBody                        []byte
		)
		if err := rows.Scan(&id, &rowHost, &method, &tmpl, &rawURL, &status, &ctype, &reqHead, &reqBody, &respHead, &respBody); err != nil {
			return StateTwinReport{}, err
		}
		scanned++
		method = canonicalMethod(method)
		actor := pcActorFingerprint(reqHead)
		actorSet[actor] = true
		if actor != "anon" {
			authActorSet[actor] = true
		}
		if rowHost != "" {
			observedHosts[rowHost] = true
		}

		routeTmpl, routePattern, pathObjID, stepAction := stParseRouteAndPathID(rawURL, tmpl, vault)
		route := method + " " + routeTmpl
		isMut := stMutates(method)
		is2xx := status >= 200 && status < 300
		fam := getFamily(routePattern)

		// Parse request headers/body (JSON or urlencoded form).
		_, reqHeaders := parseStoredRequestHead(reqHead)
		reqCT := findHeaderValue(reqHeaders, "Content-Type")
		reqState := map[string]string{}
		reqKeys := map[string]bool{}
		var reqObjID, reqObjField string
		if pathObjID != "" {
			reqObjID = pathObjID
			reqObjField = "path"
		}
		// Check query params for object IDs as fallback.
		if u, perr := url.Parse(rawURL); perr == nil {
			qvals := u.Query()
			qkeys := slices.Sorted(maps.Keys(qvals))
			for _, qk := range qkeys {
				if pcIsSecretKey(qk) {
					continue
				}
				norm := stNormalizeKey(qk)
				if reqObjID == "" && pcIsIDKey(qk) && !stOwnershipKeys[norm] {
					for _, qv := range qvals[qk] {
						if val, _, ok := stClassifyObjectID(qv, true, vault); ok {
							reqObjID = val
							reqObjField = "query:" + qk
							break
						}
					}
				}
			}
		}

		var parsedReq any
		hasStructuredReqBody := false
		if len(reqBody) > 0 {
			if p, ok := identityJSON(reqBody); ok {
				parsedReq = p
				hasStructuredReqBody = true
			} else if fm, ok := stExtractFormMap(reqCT, reqBody); ok {
				parsedReq = fm
				hasStructuredReqBody = true
			}
		}
		if parsedReq != nil {
			stWalkPayload(parsedReq, "", 0, vault,
				func(val, _, field string) {
					if reqObjID == "" {
						reqObjID = val
						reqObjField = "body:" + field
					}
				},
				func(normKey, val string) {
					if len(reqState) < stMaxStateFieldsPerSnap {
						if _, exists := reqState[normKey]; !exists {
							reqState[normKey] = val
						}
					}
				},
				func(normKey string) {
					reqKeys[normKey] = true
				},
			)
		}

		// Record mutating request body schema for mass_assignment_candidate.
		if (method == "POST" || method == "PUT" || method == "PATCH") && hasStructuredReqBody && len(reqKeys) > 0 {
			ms, ok := fam.mutReqRoutes[route]
			if !ok {
				ms = &stMutRouteSchema{
					route:    route,
					method:   method,
					sampleID: id,
					fields:   map[string]bool{},
				}
				fam.mutReqRoutes[route] = ms
			}
			for k := range reqKeys {
				ms.fields[k] = true
			}
		}

		// Decode response body (bounded to stBodyReadCap).
		_, _, respHeaders := parseStoredResponseHead(respHead)
		decodedResp := respBody
		if enc := findHeaderValue(respHeaders, "Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			if dec, derr := identityResponseBody(bytes.NewReader(respBody), enc); derr == nil {
				if len(dec) > stBodyReadCap {
					dec = dec[:stBodyReadCap]
				}
				decodedResp = dec
			}
		}

		// Extract Location header ID (common on 201 Created).
		var locObjID string
		if is2xx {
			if loc := findHeaderValue(respHeaders, "Location"); loc != "" {
				if lu, lerr := url.Parse(loc); lerr == nil {
					for _, seg := range strings.Split(strings.Trim(lu.Path, "/"), "/") {
						if val, _, ok := stClassifyObjectID(seg, true, vault); ok {
							locObjID = val
						}
					}
				}
			}
		}

		var respItems []stExtractedItem
		if is2xx && len(decodedResp) > 0 {
			if parsedResp, ok := identityJSON(decodedResp); ok {
				// Record all non-secret response keys on this route family for mass assignment.
				stWalkPayload(parsedResp, "", 0, vault, nil, nil, func(normKey string) {
					if _, exists := fam.respFields[normKey]; !exists {
						fam.respFields[normKey] = id
					}
				})
				respItems = stExtractObjectItems(parsedResp, vault)
			}
		}

		// Record exposed step-action mutating endpoints (even if response had no JSON body).
		if isMut && stepAction != "" && status >= 200 && status < 500 {
			if _, exists := fam.stepEndpoints[route]; !exists {
				fam.stepEndpoints[route] = stStepEndpointHit{
					route:      route,
					stepAction: stepAction,
					sampleID:   id,
					objectID:   reqObjID,
					actor:      actor,
				}
			}
		}

		// Track non-2xx cross-actor mutation attempts on an explicit object so we know
		// which authenticated actors already probed this object's mutating route.
		if isMut && !is2xx && reqObjID != "" && actor != "anon" {
			if existing, ok := objects[stObjectKey{routePattern: routePattern, objectID: reqObjID}]; ok {
				existing.mutTriedAuth[actor] = true
			}
			continue
		}
		if !is2xx {
			continue
		}

		// Build list of (objectID, idField, explicitID, stateSnapshot) observations from this 2xx exchange.
		type obs struct {
			objectID          string
			idField           string
			explicitID        bool
			targetsExistingID bool
			state             map[string]string
		}
		var observations []obs
		if len(respItems) > 1 {
			// Multi-item list response (e.g. GET /v1/orders).
			for _, it := range respItems {
				if it.objectID == "" {
					continue
				}
				observations = append(observations, obs{
					objectID:   it.objectID,
					idField:    it.idField,
					explicitID: true,
					state:      it.state,
				})
			}
		} else {
			mergedState := map[string]string{}
			var respID, respIDField string
			if len(respItems) == 1 {
				respID = respItems[0].objectID
				respIDField = respItems[0].idField
				maps.Copy(mergedState, respItems[0].state)
			}
			if isMut {
				for k, v := range reqState {
					if _, exists := mergedState[k]; !exists && len(mergedState) < stMaxStateFieldsPerSnap {
						mergedState[k] = v
					}
				}
			}
			// Choose primary object ID: path/request ID > response JSON ID > Location ID > singleton.
			var objID, idField string
			var explicitID bool
			targetsExistingID := reqObjID != "" || method == "PUT" || method == "PATCH" || method == "DELETE"
			switch {
			case reqObjID != "":
				objID, idField, explicitID = reqObjID, reqObjField, true
			case respID != "":
				objID, idField, explicitID = respID, respIDField, true
			case locObjID != "":
				objID, idField, explicitID = locObjID, "header.Location", true
			case len(mergedState) > 0 || (isMut && stRouteHasRaceKeyword(routeTmpl)):
				objID, idField, explicitID = "self_"+strings.ReplaceAll(actor, ":", "_"), "singleton", false
			}
			if objID != "" && (len(mergedState) > 0 || isMut) {
				observations = append(observations, obs{
					objectID:          objID,
					idField:           idField,
					explicitID:        explicitID,
					targetsExistingID: targetsExistingID,
					state:             mergedState,
				})
			}
		}

		for _, ob := range observations {
			acc := getObject(routePattern, ob.objectID, ob.idField, rowHost, ob.explicitID)
			if acc == nil {
				continue
			}
			acc.actors[actor] = true
			if isMut && stepAction != "" {
				if _, exists := acc.stepEndpoints[route]; !exists {
					acc.stepEndpoints[route] = id
				}
			}

			// Compute state diff against acc.currentState.
			fromDiff := map[string]string{}
			toDiff := map[string]string{}
			hasPriorState := len(acc.currentState) > 0
			for k, newVal := range ob.state {
				oldVal, existed := acc.currentState[k]
				if !existed {
					toDiff[k] = newVal
				} else if oldVal != newVal {
					fromDiff[k] = oldVal
					toDiff[k] = newVal
				}
			}

			// Check direct terminal jump before updating acc.observedStages.
			if isMut {
				if cand, ok := stDetectDirectTerminalJump(acc, fam, route, id, actor, fromDiff, toDiff, hasPriorState); ok {
					directJumpCands = append(directJumpCands, cand)
				}
			}

			// Check race window candidate (numeric delta / scarcity flip / race route mutation).
			if isMut {
				stRecordRaceHit(raceHits, acc, route, routeTmpl, id, actor, fromDiff, toDiff, ob.state)
			}

			// Update lifecycle stages observed on this object & family.
			for k, v := range ob.state {
				if stage, ok := stFieldLifecycleStage(k, v); ok {
					acc.observedStages[stage] = true
					fam.observedStages[stage] = true
				}
			}

			// Update actor mutation tracking for cross_actor_state_mutation.
			if isMut && acc.explicitID {
				if acc.creatorActor == "" {
					acc.creatorActor = actor
					acc.creatorSampleID = id
				}
				if acc.firstMutActor == "" {
					acc.firstMutActor = actor
					acc.firstMutSample = id
				}
				acc.mutActors2xx[actor] = true
				if actor != "anon" {
					acc.mutTriedAuth[actor] = true
				}
				if ob.targetsExistingID && acc.firstObjMutID == "" {
					acc.firstObjMutID = id
					acc.firstObjMutRte = route
				}
				if actor != acc.creatorActor && acc.crossActorID == "" {
					acc.crossActorID = id
					acc.crossActorRte = route
					acc.crossActorWho = actor
				}
			}

			// Record transition when state changed, initial state observed, or mutating step occurred.
			if len(toDiff) > 0 || (isMut && stepAction != "") {
				acc.transitionCount++
				if len(acc.transitions) < stMaxTransitionsPerObj {
					tr := StateTwinTransition{
						Actor:      actor,
						Method:     method,
						Route:      route,
						StatusCode: status,
						ExchangeID: id,
					}
					if len(fromDiff) > 0 {
						tr.FromState = fromDiff
					}
					if len(toDiff) > 0 {
						tr.ToState = toDiff
					}
					acc.transitions = append(acc.transitions, tr)
				} else {
					acc.transTruncated = true
				}
			}

			// Update running currentState.
			for k, v := range ob.state {
				acc.currentState[k] = v
			}
		}
	}
	if err := rows.Err(); err != nil {
		return StateTwinReport{}, err
	}

	// Collect matching live SessionVault jars ONLY for hosts observed in this
	// scoped task's scanned exchanges (strict host & task isolation, metadata only).
	liveJars, jarsByHost := stMatchingSessionJars(vault, observedHosts)
	allActors := sortedStrings(actorSet)
	allAuthActors := sortedStrings(authActorSet)

	// Assemble candidates from all 4 deterministic detectors, deduplicated cleanly.
	type candDedupKey struct {
		kind         string
		subtype      string
		routePattern string
		route        string
	}
	candMap := map[candDedupKey]StateTwinCandidate{}
	addCand := func(c StateTwinCandidate) {
		k := candDedupKey{
			kind:         c.Kind,
			subtype:      c.Subtype,
			routePattern: c.RoutePattern,
			route:        c.Route,
		}
		existing, ok := candMap[k]
		if !ok || stSeverityRank(c.Severity) < stSeverityRank(existing.Severity) ||
			(stSeverityRank(c.Severity) == stSeverityRank(existing.Severity) && c.SampleID < existing.SampleID) {
			candMap[k] = c
		}
	}

	// Detector 1a: workflow_step_skip — direct terminal jumps observed during scan.
	for _, c := range directJumpCands {
		addCand(c)
	}

	// Detector 1b & 1c: workflow_step_skip — multi-step lifecycles and step-specific endpoints.
	for _, fam := range families {
		// Multi-step lifecycle detected across objects in this route family.
		if len(fam.observedStages) >= 2 {
			// Pick the object with the richest transition sequence in this family.
			var best *stObjectAcc
			for _, obj := range objects {
				if obj.key.routePattern != fam.routePattern {
					continue
				}
				if best == nil || obj.transitionCount > best.transitionCount ||
					(obj.transitionCount == best.transitionCount && obj.key.objectID < best.key.objectID) {
					best = obj
				}
			}
			if best != nil && len(best.transitions) >= 2 {
				firstTr := best.transitions[0]
				lastTr := best.transitions[len(best.transitions)-1]
				var related []string
				if firstTr.ExchangeID != lastTr.ExchangeID {
					related = []string{firstTr.ExchangeID}
				}
				addCand(StateTwinCandidate{
					Kind:            "workflow_step_skip",
					Subtype:         "multi_step_lifecycle",
					Severity:        "medium",
					RoutePattern:    fam.routePattern,
					Route:           lastTr.Route,
					ObjectID:        best.key.objectID,
					SampleID:        lastTr.ExchangeID,
					RelatedIDs:      related,
					Actors:          sortedStrings(best.actors),
					FromState:       stFormatStateMap(firstTr.ToState),
					ToState:         stFormatStateMap(lastTr.ToState),
					Detail:          fmt.Sprintf("multi-step lifecycle (%d transitions across %d stages) observed on %s; test jumping directly from initial state to terminal transition", best.transitionCount, len(fam.observedStages), fam.routePattern),
					RecommendedTool: "RawHTTP",
					NextStep:        fmt.Sprintf("create a fresh test object on %s and replay %s (sample %s) directly before intermediate steps to verify server-side state machine enforcement", fam.routePattern, lastTr.Route, lastTr.ExchangeID),
				})
			}
		}

		// Exposed step-specific mutating endpoints (/approve, /confirm, /ship, /complete, etc.).
		for _, hit := range fam.stepEndpoints {
			addCand(StateTwinCandidate{
				Kind:            "workflow_step_skip",
				Subtype:         "step_endpoint_exposed",
				Severity:        "medium",
				RoutePattern:    fam.routePattern,
				Route:           hit.route,
				ObjectID:        hit.objectID,
				SampleID:        hit.sampleID,
				Actors:          []string{hit.actor},
				Detail:          fmt.Sprintf("step-specific mutating endpoint %s (action=%s) exposed on %s; may allow out-of-order state transition", hit.route, hit.stepAction, fam.routePattern),
				RecommendedTool: "RawHTTP",
				NextStep:        fmt.Sprintf("probe %s (sample %s) out of order on a newly created initial-state test object to verify prerequisite workflow states are enforced server-side", hit.route, hit.sampleID),
			})
		}
	}

	// Detector 2: race_window_candidate.
	for _, h := range raceHits {
		var related []string
		if h.relatedID != "" && h.relatedID != h.sampleID {
			related = []string{h.relatedID}
		}
		addCand(StateTwinCandidate{
			Kind:            "race_window_candidate",
			Subtype:         "scarcity_or_balance_mutation",
			Severity:        h.severity,
			RoutePattern:    h.routePattern,
			Route:           h.route,
			ObjectID:        h.objectID,
			SampleID:        h.sampleID,
			RelatedIDs:      related,
			Actors:          []string{h.actor},
			Fields:          h.fields,
			Delta:           h.delta,
			Detail:          h.detail,
			RecommendedTool: "RaceHTTP",
			NextStep:        fmt.Sprintf("run RaceHTTP (last-byte sync) against %s (sample %s) on a dedicated test account/object to check for TOCTOU double-spend or quota bypass", h.route, h.sampleID),
		})
	}

	// Detector 3: mass_assignment_candidate.
	for _, fam := range families {
		if len(fam.respFields) == 0 || len(fam.mutReqRoutes) == 0 {
			continue
		}
		for _, ms := range fam.mutReqRoutes {
			var missing []string
			relatedSet := map[string]bool{}
			highSev := false
			for field, respSample := range fam.respFields {
				if !stMassAssignPrivilegedFields[field] || pcIsSecretKey(field) {
					continue
				}
				if ms.fields[field] {
					continue
				}
				missing = append(missing, field)
				if respSample != "" && respSample != ms.sampleID {
					relatedSet[respSample] = true
				}
				if stMassAssignHighSeverityFields[field] {
					highSev = true
				}
			}
			if len(missing) == 0 {
				continue
			}
			slices.Sort(missing)
			if len(missing) > stMaxCandidateFields {
				missing = missing[:stMaxCandidateFields]
			}
			sev := "medium"
			if highSev {
				sev = "high"
			}
			related := sortedStrings(relatedSet)
			if len(related) > 4 {
				related = related[:4]
			}
			addCand(StateTwinCandidate{
				Kind:            "mass_assignment_candidate",
				Subtype:         "response_only_privileged_fields",
				Severity:        sev,
				RoutePattern:    fam.routePattern,
				Route:           ms.route,
				SampleID:        ms.sampleID,
				RelatedIDs:      related,
				Fields:          missing,
				Detail:          fmt.Sprintf("2xx responses on %s expose server-owned field(s) [%s] absent from baseline %s request body", fam.routePattern, strings.Join(missing, ", "), ms.route),
				RecommendedTool: "RawHTTP",
				NextStep:        fmt.Sprintf("replay %s (sample %s) on a test object adding field(s) [%s] and inspect subsequent GET response to verify whether the server ignores or persists over-posted attributes", ms.route, ms.sampleID, strings.Join(missing, ", ")),
			})
		}
	}

	// Detector 4: cross_actor_state_mutation.
	objKeys := make([]stObjectKey, 0, len(objects))
	for k := range objects {
		objKeys = append(objKeys, k)
	}
	sort.Slice(objKeys, func(i, j int) bool {
		if objKeys[i].routePattern != objKeys[j].routePattern {
			return objKeys[i].routePattern < objKeys[j].routePattern
		}
		return objKeys[i].objectID < objKeys[j].objectID
	})
	for _, k := range objKeys {
		acc := objects[k]
		if !acc.explicitID || len(acc.mutActors2xx) == 0 {
			continue
		}
		hostJars := jarsByHost[acc.host]
		if len(acc.mutActors2xx) >= 2 && acc.crossActorID != "" {
			var related []string
			if acc.creatorSampleID != "" && acc.creatorSampleID != acc.crossActorID {
				related = []string{acc.creatorSampleID}
			}
			next := fmt.Sprintf("verify object ownership between %s (sample %s) and %s (sample %s) via traffic_get and diff_identity", acc.creatorActor, acc.creatorSampleID, acc.crossActorWho, acc.crossActorID)
			if len(hostJars) > 0 {
				next += fmt.Sprintf("; re-verify with AuthMatrix using live SessionVault jar(s) [%s]", strings.Join(hostJars, ", "))
			}
			addCand(StateTwinCandidate{
				Kind:            "cross_actor_state_mutation",
				Subtype:         "cross_actor_2xx_overlap",
				Severity:        "high",
				RoutePattern:    acc.key.routePattern,
				Route:           acc.crossActorRte,
				ObjectID:        acc.key.objectID,
				SampleID:        acc.crossActorID,
				RelatedIDs:      related,
				Actors:          sortedStrings(acc.mutActors2xx),
				SessionJars:     hostJars,
				Detail:          fmt.Sprintf("object %s on %s was created/mutated by %s and also mutated with 2xx by %s via %s", acc.key.objectID, acc.key.routePattern, acc.creatorActor, acc.crossActorWho, acc.crossActorRte),
				RecommendedTool: "AuthMatrix",
				NextStep:        next,
			})
			continue
		}

		// Untested object-targeting mutation: recommend AuthMatrix with live SessionVault jars
		// (preferred) or untested recorded actors.
		if acc.firstObjMutID == "" {
			continue
		}
		var related []string
		if acc.creatorSampleID != "" && acc.creatorSampleID != acc.firstObjMutID {
			related = []string{acc.creatorSampleID}
		}
		if len(hostJars) > 0 && (len(acc.mutTriedAuth) <= 1 || len(hostJars) > len(acc.mutTriedAuth)) {
			addCand(StateTwinCandidate{
				Kind:            "cross_actor_state_mutation",
				Subtype:         "live_session_untested",
				Severity:        "medium",
				RoutePattern:    acc.key.routePattern,
				Route:           acc.firstObjMutRte,
				ObjectID:        acc.key.objectID,
				SampleID:        acc.firstObjMutID,
				RelatedIDs:      related,
				Actors:          sortedStrings(acc.mutActors2xx),
				SessionJars:     hostJars,
				Detail:          fmt.Sprintf("stateful mutation %s on object %s has not been cross-actor tested against live SessionVault jar(s) [%s]", acc.firstObjMutRte, acc.key.objectID, strings.Join(hostJars, ", ")),
				RecommendedTool: "AuthMatrix",
				NextStep:        fmt.Sprintf("run AuthMatrix on endpoints=[%q] with allow_mutations=true and live SessionVault jar(s) [%s] (via identities[].session / owner.session) on a dedicated test object to verify cross-actor write authorization", acc.firstObjMutID, strings.Join(hostJars, ", ")),
			})
			continue
		}
		if len(allAuthActors) >= 2 {
			var untested []string
			for _, a := range allAuthActors {
				if !acc.mutTriedAuth[a] && !acc.mutActors2xx[a] {
					untested = append(untested, a)
				}
			}
			if len(untested) > 0 {
				addCand(StateTwinCandidate{
					Kind:            "cross_actor_state_mutation",
					Subtype:         "cross_actor_untested",
					Severity:        "low",
					RoutePattern:    acc.key.routePattern,
					Route:           acc.firstObjMutRte,
					ObjectID:        acc.key.objectID,
					SampleID:        acc.firstObjMutID,
					RelatedIDs:      related,
					Actors:          untested,
					Detail:          fmt.Sprintf("stateful mutation %s on object %s succeeded for %s but was never attempted by %d other observed authenticated actor(s)", acc.firstObjMutRte, acc.key.objectID, acc.firstMutActor, len(untested)),
					RecommendedTool: "AuthMatrix",
					NextStep:        fmt.Sprintf("run AuthMatrix on endpoints=[%q] with allow_mutations=true using another observed actor's exchange credentials on a dedicated test object", acc.firstObjMutID),
				})
			}
		}
	}

	candidates := make([]StateTwinCandidate, 0, len(candMap))
	for _, c := range candMap {
		candidates = append(candidates, c)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if si, sj := stSeverityRank(candidates[i].Severity), stSeverityRank(candidates[j].Severity); si != sj {
			return si < sj
		}
		if ki, kj := stKindRank(candidates[i].Kind), stKindRank(candidates[j].Kind); ki != kj {
			return ki < kj
		}
		if candidates[i].RoutePattern != candidates[j].RoutePattern {
			return candidates[i].RoutePattern < candidates[j].RoutePattern
		}
		if candidates[i].Route != candidates[j].Route {
			return candidates[i].Route < candidates[j].Route
		}
		if candidates[i].Subtype != candidates[j].Subtype {
			return candidates[i].Subtype < candidates[j].Subtype
		}
		if candidates[i].ObjectID != candidates[j].ObjectID {
			return candidates[i].ObjectID < candidates[j].ObjectID
		}
		return candidates[i].SampleID < candidates[j].SampleID
	})

	totalCandidates := len(candidates)
	truncated := false
	if len(candidates) > limit {
		candidates = candidates[:limit]
		truncated = true
	}

	// Build bounded, deterministically sorted object lifecycle summaries.
	allObjs := make([]StateTwinObject, 0, len(objects))
	for _, acc := range objects {
		if len(acc.transitions) == 0 && len(acc.currentState) == 0 {
			continue
		}
		curCopy := make(map[string]string, len(acc.currentState))
		maps.Copy(curCopy, acc.currentState)
		allObjs = append(allObjs, StateTwinObject{
			RoutePattern:         acc.key.routePattern,
			ObjectID:             acc.key.objectID,
			IDField:              acc.idField,
			CreatorActor:         acc.creatorActor,
			Actors:               sortedStrings(acc.actors),
			CurrentState:         curCopy,
			TransitionCount:      acc.transitionCount,
			TransitionsTruncated: acc.transTruncated,
			Transitions:          acc.transitions,
		})
	}
	sort.Slice(allObjs, func(i, j int) bool {
		if allObjs[i].TransitionCount != allObjs[j].TransitionCount {
			return allObjs[i].TransitionCount > allObjs[j].TransitionCount
		}
		if len(allObjs[i].Actors) != len(allObjs[j].Actors) {
			return len(allObjs[i].Actors) > len(allObjs[j].Actors)
		}
		if allObjs[i].RoutePattern != allObjs[j].RoutePattern {
			return allObjs[i].RoutePattern < allObjs[j].RoutePattern
		}
		return allObjs[i].ObjectID < allObjs[j].ObjectID
	})
	trackedCount := len(allObjs)
	if len(allObjs) > stMaxObjectsInReport {
		allObjs = allObjs[:stMaxObjectsInReport]
		objectsTruncated = true
	}

	return StateTwinReport{
		Host:             displayHost,
		Scanned:          scanned,
		ScanTruncated:    scanTruncated,
		ObservedActors:   allActors,
		LiveSessionJars:  liveJars,
		TrackedObjects:   trackedCount,
		ObjectsTruncated: objectsTruncated,
		Objects:          allObjs,
		CandidateCount:   totalCandidates,
		Truncated:        truncated,
		Candidates:       candidates,
	}, nil
}

func stFieldLifecycleStage(normKey, val string) (int, bool) {
	if !stWorkflowKeys[normKey] {
		return 0, false
	}
	lv := strings.ToLower(strings.TrimSpace(val))
	if stBoolTerminalKeys[normKey] {
		if lv == "true" {
			return 2, true
		}
		if lv == "false" {
			return 0, true
		}
	}
	stage, ok := stLifecycleStageMap[lv]
	return stage, ok
}

func stDetectDirectTerminalJump(acc *stObjectAcc, fam *stRouteFamilyAcc, route, sampleID, actor string, fromDiff, toDiff map[string]string, hasPriorState bool) (StateTwinCandidate, bool) {
	keys := slices.Sorted(maps.Keys(toDiff))
	for _, k := range keys {
		if !stWorkflowKeys[k] {
			continue
		}
		newVal := toDiff[k]
		lNew := strings.ToLower(newVal)
		newStage, hasNewStage := stFieldLifecycleStage(k, newVal)
		isTerminal := stTerminalStates[lNew] || (stBoolTerminalKeys[k] && lNew == "true")
		if !isTerminal {
			continue
		}
		oldVal, hadOld := fromDiff[k]
		var jump bool
		var detail string
		if hadOld {
			oldStage, hasOldStage := stFieldLifecycleStage(k, oldVal)
			if hasOldStage && hasNewStage && newStage-oldStage >= 2 {
				jump = true
				detail = fmt.Sprintf("object %s on %s jumped directly from %s=%s to %s=%s via %s without intermediate stage", acc.key.objectID, acc.key.routePattern, k, oldVal, k, newVal, route)
			}
		} else if !hasPriorState && !acc.observedStages[1] {
			jump = true
			detail = fmt.Sprintf("object %s on %s entered terminal/privileged state %s=%s directly via %s with no prior intermediate state observed", acc.key.objectID, acc.key.routePattern, k, newVal, route)
		}
		if !jump {
			continue
		}
		fromStr := ""
		if hadOld {
			fromStr = k + "=" + oldVal
		}
		var related []string
		if acc.creatorSampleID != "" && acc.creatorSampleID != sampleID {
			related = []string{acc.creatorSampleID}
		}
		return StateTwinCandidate{
			Kind:            "workflow_step_skip",
			Subtype:         "direct_terminal_jump",
			Severity:        "high",
			RoutePattern:    fam.routePattern,
			Route:           route,
			ObjectID:        acc.key.objectID,
			SampleID:        sampleID,
			RelatedIDs:      related,
			Actors:          []string{actor},
			Fields:          []string{k},
			FromState:       fromStr,
			ToState:         k + "=" + newVal,
			Detail:          detail,
			RecommendedTool: "RawHTTP",
			NextStep:        fmt.Sprintf("create a fresh test object on %s and replay %s (sample %s) directly to verify whether server-side workflow guards block skipping intermediate stages", fam.routePattern, route, sampleID),
		}, true
	}
	return StateTwinCandidate{}, false
}

func stRouteHasRaceKeyword(routeTmpl string) bool {
	lr := strings.ToLower(routeTmpl)
	for _, kw := range stRaceRouteKeywords {
		if strings.Contains(lr, kw) {
			return true
		}
	}
	return false
}

func stRecordRaceHit(hits map[string]*stRaceHit, acc *stObjectAcc, route, routeTmpl, sampleID, actor string, fromDiff, toDiff, obsState map[string]string) {
	routeRace := stRouteHasRaceKeyword(routeTmpl)
	var deltaParts []string
	var matchedFields []string
	highSev := false

	keys := slices.Sorted(maps.Keys(toDiff))
	for _, k := range keys {
		if !stRaceFieldKeys[k] {
			continue
		}
		newVal := toDiff[k]
		if oldVal, hadOld := fromDiff[k]; hadOld {
			oldF, errOld := strconv.ParseFloat(oldVal, 64)
			newF, errNew := strconv.ParseFloat(newVal, 64)
			if errOld == nil && errNew == nil && oldF != newF {
				diff := newF - oldF
				sign := "+"
				if diff < 0 {
					sign = ""
				}
				deltaParts = append(deltaParts, fmt.Sprintf("%s: %s -> %s (%s%s)", k, oldVal, newVal, sign, strconv.FormatFloat(diff, 'f', -1, 64)))
				matchedFields = append(matchedFields, k)
				highSev = true
				continue
			}
			// Boolean or one-time redemption flip (false -> true).
			if (oldVal == "false" && newVal == "true") || (oldVal == "true" && newVal == "false") {
				deltaParts = append(deltaParts, fmt.Sprintf("%s: %s -> %s", k, oldVal, newVal))
				matchedFields = append(matchedFields, k)
				highSev = true
				continue
			}
		}
	}

	// Also detect a single-observation mutation on a scarcity/coupon/balance route
	// carrying race-sensitive state fields.
	if len(deltaParts) == 0 && routeRace {
		allKeys := slices.Sorted(maps.Keys(obsState))
		for _, k := range allKeys {
			if stRaceFieldKeys[k] || k == "status" || k == "state" {
				matchedFields = append(matchedFields, k)
				deltaParts = append(deltaParts, fmt.Sprintf("%s=%s", k, obsState[k]))
				if len(deltaParts) >= 3 {
					break
				}
			}
		}
		if len(deltaParts) == 0 {
			deltaParts = append(deltaParts, "state_mutating_scarcity_route")
		}
	}
	if len(deltaParts) == 0 {
		return
	}
	sev := "medium"
	if highSev {
		sev = "high"
	}
	key := acc.key.routePattern + "|" + route
	prev, exists := hits[key]
	if exists && stSeverityRank(prev.severity) <= stSeverityRank(sev) {
		return
	}
	relatedID := ""
	if len(acc.transitions) > 0 {
		relatedID = acc.transitions[len(acc.transitions)-1].ExchangeID
	}
	delta := strings.Join(deltaParts, "; ")
	detail := fmt.Sprintf("mutating route %s modified scarcity/balance state (%s)", route, delta)
	hits[key] = &stRaceHit{
		routePattern: acc.key.routePattern,
		route:        route,
		objectID:     acc.key.objectID,
		sampleID:     sampleID,
		relatedID:    relatedID,
		actor:        actor,
		severity:     sev,
		fields:       matchedFields,
		delta:        delta,
		detail:       detail,
	}
}

func stMatchingSessionJars(vault *SessionVault, observedHosts map[string]bool) ([]StateTwinSessionJar, map[string][]string) {
	if vault == nil || len(observedHosts) == 0 {
		return nil, nil
	}
	summaries := vault.List()
	if len(summaries) == 0 {
		return nil, nil
	}
	hosts := sortedStrings(observedHosts)
	jarsByHost := map[string][]string{}
	var matched []StateTwinSessionJar
	for _, s := range summaries {
		if s.CookieCount == 0 && len(s.TokenHeaders) == 0 {
			continue
		}
		var coveredAny bool
		for _, h := range hosts {
			if HostMatchesSites(h, s.Sites) {
				coveredAny = true
				jarsByHost[h] = append(jarsByHost[h], s.Label)
			}
		}
		if coveredAny {
			matched = append(matched, StateTwinSessionJar{
				Label:        s.Label,
				Jar:          s.Jar,
				Sites:        s.Sites,
				CookieCount:  s.CookieCount,
				TokenHeaders: s.TokenHeaders,
			})
		}
	}
	for h := range jarsByHost {
		slices.Sort(jarsByHost[h])
		jarsByHost[h] = slices.Compact(jarsByHost[h])
	}
	return matched, jarsByHost
}

func stFormatStateMap(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(m))
	if len(keys) > 4 {
		keys = keys[:4]
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ",")
}

func stSeverityRank(sev string) int {
	switch sev {
	case "high":
		return 0
	case "medium":
		return 1
	default:
		return 2
	}
}

func stKindRank(kind string) int {
	switch kind {
	case "cross_actor_state_mutation":
		return 0
	case "workflow_step_skip":
		return 1
	case "race_window_candidate":
		return 2
	case "mass_assignment_candidate":
		return 3
	default:
		return 4
	}
}

// StateTwinTool returns the read-only traffic_state_twin worker tool bound to scope.
func (t *Traffic) StateTwinTool(scope TaskScope) actool.CoreTool {
	return t.stateTwinTool(scope)
}

func (t *Traffic) stateTwinTool(scope TaskScope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_state_twin",
		Description: "Reconstruct per-object state transition graphs from recorded HTTP traffic and detect business-logic leads: " +
			"workflow_step_skip (out-of-order/terminal jumps), race_window_candidate (scarcity/balance/coupon mutations for RaceHTTP), " +
			"mass_assignment_candidate (server-owned response fields absent from baseline mutation bodies), and " +
			"cross_actor_state_mutation (2xx cross-actor overlaps or untested live SessionVault jars for AuthMatrix). " +
			"Read-only: sends no network requests, task-scoped, and emits no secrets, cookies, tokens, or PII.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":  map[string]any{"type": "string", "description": "Target host (bare host, host:port, or URL; includes subdomains)"},
				"limit": map[string]any{"type": "integer", "description": "Max candidates to return (default 30, max 100)"},
			},
			"required": []any{"host"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Host  string `json:"host"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := t.StateTwin(ctx, StateTwinOptions{
				Host:    args.Host,
				Limit:   args.Limit,
				TaskIDs: taskIDs,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(report.Candidates) == 0 && len(report.Objects) == 0 {
				return actool.Text(fmt.Sprintf("No stateful object lifecycles or business-logic candidates observed for %s (scanned %d exchanges).",
					report.Host, report.Scanned)), nil
			}
			raw, _ := json.Marshal(report)
			return actool.Text(string(raw)), nil
		},
	})
}

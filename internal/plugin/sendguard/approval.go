package sendguard

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var validApprovalID = regexp.MustCompile(`^[a-f0-9]{8,64}$`)

// ErrApprovalNotFound indicates the pending approval file does not exist or has already been consumed.
var ErrApprovalNotFound = errors.New("pending approval not found")

// ErrApprovalExpired indicates the pending approval TTL has elapsed.
var ErrApprovalExpired = errors.New("approval expired")

// PendingApproval is written by action=preview so a human operator can inspect
// the exact request out-of-band in their terminal via `artex-mcp approve`.
type PendingApproval struct {
	ID                  string    `json:"id"`
	RequestHash         string    `json:"request_hash"`
	Method              string    `json:"method"`
	URL                 string    `json:"url"`
	Headers             []Header  `json:"headers,omitempty"`
	Body                string    `json:"body,omitempty"`
	DerivedFrom         string    `json:"derived_from,omitempty"`
	ModifiedFields      []string  `json:"modified_fields,omitempty"`
	CompareToExchangeID string    `json:"compare_to_exchange_id,omitempty"`
	Purpose             string    `json:"purpose"`
	ExpectedResult      string    `json:"expected_result"`
	RiskNotes           string    `json:"risk_notes"`
	Verdict             Verdict   `json:"verdict"`
	CreatedAt           time.Time `json:"created_at"`
	ExpiresAt           time.Time `json:"expires_at"`
}

// ApprovedRecord is created ONLY after interactive human confirmation in the CLI.
type ApprovedRecord struct {
	ID          string    `json:"id"`
	RequestHash string    `json:"request_hash"`
	Token       string    `json:"token"`
	ApprovedAt  time.Time `json:"approved_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// RequestHash binds an approval cryptographically to the exact request bytes.
func RequestHash(req Request) string {
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(strings.TrimSpace(req.Method))))
	h.Write([]byte("\n"))
	h.Write([]byte(strings.TrimSpace(req.URL)))
	h.Write([]byte("\n"))
	for _, hdr := range req.Headers {
		h.Write([]byte(hdr.Name))
		h.Write([]byte(":"))
		h.Write([]byte(hdr.Value))
		h.Write([]byte("\n"))
	}
	h.Write([]byte("\n"))
	h.Write(req.Body)
	return hex.EncodeToString(h.Sum(nil))
}

func approvalsDir(dataDir string) string {
	return filepath.Join(dataDir, "approvals")
}

func pendingPath(dataDir, id string) (string, error) {
	if !validApprovalID.MatchString(id) {
		return "", errors.New("invalid approval_id format")
	}
	return filepath.Join(approvalsDir(dataDir), id+".pending.json"), nil
}

func approvedPath(dataDir, id string) (string, error) {
	if !validApprovalID.MatchString(id) {
		return "", errors.New("invalid approval_id format")
	}
	return filepath.Join(approvalsDir(dataDir), id+".approved.json"), nil
}

// SavePending persists a previewed request for out-of-band human inspection.
func SavePending(dataDir string, p PendingApproval) error {
	pp, err := pendingPath(dataDir, p.ID)
	if err != nil {
		return err
	}
	dir := approvalsDir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create approvals dir: %w", err)
	}
	PruneExpiredApprovals(dataDir, time.Now())
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(pp, b, 0o600)
}

// PruneExpiredApprovals cleans up expired approval files.
func PruneExpiredApprovals(dataDir string, now time.Time) {
	entries, err := os.ReadDir(approvalsDir(dataDir))
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		full := filepath.Join(approvalsDir(dataDir), ent.Name())
		info, err := ent.Info()
		if err != nil {
			continue
		}
		if now.Sub(info.ModTime()) > time.Hour {
			_ = os.Remove(full)
		}
	}
}

// ReadPending reads one unexpired pending approval from disk without modifying
// state or issuing any token.
func ReadPending(dataDir, id string) (PendingApproval, error) {
	pp, err := pendingPath(dataDir, strings.TrimSpace(id))
	if err != nil {
		return PendingApproval{}, err
	}
	raw, err := os.ReadFile(pp)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PendingApproval{}, fmt.Errorf("%w: %q (expired or already used)", ErrApprovalNotFound, id)
		}
		return PendingApproval{}, fmt.Errorf("read pending approval %q: %w", id, err)
	}
	var pend PendingApproval
	if err := json.Unmarshal(raw, &pend); err != nil {
		return PendingApproval{}, fmt.Errorf("corrupt pending approval: %w", err)
	}
	if time.Now().After(pend.ExpiresAt) {
		return PendingApproval{}, fmt.Errorf("%w: preview the request again", ErrApprovalExpired)
	}
	return pend, nil
}

// ListPending returns all unexpired, unconsumed pending approval records stored
// on disk, ordered newest-first by CreatedAt.
func ListPending(dataDir string) ([]PendingApproval, error) {
	dir := approvalsDir(dataDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read approvals dir: %w", err)
	}
	now := time.Now()
	var items []PendingApproval
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".pending.json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, ent.Name()))
		if err != nil {
			continue
		}
		var pend PendingApproval
		if err := json.Unmarshal(raw, &pend); err != nil {
			continue
		}
		if pend.ID == "" || !validApprovalID.MatchString(pend.ID) {
			continue
		}
		if now.After(pend.ExpiresAt) {
			continue
		}
		items = append(items, pend)
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.After(items[j].CreatedAt)
		}
		return items[i].ID < items[j].ID
	})
	return items, nil
}

// FormatPending writes a human-readable summary of a pending approval request,
// including its expiration time and remaining TTL.
func FormatPending(out io.Writer, pend PendingApproval, now time.Time) {
	ttl := pend.ExpiresAt.Sub(now).Round(time.Second)
	if ttl < 0 {
		ttl = 0
	}
	fmt.Fprintf(out, "Approval ID : %s\n", pend.ID)
	fmt.Fprintf(out, "Risk Tier   : %s\n", pend.Verdict.Risk)
	fmt.Fprintf(out, "Created At  : %s\n", pend.CreatedAt.Format(time.RFC3339))
	fmt.Fprintf(out, "Expires At  : %s (remaining: %s)\n", pend.ExpiresAt.Format(time.RFC3339), ttl)
	if pend.DerivedFrom != "" {
		fmt.Fprintf(out, "Derived From: %s\n", pend.DerivedFrom)
	}
	if len(pend.ModifiedFields) > 0 {
		fmt.Fprintf(out, "Modified    : %s\n", strings.Join(pend.ModifiedFields, ", "))
	}
	fmt.Fprintf(out, "Purpose     : %s\n", pend.Purpose)
	fmt.Fprintf(out, "Expected    : %s\n", pend.ExpectedResult)
	fmt.Fprintf(out, "Risk Notes  : %s\n", pend.RiskNotes)
	for _, w := range pend.Verdict.Warnings {
		fmt.Fprintf(out, "WARNING     : %s\n", w)
	}
	fmt.Fprintf(out, "\n--- EXACT REQUEST ---\n%s %s\n", pend.Method, pend.URL)
	for _, h := range pend.Headers {
		fmt.Fprintf(out, "%s: %s\n", h.Name, h.Value)
	}
	if pend.Body != "" {
		fmt.Fprintf(out, "\n%s\n", pend.Body)
	}
}

// ApproveInteractive displays the exact request to a human on out and requires
// typing "APPROVE" on in. When requireTTY is true, stdin must be a real
// interactive terminal device so an automated caller cannot pipe "APPROVE"
// through a shell to self-approve.
func ApproveInteractive(dataDir, id string, in *os.File, out io.Writer, requireTTY bool) (ApprovedRecord, error) {
	if requireTTY {
		if in == nil {
			return ApprovedRecord{}, errors.New("refused: interactive terminal (TTY) is required for human approval")
		}
		fi, err := in.Stat()
		if err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
			return ApprovedRecord{}, errors.New("refused: stdin is not an interactive terminal (TTY); automated or piped approval is strictly forbidden")
		}
	}
	pp, err := pendingPath(dataDir, id)
	if err != nil {
		return ApprovedRecord{}, err
	}
	ap, err := approvedPath(dataDir, id)
	if err != nil {
		return ApprovedRecord{}, err
	}
	raw, err := os.ReadFile(pp)
	if err != nil {
		return ApprovedRecord{}, fmt.Errorf("pending approval %q not found (expired or already used)", id)
	}
	var pend PendingApproval
	if err := json.Unmarshal(raw, &pend); err != nil {
		return ApprovedRecord{}, fmt.Errorf("corrupt pending approval: %w", err)
	}
	now := time.Now()
	if now.After(pend.ExpiresAt) {
		_ = os.Remove(pp)
		return ApprovedRecord{}, errors.New("approval expired; preview the request again")
	}
	shownHash := RequestHash(Request{
		Method:  pend.Method,
		URL:     pend.URL,
		Headers: pend.Headers,
		Body:    []byte(pend.Body),
	})
	if subtle.ConstantTimeCompare([]byte(shownHash), []byte(pend.RequestHash)) != 1 {
		return ApprovedRecord{}, errors.New("corrupt pending approval: request hash mismatch")
	}

	fmt.Fprintf(out, "=== ARTEX OUT-OF-BAND HUMAN APPROVAL ===\n")
	FormatPending(out, pend, now)
	fmt.Fprintf(out, "\n--- COMPLIANCE CHECK ---\n")
	fmt.Fprintf(out, "Confirm this target is explicitly authorized, uses ONLY your own test account,\n")
	fmt.Fprintf(out, "will NOT alter production data, and stops at minimum verification.\n")
	fmt.Fprintf(out, "Type exact word APPROVE to issue a single-use token (anything else cancels): ")

	scanner := bufio.NewScanner(in)
	if !scanner.Scan() || strings.TrimSpace(scanner.Text()) != "APPROVE" {
		_ = os.Remove(pp)
		return ApprovedRecord{}, errors.New("cancelled by human operator; pending request deleted")
	}
	if time.Now().After(pend.ExpiresAt) {
		_ = os.Remove(pp)
		return ApprovedRecord{}, errors.New("approval expired while awaiting confirmation; preview the request again")
	}

	tok, err := randomHex(16)
	if err != nil {
		return ApprovedRecord{}, err
	}
	rec := ApprovedRecord{
		ID:          pend.ID,
		RequestHash: shownHash,
		Token:       tok,
		ApprovedAt:  time.Now(),
		ExpiresAt:   pend.ExpiresAt,
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return ApprovedRecord{}, err
	}
	if err := os.WriteFile(ap, b, 0o600); err != nil {
		return ApprovedRecord{}, err
	}
	return rec, nil
}

// ConsumeApproved validates and atomically consumes a human-signed approval
// record from disk. Atomic rename guarantees strict single-use semantics across
// concurrent callers and processes, even when validation fails.
func ConsumeApproved(dataDir, id, token string, req Request) error {
	pp, err := pendingPath(dataDir, id)
	if err != nil {
		return fmt.Errorf("gate 3 (human): %w", err)
	}
	ap, err := approvedPath(dataDir, id)
	if err != nil {
		return fmt.Errorf("gate 3 (human): %w", err)
	}
	suffix, err := randomHex(8)
	if err != nil {
		return fmt.Errorf("gate 3 (human): %w", err)
	}
	claimedPath := ap + ".claim." + suffix
	if err := os.Rename(ap, claimedPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("gate 3 (human) refused: request %q has NOT been approved by a human in an interactive terminal; run `artex-mcp approve %s` yourself first", id, id)
		}
		return fmt.Errorf("gate 3 (human): claim approval record: %w", err)
	}
	raw, readErr := os.ReadFile(claimedPath)
	// Remove both claimed approval and pending files immediately (single-use even if validation fails).
	_ = os.Remove(claimedPath)
	_ = os.Remove(pp)
	if readErr != nil {
		return errors.New("gate 3 (human): failed to read approval record")
	}

	var rec ApprovedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return errors.New("gate 3 (human): corrupt approval record")
	}
	if time.Now().After(rec.ExpiresAt) {
		return errors.New("gate 3 (human): approval expired; preview and approve again")
	}
	token = strings.TrimSpace(token)
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(rec.Token)) != 1 {
		return errors.New("gate 3 (human) refused: invalid approval_token")
	}
	wantHash := RequestHash(req)
	if subtle.ConstantTimeCompare([]byte(wantHash), []byte(rec.RequestHash)) != 1 {
		return errors.New("gate 3 (human) refused: request payload differs from what the human approved")
	}
	return nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

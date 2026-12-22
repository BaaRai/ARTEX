package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestNormalizeAffectedURLs(t *testing.T) {
	got, err := NormalizeAffectedURLs([]string{
		"  https://app.example.test/api/orders/42 ",
		"",
		"   ",
		"https://app.example.test/api/orders/42",
		"http://admin.example.test/login?next=/",
		"https://app.example.test:8443/ok",
	})
	if err != nil {
		t.Fatalf("NormalizeAffectedURLs: %v", err)
	}
	want := []string{"https://app.example.test/api/orders/42", "http://admin.example.test/login?next=/", "https://app.example.test:8443/ok"}
	if !slices.Equal(got, want) {
		t.Fatalf("normalized = %#v, want %#v", got, want)
	}
	if got, err := NormalizeAffectedURLs(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty input = %#v, err=%v; want empty list", got, err)
	}

	tooMany := make([]string, 0, MaxFindingAffectedURLs+1)
	for i := 0; i <= MaxFindingAffectedURLs; i++ {
		tooMany = append(tooMany, fmt.Sprintf("https://app.example.test/%d", i))
	}
	for _, tc := range []struct {
		name    string
		in      []string
		wantErr string
	}{
		{"relative URL", []string{"/api/orders"}, "absolute URL"},
		{"missing host", []string{"https://"}, "absolute URL"},
		{"empty hostname", []string{"https://:443/a"}, "absolute URL"},
		{"userinfo only host", []string{"https://user@:443/a"}, "absolute URL"},
		{"userinfo credentials", []string{"https://user:pass@app.example.test/a"}, "credentials"},
		{"userinfo username", []string{"https://user@app.example.test/a"}, "credentials"},
		{"query token", []string{"https://app.example.test/a?token=secret"}, "credentials"},
		{"query access token", []string{"https://app.example.test/a?access_token=secret"}, "credentials"},
		{"query client secret", []string{"https://app.example.test/a?client_secret=s"}, "credentials"},
		{"fragment token", []string{"https://app.example.test/a#access_token=secret&token_type=bearer"}, "credentials"},
		{"encoded query key", []string{"https://app.example.test/a?%74oken=secret"}, "credentials"},
		{"whitespace", []string{"https://app.example.test/a b"}, "whitespace or control characters"},
		{"unicode control", []string{"https://app.example.test/a\u0080b"}, "whitespace or control characters"},
		{"newline", []string{"https://app.example.test/a\nb"}, "whitespace or control characters"},
		{"too long", []string{"https://app.example.test/" + strings.Repeat("a", MaxFindingAffectedURLLength)}, "exceeds"},
		{"too many", tooMany, "at most"},
		{"javascript scheme", []string{"javascript://example.test/%0aalert(1)"}, "unsupported scheme"},
		{"data scheme", []string{"data://example.test/text/html,hi"}, "unsupported scheme"},
		{"vbscript scheme", []string{"vbscript://example.test/x"}, "unsupported scheme"},
		{"file scheme", []string{"file://example.test/etc/passwd"}, "unsupported scheme"},
		{"blob scheme", []string{"blob://example.test/id"}, "unsupported scheme"},
		{"uppercase javascript scheme", []string{"JavaScript://example.test/x"}, "unsupported scheme"},
		{"ftp scheme", []string{"ftp://example.test/file"}, "unsupported scheme"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeAffectedURLs(tc.in); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestListFindingsForExportBounds(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("finding export bounds", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)

	urlsA := []string{"https://app.example.test/a/1", "https://app.example.test/a/2"}
	urlsB := []string{"https://app.example.test/b/1"}
	a, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Severity: "high", Summary: "export bounds a", Worker: "test",
		AffectedURLs: urlsA,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(a.FindingID)
	b, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Severity: "low", Summary: "export bounds b", Worker: "test",
		AffectedURLs: urlsB,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(b.FindingID)

	filter := FindingFilter{TaskID: strconv.FormatInt(tk.ID, 10)}
	got, err := d.listFindingsForExport(filter, nil, 10, 1<<20)
	if err != nil || len(got) != 2 {
		t.Fatalf("within limits: n=%d err=%v", len(got), err)
	}
	byID := map[int64][]string{}
	for _, f := range got {
		byID[f.ID] = f.AffectedURLs
	}
	if !slices.Equal(byID[a.FindingID], urlsA) || !slices.Equal(byID[b.FindingID], urlsB) {
		t.Fatalf("within-limits affected URLs = %#v, want %#v and %#v", byID, urlsA, urlsB)
	}

	for _, tc := range []struct {
		name     string
		filter   FindingFilter
		ids      []int64
		maxRows  int
		maxBytes int64
	}{
		{"row limit", filter, nil, 1, 1 << 20},
		{"affected URL byte limit", filter, nil, 10, 1},
		{"selected affected URL byte limit", FindingFilter{}, []int64{a.FindingID, b.FindingID}, 10, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := d.listFindingsForExport(tc.filter, tc.ids, tc.maxRows, tc.maxBytes); !errors.Is(err, ErrFindingExportTooLarge) {
				t.Fatalf("err = %v, want ErrFindingExportTooLarge", err)
			}
		})
	}
}

func TestFindingAffectedURLsRoundTripAndFilter(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("finding affected urls", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)

	want := []string{"https://app.example.test/api/orders/42", "https://app.example.test/admin"}
	rec, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Severity: "high", Summary: "with affected urls", Worker: "test",
		AffectedURLs: []string{" " + want[0] + " ", want[0], want[1]},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(rec.FindingID)
	other, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Severity: "low", Summary: "without affected urls", Worker: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(other.FindingID)
	if _, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Severity: "low", Summary: "invalid affected url", Worker: "test",
		AffectedURLs: []string{"not-a-url"},
	}); err == nil {
		t.Fatal("invalid affected URL must fail the record")
	}

	f, err := d.GetFinding(rec.FindingID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %v", f, err)
	}
	if !slices.Equal(f.AffectedURLs, want) {
		t.Fatalf("GetFinding affected_urls = %#v, want %#v", f.AffectedURLs, want)
	}
	empty, err := d.GetFinding(other.FindingID)
	if err != nil || empty == nil || len(empty.AffectedURLs) != 0 {
		t.Fatalf("finding without affected URLs = %+v, err=%v", empty, err)
	}

	// The originating exploration node carries the same list for the per-task view.
	var payload []byte
	if err := d.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, rec.NodeID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var nodePayload struct {
		AffectedURLs []string `json:"affected_urls"`
	}
	if err := json.Unmarshal(payload, &nodePayload); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nodePayload.AffectedURLs, want) {
		t.Fatalf("node payload affected_urls = %#v, want %#v", nodePayload.AffectedURLs, want)
	}

	// List page and meta/quality lookups carry the field.
	taskFilter := FindingFilter{TaskID: strconv.FormatInt(tk.ID, 10)}
	page, total, err := d.ListFindingsPage(taskFilter, 1, 50)
	if err != nil || total != 2 {
		t.Fatalf("ListFindingsPage: total=%d err=%v", total, err)
	}
	for _, item := range page {
		if item.ID == rec.FindingID && !slices.Equal(item.AffectedURLs, want) {
			t.Fatalf("ListFindingsPage affected_urls = %#v, want %#v", item.AffectedURLs, want)
		}
		if item.ID == other.FindingID && len(item.AffectedURLs) != 0 {
			t.Fatalf("unexpected affected_urls on other finding: %#v", item.AffectedURLs)
		}
	}
	meta, err := d.FindingMetaByNodeID(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(meta[rec.NodeID].AffectedURLs, want) {
		t.Fatalf("meta affected_urls = %#v, want %#v", meta[rec.NodeID].AffectedURLs, want)
	}
	quality, err := d.FindingQualityByNodeID(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(quality[rec.NodeID].AffectedURLs, want) {
		t.Fatalf("quality affected_urls = %#v, want %#v", quality[rec.NodeID].AffectedURLs, want)
	}

	// Exact element filter, shared with groups/asset tree/export.
	byURL := taskFilter
	byURL.AffectedURL = want[0]
	page, total, err = d.ListFindingsPage(byURL, 1, 50)
	if err != nil || total != 1 || len(page) != 1 || page[0].ID != rec.FindingID {
		t.Fatalf("affected_url filter: total=%d page=%+v err=%v", total, page, err)
	}
	exported, err := d.ListFindingsForExport(byURL, nil)
	if err != nil || len(exported) != 1 || !slices.Equal(exported[0].AffectedURLs, want) {
		t.Fatalf("export affected_url filter: n=%d err=%v", len(exported), err)
	}
	byURL.AffectedURL = "https://app.example.test/missing"
	if page, total, err = d.ListFindingsPage(byURL, 1, 50); err != nil || total != 0 || len(page) != 0 {
		t.Fatalf("affected_url miss filter: total=%d page=%+v err=%v", total, page, err)
	}

	// Update replaces both the row and the node payload; an invalid list changes nothing.
	updated := []string{"https://app.example.test/v2/orders/7"}
	if n, err := d.SetFindingAffectedURLs(rec.FindingID, updated); err != nil || n != 1 {
		t.Fatalf("SetFindingAffectedURLs: n=%d err=%v", n, err)
	}
	f, err = d.GetFinding(rec.FindingID)
	if err != nil || f == nil || !slices.Equal(f.AffectedURLs, updated) {
		t.Fatalf("after update: %+v err=%v", f, err)
	}
	if err := d.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, rec.NodeID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	nodePayload.AffectedURLs = nil
	if err := json.Unmarshal(payload, &nodePayload); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nodePayload.AffectedURLs, updated) {
		t.Fatalf("node payload after update = %#v, want %#v", nodePayload.AffectedURLs, updated)
	}
	if _, err := d.SetFindingAffectedURLs(rec.FindingID, []string{"not-a-url"}); err == nil {
		t.Fatal("invalid update must fail")
	}
	if f, _ := d.GetFinding(rec.FindingID); f == nil || !slices.Equal(f.AffectedURLs, updated) {
		t.Fatalf("invalid update changed stored urls: %+v", f)
	}
	if n, err := d.SetFindingAffectedURLs(rec.FindingID, []string{}); err != nil || n != 1 {
		t.Fatalf("clear affected urls: n=%d err=%v", n, err)
	}
	if f, _ := d.GetFinding(rec.FindingID); f == nil || len(f.AffectedURLs) != 0 {
		t.Fatalf("cleared affected urls = %+v", f)
	}
	if n, err := d.SetFindingAffectedURLs(999999999, updated); err != nil || n != 0 {
		t.Fatalf("unknown finding update: n=%d err=%v", n, err)
	}
}

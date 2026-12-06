package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestParseWorkerIDQuery(t *testing.T) {
	cases := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"42", 42, true},
		{"#42", 42, true},
		{"i42", 42, true},
		{"I42", 42, true},
		{"worker #42", 42, true},
		{"worker 42", 42, true},
		{"0", 0, false},
		{"-5", 0, false},
		{"auth", 0, false},
		{"", 0, false},
		{strings.Repeat("9", 25), 0, false},
	}
	for _, tc := range cases {
		got, ok := parseWorkerIDQuery(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseWorkerIDQuery(%q) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestWorkerMatchScoreBoundsAndRanking(t *testing.T) {
	q := "idor"
	qRunes := []rune(q)
	exact, ok := workerMatchScore(q, qRunes, "idor")
	if !ok || exact != 1000 {
		t.Fatalf("expected exact score 1000, got %d (%v)", exact, ok)
	}
	prefix, ok := workerMatchScore(q, qRunes, "idor_checkout")
	if !ok || prefix >= exact {
		t.Fatalf("expected prefix < exact, got %d (%v)", prefix, ok)
	}
	fuzzy, ok := workerMatchScore("prv", []rune("prv"), "privat_endpoint")
	if !ok || fuzzy > 600 {
		t.Fatalf("expected bounded fuzzy score <= 600, got %d (%v)", fuzzy, ok)
	}
	// Very long text is truncated cleanly without panic or unbounded work.
	longText := strings.Repeat("a", 5000) + "idor"
	if _, ok := workerMatchScore(q, qRunes, longText); ok {
		t.Fatalf("expected match beyond maxWorkerTextRunes to be truncated")
	}
}

func TestSearchWorkersPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("search-test", "verify bounded worker search")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)

	var taskID int64
	if err := d.QueryRow(`INSERT INTO tasks (name, description, goal, status, exploration_id) VALUES ($1, $2, $3, 'running', $4) RETURNING id`,
		"Billing Audit", "Search test task", "Check billing", expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)

	es := d.Exploration(expID)
	intentID, err := es.AddIntent(map[string]any{
		"title":     "Inspect invoice IDOR",
		"objective": "Check tenant isolation on /api/invoices",
	}, 7, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// Exact ID lookup.
	idHits, err := d.SearchWorkers(ctx, fmt.Sprintf("i%d", intentID), 5)
	if err != nil {
		t.Fatalf("SearchWorkers by ID: %v", err)
	}
	if len(idHits) != 1 || idHits[0].ID != intentID || idHits[0].TaskID != taskID {
		t.Fatalf("unexpected ID lookup hits: %+v", idHits)
	}

	// Substring/fuzzy lookup across bounded recent window.
	titleHits, err := d.SearchWorkers(ctx, "invoice", 5)
	if err != nil {
		t.Fatalf("SearchWorkers by title: %v", err)
	}
	found := false
	for _, h := range titleHits {
		if h.ID == intentID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected intent %d in title search hits, got %+v", intentID, titleHits)
	}

	// Soft-deleted intent must be excluded from both ID and recent-window search.
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='deleted' WHERE id=$1`, intentID); err != nil {
		t.Fatal(err)
	}
	if deletedIntentHits, err := d.SearchWorkers(ctx, fmt.Sprintf("i%d", intentID), 5); err != nil {
		t.Fatalf("SearchWorkers after intent soft-delete: %v", err)
	} else if len(deletedIntentHits) != 0 {
		t.Fatalf("soft-deleted intent leaked into ID search: %+v", deletedIntentHits)
	}
	if deletedTitleHits, err := d.SearchWorkers(ctx, "invoice", 5); err != nil {
		t.Fatalf("SearchWorkers title after intent soft-delete: %v", err)
	} else {
		for _, h := range deletedTitleHits {
			if h.ID == intentID {
				t.Fatalf("soft-deleted intent %d leaked into title search: %+v", intentID, deletedTitleHits)
			}
		}
	}

	// Restore intent, then soft-delete parent task: must be excluded from both queries.
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='open' WHERE id=$1`, intentID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	if deletedTaskIDHits, err := d.SearchWorkers(ctx, fmt.Sprintf("i%d", intentID), 5); err != nil {
		t.Fatalf("SearchWorkers ID after task soft-delete: %v", err)
	} else if len(deletedTaskIDHits) != 0 {
		t.Fatalf("soft-deleted task's intent leaked into ID search: %+v", deletedTaskIDHits)
	}
	if deletedTaskTitleHits, err := d.SearchWorkers(ctx, "invoice", 5); err != nil {
		t.Fatalf("SearchWorkers title after task soft-delete: %v", err)
	} else {
		for _, h := range deletedTaskTitleHits {
			if h.TaskID == taskID {
				t.Fatalf("soft-deleted task %d leaked into title search: %+v", taskID, deletedTaskTitleHits)
			}
		}
	}
}

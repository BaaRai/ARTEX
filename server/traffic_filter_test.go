package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A filter the caller typed is either applied or refused. Dropping an
// unrecognized token silently returned the unfiltered list, and the caller read it
// as the filtered one: "no 5xx here" from a list that was never filtered by status.
func TestParseTrafficPageQueryRefusesAFilterItCannotApply(t *testing.T) {
	cases := []struct {
		name string
		q    url.Values
		want string
	}{
		{"status word", url.Values{"status": {"abc"}}, "status must be"},
		{"status out of range", url.Values{"status": {"9999"}}, "status must be"},
		{"rewritten word", url.Values{"rewritten": {"sometimes"}}, "rewritten must be"},
		{"sort column", url.Values{"sort": {"host"}}, "sort must be"},
		{"order direction", url.Values{"order": {"sideways"}}, "order must be"},
		{"resp_min negative", url.Values{"resp_min": {"-5"}}, "resp_min must be"},
		{"resp_max word", url.Values{"resp_max": {"big"}}, "resp_max must be"},
		{"task id not a number", url.Values{"task_id": {"12;13"}}, "task_id must be"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := parseTrafficPageQuery(c.q); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("parseTrafficPageQuery(%v) = %v, want an error naming %q", c.q, err, c.want)
			}
		})
	}
}

// The filters it does accept are carried through unchanged, and an empty query is
// no filter at all rather than a refused one.
func TestParseTrafficPageQueryCarriesTheFiltersItAccepts(t *testing.T) {
	pq, err := parseTrafficPageQuery(url.Values{
		"status":    {"4xx"},
		"rewritten": {"original"},
		"sort":      {"status"},
		"order":     {"asc"},
		"resp_min":  {"10"},
		"resp_max":  {"2048"},
		"task_id":   {"42"},
		"host":      {"a.example"},
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if pq.Status != "4xx" || pq.Rewritten != "original" || pq.Sort != "status" || pq.Order != "asc" {
		t.Fatalf("tokens = %+v", pq)
	}
	if pq.RespMin != 10 || pq.RespMax != 2048 || pq.TaskID != "42" || pq.Host != "a.example" {
		t.Fatalf("values = %+v", pq)
	}
	if pq, err := parseTrafficPageQuery(url.Values{"status": {"404"}}); err != nil || pq.Status != "404" {
		t.Fatalf("exact status = %+v, %v", pq, err)
	}
	empty, err := parseTrafficPageQuery(url.Values{})
	if err != nil {
		t.Fatalf("empty query: %v", err)
	}
	if empty.Status != "" || empty.Rewritten != "" || empty.Sort != "" || empty.TaskID != "" {
		t.Fatalf("empty query carried a filter: %+v", empty)
	}
	if empty.RespMin != -1 || empty.RespMax != -1 {
		t.Fatalf("empty query bounds = %d..%d, want unset", empty.RespMin, empty.RespMax)
	}
}

// The list and the HAR export answer a filter they cannot apply with a 400 and the
// reason, instead of the unfiltered page under the caller's filter.
func TestTrafficEndpointsRefuseAnUnusableFilter(t *testing.T) {
	_, request := ingestServer(t)
	for _, path := range []string{
		"/api/traffic?status=abc",
		"/api/traffic?sort=host",
		"/api/traffic?page=one",
		"/api/traffic/export/har?status=abc",
	} {
		w := request(http.MethodGet, path, "")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want %d: %s", path, w.Code, http.StatusBadRequest, w.Body)
		}
		if !strings.Contains(w.Body.String(), "must be") {
			t.Fatalf("%s body = %s, want the reason", path, w.Body)
		}
	}
	for _, path := range []string{"/api/traffic?status=200", "/api/traffic?status=4xx&sort=status&order=asc"} {
		if w := request(http.MethodGet, path, ""); w.Code != http.StatusOK {
			t.Fatalf("%s = %d, want %d: %s", path, w.Code, http.StatusOK, w.Body)
		}
	}
}

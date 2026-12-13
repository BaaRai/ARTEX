package server

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// cells serves GET /api/tasks/{id}/cells?format=json|md: the per-cell token
// and cost report for one task (onda 2.3). json returns {"cells":[...]} in
// db order (cell name asc); md renders one table sorted by est_cost_usd DESC
// (ties by cell name) so the most expensive unit of work is what an operator
// sees first. format defaults to json; anything else is a client error.
func (s *Server) cells(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	if idStr == "" {
		// Direct handler call outside a ServeMux pattern (tests): derive the id
		// from the URL path /api/tasks/{id}/cells.
		parts := strings.Split(strings.Trim(r.URL.EscapedPath(), "/"), "/")
		if len(parts) >= 4 && parts[0] == "api" && parts[1] == "tasks" {
			idStr = parts[2]
		}
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	rows, err := pg.CellCosts(r.Context(), idStr)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	switch format {
	case "json":
		writeJSON(w, http.StatusOK, map[string]any{"cells": rows})
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		for _, line := range renderCellsMD(rows) {
			fmt.Fprintln(w, line)
		}
	default:
		writeErr(w, http.StatusBadRequest, "format must be json or md")
	}
}

// renderCellsMD lays the rows out as a markdown table, cost descending.
func renderCellsMD(rows []db.CellRow) []string {
	sorted := append([]db.CellRow(nil), rows...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].EstCostUSD != sorted[j].EstCostUSD {
			return sorted[i].EstCostUSD > sorted[j].EstCostUSD
		}
		return sorted[i].Cell < sorted[j].Cell
	})
	lines := []string{
		"| cell | calls | input_tokens | output_tokens | cache_read | cache_write | est_cost_usd | findings |",
		"|---|---|---|---|---|---|---|---|",
	}
	for _, r := range sorted {
		lines = append(lines, fmt.Sprintf("| %s | %d | %d | %d | %d | %d | %.6f | %d |",
			r.Cell, r.Calls, r.InputTokens, r.OutputTokens, r.CacheRead, r.CacheWrite, r.EstCostUSD, r.Findings))
	}
	return lines
}

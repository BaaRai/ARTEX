package db

import "strings"

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// likeContains returns the LIKE/ILIKE pattern for "contains q". Backslash, %
// and _ in q match themselves instead of acting as escape and wildcards.
func likeContains(q string) string {
	return "%" + likeEscaper.Replace(q) + "%"
}

// likeContainsJSON is likeContains for a jsonb column read as text, where a
// backslash inside a string value is written twice.
func likeContainsJSON(q string) string {
	return likeContains(strings.ReplaceAll(q, `\`, `\\`))
}

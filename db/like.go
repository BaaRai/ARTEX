package db

import "strings"

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// likeContains returns the LIKE/ILIKE pattern for "contains q". Backslash, %
// and _ in q match themselves instead of acting as escape and wildcards.
func likeContains(q string) string {
	return "%" + likeEscaper.Replace(q) + "%"
}

var jsonEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// likeContainsJSON returns the patterns for "contains q" on a jsonb column read
// as text, where a string value has its backslashes and quotes escaped. A quote
// in q can also belong to the JSON itself, as in "outcome": "blocked", so q gets
// a second pattern as typed. With a backslash in q that one is left out: \" as
// typed would match every escaped quote.
func likeContainsJSON(q string) []string {
	patterns := []string{likeContains(jsonEscaper.Replace(q))}
	if strings.Contains(q, `"`) && !strings.Contains(q, `\`) {
		patterns = append(patterns, likeContains(q))
	}
	return patterns
}

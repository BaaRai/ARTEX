package detectvalidate

import (
	"fmt"
	"strings"
	"unicode"
)

// MaxQueryBytes bounds the KQL text that is accepted.
const MaxQueryBytes = 32 << 10

// RejectError names the construct that made a query unacceptable. It never carries the query.
type RejectError struct {
	Construct string
	Reason    string
}

func (e *RejectError) Error() string {
	return fmt.Sprintf("query refused: %s (%s)", e.Construct, e.Reason)
}

// scopeFuncs leave the configured workspace when called: they are refused when followed by "(".
var scopeFuncs = map[string]string{
	"workspace": "reads another workspace",
	"app":       "reads an Application Insights resource",
	"resource":  "reads another Azure resource",
	"cluster":   "reads another cluster",
	"database":  "reads another database",
	"adx":       "reads an Azure Data Explorer cluster",
	"arg":       "reads Azure Resource Graph",
}

// bareRefused are refused wherever they appear as a word outside strings and comments.
var bareRefused = map[string]string{
	"externaldata": "reads an external URL",
	"evaluate":     "runs a plugin (sql_request, http_request and others reach other systems)",
	"search":       "scans every table",
	"find":         "scans every table",
	"set":          "changes query limits",
	"alias":        "binds an external database",
	"http_request": "calls an external URL",
	"sql_request":  "calls an external database",
}

type kqlTok struct {
	kind byte // 'w' word, 's' string or other literal, 'p' punctuation
	text string
}

// lexKQL splits a query into words, literals and punctuation. String literals and comments are not scanned for
// constructs (a rule may legitimately mention "workspace(" in a string), but a bracketed identifier ['name'] is
// returned as a word so it cannot be used to hide a refused name.
func lexKQL(q string) ([]kqlTok, error) {
	var toks []kqlTok
	r := []rune(q)
	for i := 0; i < len(r); {
		c := r[i]
		switch {
		case unicode.IsSpace(c):
			i++
		case c == '/' && i+1 < len(r) && r[i+1] == '/':
			for i < len(r) && r[i] != '\n' {
				i++
			}
		case c == '\'' || c == '"' || ((c == '@' || c == 'h' || c == 'H') && i+1 < len(r) && (r[i+1] == '\'' || r[i+1] == '"')):
			verbatim := c == '@'
			if c == '@' || c == 'h' || c == 'H' {
				i++
			}
			q := r[i]
			i++
			closed := false
			for i < len(r) {
				if r[i] == '\\' && !verbatim && i+1 < len(r) {
					i += 2
					continue
				}
				if r[i] == q {
					if verbatim && i+1 < len(r) && r[i+1] == q {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, &RejectError{Construct: "unterminated string", Reason: "the query does not parse"}
			}
			toks = append(toks, kqlTok{'s', ""})
		case c == '`':
			j := i + 1
			for j < len(r) && r[j] != '`' {
				j++
			}
			if j >= len(r) {
				return nil, &RejectError{Construct: "unterminated string", Reason: "the query does not parse"}
			}
			i = j + 1
			toks = append(toks, kqlTok{'s', ""})
		case c == '[' && i+1 < len(r) && (r[i+1] == '\'' || r[i+1] == '"'):
			q := r[i+1]
			j := i + 2
			for j < len(r) && r[j] != q {
				j++
			}
			if j+1 >= len(r) || r[j+1] != ']' {
				return nil, &RejectError{Construct: "unterminated bracketed name", Reason: "the query does not parse"}
			}
			toks = append(toks, kqlTok{'w', strings.ToLower(string(r[i+2 : j]))})
			i = j + 2
		case unicode.IsLetter(c) || c == '_':
			j := i
			for j < len(r) && (unicode.IsLetter(r[j]) || unicode.IsDigit(r[j]) || r[j] == '_') {
				j++
			}
			toks = append(toks, kqlTok{'w', strings.ToLower(string(r[i:j]))})
			i = j
		case unicode.IsDigit(c):
			j := i
			for j < len(r) && (unicode.IsLetter(r[j]) || unicode.IsDigit(r[j]) || r[j] == '.') {
				j++
			}
			toks = append(toks, kqlTok{'s', ""})
			i = j
		default:
			toks = append(toks, kqlTok{'p', string(c)})
			i++
		}
	}
	return toks, nil
}

// ValidateKQL is the server-side reject list. It accepts a read query that stays in the configured workspace and
// refuses, with a named construct: cross-resource functions (workspace(), app(), resource(), cluster(),
// database(), adx(), arg()), externaldata, plugins (evaluate), whole-workspace scans (search, find, union with a
// wildcard), set statements and management commands (a statement starting with "."). The check is on tokens, after
// strings and comments are skipped, so spacing, case, comments and bracketed names do not get around it.
//
// This is the second of the bounds. The first is owner-side: the service principal's role is scoped to the one
// workspace. The timespan the API receives is the third; it is the window bound, a query cannot be stopped from
// naming other times in general.
func ValidateKQL(q string) error {
	if strings.TrimSpace(q) == "" {
		return &RejectError{Construct: "empty query", Reason: "nothing to run"}
	}
	if len(q) > MaxQueryBytes {
		return &RejectError{Construct: "query too long", Reason: fmt.Sprintf("at most %d bytes", MaxQueryBytes)}
	}
	for _, c := range q {
		if c == 0 || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
			return &RejectError{Construct: "control character", Reason: "not allowed in a query"}
		}
	}
	toks, err := lexKQL(q)
	if err != nil {
		return err
	}
	stmtStart := true
	var unions []int // paren depths of the unions still open
	depth := 0
	for i, t := range toks {
		next := kqlTok{}
		if i+1 < len(toks) {
			next = toks[i+1]
		}
		if t.kind == 'p' {
			switch t.text {
			case ".":
				if stmtStart {
					return &RejectError{Construct: "management command", Reason: "a statement starting with '.' changes or reads the service itself"}
				}
			case "(":
				depth++
			case ")":
				if depth > 0 {
					depth--
				}
				for len(unions) > 0 && unions[len(unions)-1] > depth {
					unions = unions[:len(unions)-1]
				}
			case ";":
				stmtStart, unions = true, nil
				continue
			case "|":
				// A pipe ends the union only at the depth the union started: "union (T | take 1), *" is
				// still a union with a wildcard.
				for len(unions) > 0 && unions[len(unions)-1] >= depth {
					unions = unions[:len(unions)-1]
				}
			case "*":
				if len(unions) > 0 && unions[len(unions)-1] == depth {
					return &RejectError{Construct: "union with a wildcard", Reason: "reads every table of the workspace"}
				}
			}
			if t.text != ";" {
				stmtStart = false
			}
			continue
		}
		stmtStart = false
		if t.kind != 'w' {
			continue
		}
		if why, bad := scopeFuncs[t.text]; bad && next.kind == 'p' && next.text == "(" {
			return &RejectError{Construct: t.text + "()", Reason: why}
		}
		if why, bad := bareRefused[t.text]; bad {
			return &RejectError{Construct: t.text, Reason: why}
		}
		if t.text == "union" {
			unions = append(unions, depth)
		}
	}
	return nil
}

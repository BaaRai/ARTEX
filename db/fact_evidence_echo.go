package db

// Echo check of the evidence lookup (ToolResultActivityContainingEvidence):
// which quotes of a line in an earlier tool input make a later tool_result an
// echo of the agent's own text. Fork-owned; exploration.go calls newLineEchoes
// and echoedBefore.

import (
	"encoding/json"
	"slices"
	"strings"
)

// innerToolName returns the tool a recorded tool_use runs: the tool_name of an
// ExecuteExtraTool call, else tool itself.
func innerToolName(tool, detail string) string {
	if tool != "ExecuteExtraTool" {
		return tool
	}
	var in struct {
		ToolName string `json:"tool_name"`
	}
	if json.Unmarshal([]byte(detail), &in) != nil || strings.TrimSpace(in.ToolName) == "" {
		return tool
	}
	return strings.TrimSpace(in.ToolName)
}

// lineEcho is where one evidence line occurs in the tool inputs recorded before
// a result: the first input of any tool but record_fact, and every record_fact
// input.
type lineEcho struct {
	other int64   // id of the first non-record_fact input holding the line; 0 when none
	facts []int64 // ids of the record_fact inputs holding the line, ascending
}

// lineEchoes decides which quotes of a line in a tool input are echoes.
//
// A line the agent typed into a tool's input (a heredoc, echo, printf, a file
// it wrote) is not an observation, and a record_fact input is one of those: so
// once the agent has recorded a line, a later read of it used to be refused as
// an echo of its own record_fact, even when the line came from a real read
// first. The rule: a record_fact input R holding a line is ignored for that
// line only when an observed tool_result of this exploration (observedTool-
// ResultFilter) recorded before R holds the line AND no other tool's input
// holding it was recorded before that result. Otherwise R is an echo, so a line
// invented in a record_fact stays refused however it is read back later.
type lineEchoes struct {
	lines    map[string]*lineEcho
	observed map[string]int64 // line -> id of the first observed tool_result holding it; 0 when none
}

func (s *ExplorationStore) newLineEchoes(lines []string, inputs []toolInput) (*lineEchoes, error) {
	e := &lineEchoes{lines: map[string]*lineEcho{}, observed: map[string]int64{}}
	var withFacts []string
	for _, line := range lines {
		if line == "" {
			continue
		}
		le := &lineEcho{}
		for _, in := range inputs {
			if !strings.Contains(in.text, line) {
				continue
			}
			if in.tool == "record_fact" {
				le.facts = append(le.facts, in.id)
			} else if le.other == 0 || in.id < le.other {
				le.other = in.id
			}
		}
		slices.Sort(le.facts)
		e.lines[line] = le
		if len(le.facts) > 0 {
			withFacts = append(withFacts, line)
		}
	}
	if len(withFacts) == 0 {
		return e, nil
	}
	rows, err := s.db.Query(`SELECT line, COALESCE((SELECT MIN(a.id) FROM activity a
  WHERE a.exploration_id=$1 AND `+observedToolResultFilter+`
    AND (strpos(COALESCE(a.detail,''), line) > 0 OR strpos(COALESCE(a.summary,''), line) > 0)), 0)
FROM unnest($2::text[]) AS line`, s.expID, withFacts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var line string
		var id int64
		if err := rows.Scan(&line, &id); err != nil {
			return nil, err
		}
		e.observed[line] = id
	}
	return e, rows.Err()
}

// echoedBefore reports whether one of lines is an echo of a tool input recorded
// before activity beforeID.
func (e *lineEchoes) echoedBefore(lines []string, beforeID int64) bool {
	for _, line := range lines {
		le := e.lines[line]
		if le == nil {
			continue
		}
		if le.other != 0 && le.other < beforeID {
			return true
		}
		first := e.observed[line]
		for _, r := range le.facts {
			if r >= beforeID {
				break
			}
			// r is ignored only for a line read by an observed tool before it,
			// with no other tool's input holding the line before that read.
			if first == 0 || first >= r || (le.other != 0 && le.other < first) {
				return true
			}
		}
	}
	return false
}

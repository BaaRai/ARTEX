package llmbench

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// LoadSamplesFromJSONLFile reads newline-delimited JSON Sample records from path.
func LoadSamplesFromJSONLFile(path string) ([]Sample, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open jsonl %s: %w", path, err)
	}
	defer f.Close()
	return LoadSamplesFromJSONL(f)
}

// LoadSamplesFromJSONL reads newline-delimited JSON Sample records from r.
// Blank lines and lines starting with '#' are skipped.
func LoadSamplesFromJSONL(r io.Reader) ([]Sample, error) {
	var out []Sample
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var s Sample
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			return nil, fmt.Errorf("jsonl line %d: %w", lineNum, err)
		}
		if s.Status == "" {
			if strings.TrimSpace(s.ErrorText) != "" {
				s.Status = "error"
			} else {
				s.Status = "ok"
			}
		}
		out = append(out, s)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan jsonl: %w", err)
	}
	return out, nil
}

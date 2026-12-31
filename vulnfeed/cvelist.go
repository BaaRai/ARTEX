package vulnfeed

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"
)

// cvelistCommit is one entry from the GitHub commits list for CVEProject/
// cvelistV5. The list endpoint does not include the changed files, so each
// commit still needs a detail fetch; the watcher caps how many it does per run
// to stay inside the anonymous GitHub API quota.
type cvelistCommit struct {
	SHA    string `json:"sha"`
	Commit struct {
		Author struct {
			Date string `json:"date"`
		} `json:"author"`
		Message string `json:"message"`
	} `json:"commit"`
}

type cvelistCommitDetail struct {
	Files []struct {
		Filename string `json:"filename"`
		Status   string `json:"status"`
	} `json:"files"`
}

// CVEListCommit is a commit the watcher should process, with the CVE record
// paths it touched.
type CVEListCommit struct {
	SHA     string
	Date    time.Time
	Records []string // repository-relative paths, e.g. cves/2026/162xxx/CVE-2026-162558.json
}

// RecentCVEListCommits lists up to limit recent cvelistV5 commits, newest
// first, and returns the ones not yet processed. `cursor` is the SHA of the
// last commit a previous run handled; walking stops there so a restart resumes
// instead of refetching. An empty cursor means "everything in this page".
func (c *Client) RecentCVEListCommits(ctx context.Context, limit int, cursor string) ([]CVEListCommit, error) {
	if limit <= 0 {
		limit = 30
	}
	apiURL := c.cveListAPIURL() + "/commits?" + encodeURLValues("per_page", strconv.Itoa(limit))
	var commits []cvelistCommit
	if err := c.getJSON(ctx, apiURL, &commits); err != nil {
		return nil, err
	}

	out := make([]CVEListCommit, 0, len(commits))
	for _, commit := range commits {
		sha := strings.TrimSpace(commit.SHA)
		if sha == "" {
			continue
		}
		if cursor != "" && sha == cursor {
			// Oldest-first processing order means everything after this in
			// the list is already handled.
			break
		}
		detail := cvelistCommitDetail{}
		detailURL := fmt.Sprintf("%s/commits/%s", c.cveListAPIURL(), sha)
		if err := c.getJSON(ctx, detailURL, &detail); err != nil {
			// One unreadable commit must not stall the feed; the cursor is not
			// advanced past it, so the next run retries.
			continue
		}
		var records []string
		for _, file := range detail.Files {
			if file.Status != "added" && file.Status != "modified" {
				continue
			}
			if !strings.HasPrefix(file.Filename, "cves/") || !strings.HasSuffix(file.Filename, ".json") {
				continue
			}
			records = append(records, file.Filename)
		}
		if len(records) == 0 {
			continue
		}
		out = append(out, CVEListCommit{
			SHA:     sha,
			Date:    parseTimestamp(commit.Commit.Author.Date),
			Records: records,
		})
	}
	return out, nil
}

// cveRecord is a CVE JSON 5.x record as stored in cvelistV5. Verified shape:
// cveMetadata carries the id and publication date, containers.cna carries
// affected (vendor, product, cpes), descriptions and metrics. Some records
// carry containers.adp instead; those are read as a fallback.
type cveRecord struct {
	CveMetadata struct {
		CveID         string `json:"cveId"`
		DatePublished string `json:"datePublished"`
		State         string `json:"state"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA   cnaPayload      `json:"cna"`
		ADP   []cnaPayload    `json:"adp"`
		Other json.RawMessage `json:"-"`
	} `json:"containers"`
}

type cnaPayload struct {
	Affected []struct {
		Vendor  string   `json:"vendor"`
		Product string   `json:"product"`
		CPEs    []string `json:"cpes"`
	} `json:"affected"`
	Descriptions []struct {
		Value string `json:"value"`
		Lang  string `json:"lang"`
	} `json:"descriptions"`
	// Metrics entries are keyed by CVSS version and also carry sibling keys
	// such as "format": "CVSS" and a "scenarios" list, so the values are kept
	// raw and only baseScore is read out of the ones that are objects.
	Metrics    []map[string]json.RawMessage `json:"metrics"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

// FetchCVEListRecord downloads one CVE record by its repository path at a
// pinned commit and converts it to an Advisory.
//
// A REJECTED record is skipped: it is a retraction, and storing it as a live
// advisory would put a dead CVE in front of a worker.
func (c *Client) FetchCVEListRecord(ctx context.Context, sha, repoPath string) (Advisory, bool, error) {
	rawURL := fmt.Sprintf("%s/%s/%s", c.cveListRawURL(), sha, repoPath)
	var record cveRecord
	if err := c.getJSON(ctx, rawURL, &record); err != nil {
		return Advisory{}, false, err
	}
	if strings.EqualFold(strings.TrimSpace(record.CveMetadata.State), "REJECTED") {
		return Advisory{}, false, nil
	}
	id := strings.ToUpper(strings.TrimSpace(record.CveMetadata.CveID))
	if id == "" {
		return Advisory{}, false, nil
	}

	payload := record.Containers.CNA
	if len(payload.Affected) == 0 && len(record.Containers.ADP) > 0 {
		payload = record.Containers.ADP[0]
	}

	var vendor, product string
	var cpes []string
	for _, affected := range payload.Affected {
		if vendor == "" {
			vendor = strings.TrimSpace(affected.Vendor)
		}
		if product == "" {
			product = strings.TrimSpace(affected.Product)
		}
		if len(cpes) == 0 {
			cpes = cleanList(affected.CPEs)
		}
		if vendor != "" && product != "" && len(cpes) > 0 {
			break
		}
	}

	var summary string
	for _, description := range payload.Descriptions {
		if strings.EqualFold(strings.TrimSpace(description.Lang), "en") || summary == "" {
			summary = description.Value
			if strings.EqualFold(strings.TrimSpace(description.Lang), "en") {
				break
			}
		}
	}

	advisory := Advisory{
		CVEID:     id,
		Source:    SourceCVEList,
		Published: parseTimestamp(record.CveMetadata.DatePublished),
		Vendor:    vendor,
		Product:   product,
		Summary:   capSummary(strings.TrimSpace(summary)),
		CPEs:      cpes,
		Raw:       mustRaw(record),
	}
	// A record may carry several metric versions; the highest base score is
	// the one a reviewer would quote, so take the maximum rather than the first.
	// Sibling keys such as "format" and "scenarios" are not score objects and
	// are skipped rather than failing the whole record.
	for _, metric := range payload.Metrics {
		for _, raw := range metric {
			var scored struct {
				BaseScore float64 `json:"baseScore"`
			}
			if err := json.Unmarshal(raw, &scored); err != nil {
				continue
			}
			if scored.BaseScore > advisory.CVSS {
				advisory.CVSS = scored.BaseScore
				advisory.HasCVSS = true
			}
		}
	}
	return advisory, true, nil
}

// CVEListPath validates that a repository path is the CVE record shape
// cvelistV5 uses, so a commit cannot make the watcher fetch an arbitrary file
// from the repository.
func CVEListPath(repoPath string) bool {
	clean := path.Clean("/" + repoPath)[1:]
	if !strings.HasPrefix(clean, "cves/") || !strings.HasSuffix(clean, ".json") {
		return false
	}
	parts := strings.Split(clean, "/")
	return len(parts) == 4
}

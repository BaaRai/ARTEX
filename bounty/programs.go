// Package bounty provides read-only adapters for bounty program directories.
// The platform responses are untrusted input and never grant testing authority.
package bounty

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	MaxProgramsPerProvider = 25
	maxResponseBytes       = 4 << 20
)

type RewardStatus string

const (
	RewardAmountPublished RewardStatus = "published"
	RewardAmountUnknown   RewardStatus = "unknown"
)

type Program struct {
	Provider       string        `json:"provider"`
	ID             string        `json:"id"`
	Name           string        `json:"name"`
	URL            string        `json:"url"`
	State          string        `json:"state"`
	Currency       string        `json:"currency,omitempty"`
	RewardCurrency string        `json:"reward_currency,omitempty"`
	RewardStatus   RewardStatus  `json:"reward_status"`
	OffersBounties bool          `json:"offers_bounties,omitempty"`
	MinRewardCents int64         `json:"min_reward_cents,omitempty"`
	MaxRewardCents int64         `json:"max_reward_cents,omitempty"`
	Policy         string        `json:"policy,omitempty"`
	ScopeUpdatedAt string        `json:"scope_updated_at,omitempty"`
	Scope          []ScopeTarget `json:"scope,omitempty"`
	Exclusions     []ScopeTarget `json:"exclusions,omitempty"`
}

type ScopeTarget struct {
	Kind           string `json:"kind"`
	Value          string `json:"value"`
	Description    string `json:"description,omitempty"`
	RewardMin      int64  `json:"reward_min_cents,omitempty"`
	RewardMax      int64  `json:"reward_max_cents,omitempty"`
	RewardEligible bool   `json:"reward_eligible"`
}

type Credentials struct {
	HackerOneUsername string
	HackerOneToken    string
	BugcrowdUsername  string
	BugcrowdToken     string
}

type Result struct {
	Programs []Program         `json:"programs"`
	Errors   map[string]string `json:"errors,omitempty"`
	Fetched  time.Time         `json:"fetched_at"`
}

type Client struct {
	HTTP *http.Client
}

func NewClient() *Client {
	return &Client{HTTP: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *Client) Discover(ctx context.Context, creds Credentials) Result {
	if c == nil || c.HTTP == nil {
		c = NewClient()
	}
	out := Result{Programs: []Program{}, Errors: map[string]string{}, Fetched: time.Now().UTC()}
	if creds.HackerOneUsername != "" && creds.HackerOneToken != "" {
		rows, err := c.hackerOne(ctx, creds.HackerOneUsername, creds.HackerOneToken)
		if err != nil {
			out.Errors["hackerone"] = safeError(err)
		} else {
			out.Programs = append(out.Programs, rows...)
		}
	}
	if creds.BugcrowdUsername != "" && creds.BugcrowdToken != "" {
		rows, err := c.bugcrowd(ctx, creds.BugcrowdUsername, creds.BugcrowdToken)
		if err != nil {
			out.Errors["bugcrowd"] = safeError(err)
		} else {
			out.Programs = append(out.Programs, rows...)
		}
	}
	if len(out.Errors) == 0 {
		out.Errors = nil
	}
	sortPrograms(out.Programs)
	return out
}

func safeError(err error) string {
	// Do not return provider response bodies, which may contain account metadata.
	return err.Error()
}

func (c *Client) request(ctx context.Context, endpoint string, auth func(*http.Request)) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build provider request")
	}
	req.Header.Set("Accept", "application/json")
	if auth != nil {
		auth(req)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("provider request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("provider returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return nil, fmt.Errorf("provider response unavailable or too large")
	}
	return body, nil
}

type hackerOneProgramList struct {
	Data []hackerOneProgram `json:"data"`
}
type hackerOneProgram struct {
	ID         string `json:"id"`
	Attributes struct {
		Handle          string `json:"handle"`
		Name            string `json:"name"`
		Currency        string `json:"currency"`
		Policy          string `json:"policy"`
		SubmissionState string `json:"submission_state"`
		State           string `json:"state"`
		OffersBounties  bool   `json:"offers_bounties"`
		OpenScope       bool   `json:"open_scope"`
	} `json:"attributes"`
}

func (c *Client) hackerOne(ctx context.Context, username, token string) ([]Program, error) {
	var out []Program
	for page := 1; page <= 4 && len(out) < MaxProgramsPerProvider; page++ {
		endpoint := fmt.Sprintf("https://api.hackerone.com/v1/hackers/programs?page[number]=%d&page[size]=25", page)
		body, err := c.request(ctx, endpoint, func(r *http.Request) { r.SetBasicAuth(username, token) })
		if err != nil {
			return nil, err
		}
		var payload hackerOneProgramList
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, fmt.Errorf("invalid HackerOne response")
		}
		out = append(out, normalizeHackerOnePrograms(payload)...)
		if len(payload.Data) < 25 {
			break
		}
	}
	return out, nil
}

func normalizeHackerOnePrograms(payload hackerOneProgramList) []Program {
	out := make([]Program, 0, len(payload.Data))
	for _, item := range payload.Data {
		a := item.Attributes
		handle := strings.TrimSpace(a.Handle)
		if handle == "" || !a.OffersBounties || !strings.EqualFold(a.SubmissionState, "open") || !strings.EqualFold(a.State, "public_mode") {
			continue
		}
		currency := strings.ToUpper(strings.TrimSpace(a.Currency))
		if currency == "" {
			currency = "USD"
		}
		name := strings.TrimSpace(a.Name)
		if name == "" {
			name = handle
		}
		out = append(out, Program{Provider: "hackerone", ID: handle, Name: name, URL: "https://hackerone.com/" + url.PathEscape(handle), State: a.SubmissionState, Currency: currency, RewardCurrency: currency, RewardStatus: RewardAmountUnknown, OffersBounties: a.OffersBounties, Policy: strings.TrimSpace(a.Policy)})
	}
	return out
}

func (c *Client) HackerOneDetails(ctx context.Context, handle, username, token string) (Program, error) {
	if strings.TrimSpace(handle) == "" || strings.ContainsAny(handle, "/\\?#") {
		return Program{}, fmt.Errorf("invalid HackerOne program handle")
	}
	if c == nil || c.HTTP == nil {
		c = NewClient()
	}
	request := func(endpoint string) ([]byte, error) {
		return c.request(ctx, endpoint, func(r *http.Request) { r.SetBasicAuth(username, token) })
	}
	body, err := request("https://api.hackerone.com/v1/hackers/programs/" + url.PathEscape(handle))
	if err != nil {
		return Program{}, err
	}
	var detail struct {
		Data hackerOneProgram `json:"data"`
	}
	if json.Unmarshal(body, &detail) != nil {
		return Program{}, fmt.Errorf("invalid HackerOne program response")
	}
	programs := normalizeHackerOnePrograms(hackerOneProgramList{Data: []hackerOneProgram{detail.Data}})
	if len(programs) != 1 {
		return Program{}, fmt.Errorf("program is no longer an open public cash bounty")
	}
	out := programs[0]
	scopeBody, err := request("https://api.hackerone.com/v1/hackers/programs/" + url.PathEscape(handle) + "/structured_scopes?page[number]=1&page[size]=100")
	if err != nil {
		return Program{}, err
	}
	var scopes struct {
		Data []struct {
			Attributes struct {
				AssetType             string `json:"asset_type"`
				AssetIdentifier       string `json:"asset_identifier"`
				EligibleForBounty     bool   `json:"eligible_for_bounty"`
				EligibleForSubmission bool   `json:"eligible_for_submission"`
				Instruction           string `json:"instruction"`
				UpdatedAt             string `json:"updated_at"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if json.Unmarshal(scopeBody, &scopes) != nil {
		return Program{}, fmt.Errorf("invalid HackerOne scope response")
	}
	for _, item := range scopes.Data {
		a := item.Attributes
		target := ScopeTarget{Kind: a.AssetType, Value: a.AssetIdentifier, Description: strings.TrimSpace(a.Instruction), RewardEligible: a.EligibleForBounty && a.EligibleForSubmission}
		if a.EligibleForBounty && a.EligibleForSubmission {
			out.Scope = append(out.Scope, target)
		} else {
			out.Exclusions = append(out.Exclusions, target)
		}
		if a.UpdatedAt > out.ScopeUpdatedAt {
			out.ScopeUpdatedAt = a.UpdatedAt
		}
	}
	return out, nil
}

type bugcrowdList struct {
	Data       []bugcrowdEngagement `json:"data"`
	Pagination bugcrowdPagination   `json:"pagination"`
}
type bugcrowdPagination struct {
	Offset     int  `json:"offset"`
	Limit      int  `json:"limit"`
	TotalCount int  `json:"total_count"`
	HasMore    bool `json:"has_more"`
}
type bugcrowdEngagement struct {
	ID         string                       `json:"id"`
	Type       string                       `json:"type"`
	Attributes bugcrowdEngagementAttributes `json:"attributes"`
	Links      struct {
		Self  string `json:"self"`
		Scope string `json:"scope"`
	} `json:"links"`
}
type bugcrowdEngagementAttributes struct {
	Name           string `json:"name"`
	State          string `json:"state"`
	EngagementType string `json:"engagement_type"`
	Code           string `json:"code"`
}
type bugcrowdScope struct {
	EngagementID  string              `json:"engagement_id"`
	LastUpdatedAt string              `json:"last_updated_at"`
	InScope       []bugcrowdTarget    `json:"in_scope"`
	OutOfScope    []bugcrowdExclusion `json:"out_of_scope"`
}
type bugcrowdTarget struct {
	Type        string `json:"type"`
	Value       string `json:"value"`
	Description string `json:"description"`
	RewardRange map[string]struct {
		MinCents int64 `json:"min_cents"`
		MaxCents int64 `json:"max_cents"`
	} `json:"reward_range"`
}
type bugcrowdExclusion struct {
	Type   string `json:"type"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

func (c *Client) bugcrowd(ctx context.Context, username, token string) ([]Program, error) {
	var out []Program
	for pages := 0; pages < 1 && len(out) < MaxProgramsPerProvider; pages++ {
		endpoint := "https://hacker-api.bugcrowd.com/v1/engagements?limit=100&offset=0"
		body, err := c.request(ctx, endpoint, func(r *http.Request) { r.Header.Set("Authorization", "Token "+username+":"+token) })
		if err != nil {
			return nil, err
		}
		var payload bugcrowdList
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, fmt.Errorf("invalid Bugcrowd response")
		}
		for _, engagement := range payload.Data {
			if len(out) >= MaxProgramsPerProvider {
				break
			}
			if !eligibleBugcrowdEngagement(engagement) {
				continue
			}
			scopeURL := "https://hacker-api.bugcrowd.com/v1/engagements/" + url.PathEscape(engagement.ID) + "/scope"
			scopeBody, err := c.request(ctx, scopeURL, func(r *http.Request) { r.Header.Set("Authorization", "Token "+username+":"+token) })
			if err != nil {
				continue
			}
			var scope bugcrowdScope
			if json.Unmarshal(scopeBody, &scope) != nil {
				continue
			}
			if program, ok := normalizeBugcrowdEngagement(engagement, scope); ok {
				out = append(out, program)
			}
		}
	}
	return out, nil
}

func (c *Client) BugcrowdDetails(ctx context.Context, id, username, token string) (Program, error) {
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, "/\\?#") {
		return Program{}, fmt.Errorf("invalid Bugcrowd engagement id")
	}
	if c == nil || c.HTTP == nil {
		c = NewClient()
	}
	auth := func(r *http.Request) { r.Header.Set("Authorization", "Token "+username+":"+token) }
	endpoint := "https://hacker-api.bugcrowd.com/v1/engagements/" + url.PathEscape(id)
	body, err := c.request(ctx, endpoint, auth)
	if err != nil {
		return Program{}, err
	}
	var engagement struct {
		Data bugcrowdEngagement `json:"data"`
	}
	if json.Unmarshal(body, &engagement) != nil || engagement.Data.ID != id {
		return Program{}, fmt.Errorf("invalid Bugcrowd engagement response")
	}
	scopeBody, err := c.request(ctx, endpoint+"/scope", auth)
	if err != nil {
		return Program{}, err
	}
	var scope bugcrowdScope
	if json.Unmarshal(scopeBody, &scope) != nil {
		return Program{}, fmt.Errorf("invalid Bugcrowd scope response")
	}
	program, ok := normalizeBugcrowdEngagement(engagement.Data, scope)
	if !ok {
		return Program{}, fmt.Errorf("engagement is paused, closed, or has no published cash reward")
	}
	return program, nil
}

func eligibleBugcrowdEngagement(e bugcrowdEngagement) bool {
	return strings.TrimSpace(e.ID) != "" && strings.EqualFold(e.Attributes.EngagementType, "bug_bounty") && strings.EqualFold(e.Attributes.State, "in_progress")
}

func normalizeBugcrowdEngagement(e bugcrowdEngagement, scope bugcrowdScope) (Program, bool) {
	if !eligibleBugcrowdEngagement(e) {
		return Program{}, false
	}
	out := Program{Provider: "bugcrowd", ID: e.ID, Name: strings.TrimSpace(e.Attributes.Name), URL: "https://bugcrowd.com/engagements/" + url.PathEscape(e.ID), State: e.Attributes.State, RewardCurrency: "USD", RewardStatus: RewardAmountUnknown, ScopeUpdatedAt: scope.LastUpdatedAt}
	if out.Name == "" {
		out.Name = e.Attributes.Code
	}
	hasReward := false
	for _, target := range scope.InScope {
		st := ScopeTarget{Kind: target.Type, Value: target.Value, Description: target.Description}
		for _, reward := range target.RewardRange {
			if reward.MinCents > 0 || reward.MaxCents > 0 {
				st.RewardEligible = true
				hasReward = true
				if out.MinRewardCents == 0 || reward.MinCents > 0 && reward.MinCents < out.MinRewardCents {
					out.MinRewardCents = reward.MinCents
				}
				if reward.MaxCents > out.MaxRewardCents {
					out.MaxRewardCents = reward.MaxCents
				}
				if reward.MinCents < st.RewardMin || st.RewardMin == 0 {
					st.RewardMin = reward.MinCents
				}
				if reward.MaxCents > st.RewardMax {
					st.RewardMax = reward.MaxCents
				}
			}
		}
		out.Scope = append(out.Scope, st)
	}
	for _, exclusion := range scope.OutOfScope {
		out.Exclusions = append(out.Exclusions, ScopeTarget{Kind: exclusion.Type, Value: exclusion.Value, Description: exclusion.Reason})
	}
	if !hasReward {
		return Program{}, false
	}
	out.RewardStatus = RewardAmountPublished
	return out, true
}

func sortPrograms(items []Program) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].RewardStatus != items[j].RewardStatus {
			return items[i].RewardStatus == RewardAmountPublished
		}
		if items[i].MinRewardCents != items[j].MinRewardCents {
			return items[i].MinRewardCents > items[j].MinRewardCents
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})
}

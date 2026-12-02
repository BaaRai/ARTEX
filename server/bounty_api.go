package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/bounty"
	"github.com/Autumn-27/artex/db"
)

const (
	settingBountyH1User  = "bounty_hackerone_username"
	settingBountyH1Token = "bounty_hackerone_token"
	settingBountyBCUser  = "bounty_bugcrowd_username"
	settingBountyBCToken = "bounty_bugcrowd_token"
)

func (s *Server) readBountyCredentials() (bounty.Credentials, error) {
	read := func(key string) (string, error) {
		value, _, err := s.m.pg.GetSetting(key)
		return value, err
	}
	h1User, err := read(settingBountyH1User)
	if err != nil {
		return bounty.Credentials{}, err
	}
	h1Token, err := read(settingBountyH1Token)
	if err != nil {
		return bounty.Credentials{}, err
	}
	bcUser, err := read(settingBountyBCUser)
	if err != nil {
		return bounty.Credentials{}, err
	}
	bcToken, err := read(settingBountyBCToken)
	if err != nil {
		return bounty.Credentials{}, err
	}
	return bounty.Credentials{HackerOneUsername: h1User, HackerOneToken: h1Token, BugcrowdUsername: bcUser, BugcrowdToken: bcToken}, nil
}

func (s *Server) bountyCredentials(w http.ResponseWriter, r *http.Request) {
	creds, err := s.readBountyCredentials()
	if err != nil {
		writeErr(w, 500, "could not read bounty integration settings")
		return
	}
	writeJSON(w, 200, map[string]bool{
		"hackerone_configured": creds.HackerOneUsername != "" && creds.HackerOneToken != "",
		"bugcrowd_configured":  creds.BugcrowdUsername != "" && creds.BugcrowdToken != "",
	})
}

func (s *Server) updateBountyCredentials(w http.ResponseWriter, r *http.Request) {
	var req struct {
		HackerOneUsername *string `json:"hackerone_username"`
		HackerOneToken    *string `json:"hackerone_token"`
		BugcrowdUsername  *string `json:"bugcrowd_username"`
		BugcrowdToken     *string `json:"bugcrowd_token"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeErr(w, 400, "invalid credentials payload")
		return
	}
	fields := []struct {
		key   string
		value *string
	}{
		{settingBountyH1User, req.HackerOneUsername}, {settingBountyH1Token, req.HackerOneToken},
		{settingBountyBCUser, req.BugcrowdUsername}, {settingBountyBCToken, req.BugcrowdToken},
	}
	for _, field := range fields {
		if field.value == nil {
			continue
		}
		value := strings.TrimSpace(*field.value)
		if len(value) > 2048 {
			writeErr(w, 400, "credential value is too long")
			return
		}
		if err := s.m.pg.SetSetting(field.key, value); err != nil {
			writeErr(w, 500, "could not save bounty credentials")
			return
		}
	}
	s.bountyCredentials(w, r)
}

func (s *Server) discoverBountyPrograms(w http.ResponseWriter, r *http.Request) {
	creds, err := s.readBountyCredentials()
	if err != nil {
		writeErr(w, 500, "could not read bounty integration settings")
		return
	}
	if creds.HackerOneUsername == "" && creds.BugcrowdUsername == "" {
		writeErr(w, 409, "configure at least one researcher API credential first")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	result := bounty.NewClient().Discover(ctx, creds)
	writeJSON(w, 200, result)
}

func (s *Server) getBountyProgram(w http.ResponseWriter, r *http.Request) {
	creds, err := s.readBountyCredentials()
	if err != nil {
		writeErr(w, 500, "could not read bounty integration settings")
		return
	}
	provider, id := r.PathValue("provider"), r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	client := bounty.NewClient()
	var program bounty.Program
	switch provider {
	case "hackerone":
		if creds.HackerOneUsername == "" || creds.HackerOneToken == "" {
			writeErr(w, 409, "HackerOne researcher credentials are not configured")
			return
		}
		program, err = client.HackerOneDetails(ctx, id, creds.HackerOneUsername, creds.HackerOneToken)
	case "bugcrowd":
		if creds.BugcrowdUsername == "" || creds.BugcrowdToken == "" {
			writeErr(w, 409, "Bugcrowd researcher credentials are not configured")
			return
		}
		program, err = client.BugcrowdDetails(ctx, id, creds.BugcrowdUsername, creds.BugcrowdToken)
	default:
		writeErr(w, 400, "unsupported bounty program provider")
		return
	}
	if err != nil {
		writeErr(w, 502, "could not refresh the program and its latest scope; refresh and review it before starting work")
		return
	}
	hash, err := bountyScopeHash(program)
	if err != nil {
		writeErr(w, 500, "could not prepare program review snapshot")
		return
	}
	writeJSON(w, 200, map[string]any{"program": program, "scope_hash": hash})
}

func bountyScopeHash(program bounty.Program) (string, error) {
	data, err := json.Marshal(program)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func bountyScopeTargetIsRewardEligible(targets []bounty.ScopeTarget, value string) bool {
	for _, target := range targets {
		if target.Value == value && target.RewardEligible {
			return true
		}
	}
	return false
}

func bountyHost(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" || len(target) > 2048 {
		return "", fmt.Errorf("invalid selected program target")
	}
	wildcard := strings.HasPrefix(target, "*.")
	if wildcard {
		return "", fmt.Errorf("wildcard scope must be split into individually approved hosts before starting research")
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Hostname() == "" {
		parsed, err = url.Parse("https://" + target)
	}
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Port() != "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "", fmt.Errorf("selected scope target is not a supported web host")
	}
	if (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("URL path, query, and fragment scopes are not supported yet; select a host-only target")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if !bounty.IsPublicHostname(host) || strings.ContainsAny(host, "*@") {
		return "", fmt.Errorf("only public domain or URL targets are supported")
	}
	return host, nil
}

func (s *Server) startBountyTask(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ScopeHash      string `json:"scope_hash"`
		Target         string `json:"target"`
		PolicyReviewed bool   `json:"policy_reviewed"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeErr(w, 400, "invalid bounty task payload")
		return
	}
	if !req.PolicyReviewed {
		writeErr(w, 400, "review and confirm the current program rules and scope before starting")
		return
	}
	provider, id := r.PathValue("provider"), r.PathValue("id")
	creds, err := s.readBountyCredentials()
	if err != nil {
		writeErr(w, 500, "could not read bounty integration settings")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	client := bounty.NewClient()
	var program bounty.Program
	switch provider {
	case "hackerone":
		if creds.HackerOneUsername == "" || creds.HackerOneToken == "" {
			writeErr(w, 409, "HackerOne researcher credentials are not configured")
			return
		}
		program, err = client.HackerOneDetails(ctx, id, creds.HackerOneUsername, creds.HackerOneToken)
	case "bugcrowd":
		if creds.BugcrowdUsername == "" || creds.BugcrowdToken == "" {
			writeErr(w, 409, "Bugcrowd researcher credentials are not configured")
			return
		}
		program, err = client.BugcrowdDetails(ctx, id, creds.BugcrowdUsername, creds.BugcrowdToken)
	default:
		writeErr(w, 400, "unsupported bounty program provider")
		return
	}
	if err != nil {
		writeErr(w, 502, "could not refresh program rules and scope; refresh the program and try again")
		return
	}
	currentHash, err := bountyScopeHash(program)
	if err != nil {
		writeErr(w, 500, "could not prepare program review snapshot")
		return
	}
	if req.ScopeHash == "" || req.ScopeHash != currentHash {
		writeErr(w, 409, "program scope or rules changed; refresh and review the current version before starting")
		return
	}
	if !bountyScopeTargetIsRewardEligible(program.Scope, req.Target) {
		writeErr(w, 400, "selected target is not eligible for a published monetary bounty reward")
		return
	}
	host, err := bountyHost(req.Target)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if s.m.Assets() == nil {
		writeErr(w, 503, "task asset scope is unavailable")
		return
	}
	name := fmt.Sprintf("[Bounty] %s — %s", program.Name, req.Target)
	goal := fmt.Sprintf("Research this explicitly approved monetary bug-bounty program: %s (%s). The operator reviewed and approved the current program policy and scope snapshot %s. Test only the exact in-scope target %q on host %q. Respect the linked program rules. Keep traffic read-only and low-rate (maximum 1 request/second and 300 total requests); do not brute-force credentials, access third-party data, cause denial of service, persist changes, create accounts or submit a report. Stop immediately if policy or scope is ambiguous, a request is blocked/rate-limited, or the target redirects outside the approved host. Capture minimal evidence and prepare a draft summary for operator review; never submit anything to HackerOne or Bugcrowd.", program.Name, program.URL, currentHash, req.Target, host)
	on := true
	snapshot, err := json.Marshal(program)
	if err != nil {
		writeErr(w, 500, "could not record bounty scope snapshot")
		return
	}
	var task *Task
	s.concMu.Lock()
	createErr := error(nil)
	allowHost := db.TaskInterceptRuleInput{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: host, Note: "operator-approved bounty host; blocks other discovered domains"}
	task, createErr = s.m.CreateTaskWithOptions(name, goal, db.TaskCreateOptions{Name: name, TimeoutSeconds: 1800, TargetGate: &on, CoverageEnabled: &on, InterceptRules: []db.TaskInterceptRuleInput{allowHost}})
	if createErr == nil {
		var taskID int64
		taskID, createErr = strconv.ParseInt(task.ID, 10, 64)
		if createErr == nil {
			_, createErr = s.m.Assets().AddAgentScope(taskID, "subdomain", host, "approved bounty asset: "+req.Target, "manual")
		}
		if createErr == nil {
			_, createErr = task.Store.AddConstraint("deny", "Do not access any host or asset except the exact operator-approved bounty target "+req.Target+" (host "+host+"). Do not follow redirects outside this host. Do not perform brute force, denial of service, destructive actions, persistence, or data collection from other users. Stop on rate limits or unexpected impact.", "human")
		}
		if createErr == nil {
			createErr = s.m.PG().SaveBountyTask(ctx, db.BountyTask{TaskID: taskID, Provider: provider, ProgramID: program.ID, ProgramName: program.Name, ProgramURL: program.URL, ApprovedHost: host, RewardCurrency: program.RewardCurrency, RewardMinCents: program.MinRewardCents, RewardMaxCents: program.MaxRewardCents, ScopeHash: currentHash, ScopeSnapshot: snapshot, PolicySnapshot: program.Policy})
		}
	}
	s.concMu.Unlock()
	if createErr != nil {
		if task != nil {
			if _, cleanupErr := s.m.DeleteTask(task.ID, DeleteTaskOptions{}); cleanupErr != nil {
				log.Printf("[bounty] cleanup failed for unstarted task %s: %v", task.ID, cleanupErr)
			}
			s.engine.StopTask(task.ID)
		}
		writeErr(w, 500, "could not create or secure the approved bounty task")
		return
	}
	s.launchTask(task, name+" "+goal, false)
	writeJSON(w, 201, taskDTO(task, s.resolvedTaskStatus(task)))
}

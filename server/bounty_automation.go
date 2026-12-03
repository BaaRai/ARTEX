package server

import (
	"context"
	"encoding/json"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/bounty"
	"github.com/Autumn-27/artex/db"
)

const bountyAutomationLimit = 3

const (
	bountyAutomationLastSyncKey  = "bounty_automation_last_sync"
	bountyAutomationSyncErrorKey = "bounty_automation_sync_error"
)

func (s *Server) wakeBountyAutomation() {
	select {
	case s.bountyWake <- struct{}{}:
	default:
	}
}

func (s *Server) runBountyAutomation(ctx context.Context) {
	if s.m == nil || s.m.PG() == nil {
		return
	}
	if err := s.m.PG().RecoverBountyAutomationQueue(ctx); err != nil {
		log.Printf("[bounty-auto] startup queue recovery failed: %v", err)
	}
	promoteTicker := time.NewTicker(5 * time.Second)
	syncTicker := time.NewTicker(15 * time.Minute)
	defer promoteTicker.Stop()
	defer syncTicker.Stop()
	s.wakeBountyAutomation()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.bountyWake:
			s.processBountyAutomation(ctx)
		case <-syncTicker.C:
			s.processBountyAutomation(ctx)
		case <-promoteTicker.C:
			s.promoteBountyAutomation(ctx)
		}
	}
}

func (s *Server) processBountyAutomation(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	creds, err := s.readBountyCredentials()
	if err != nil {
		_ = s.m.PG().SetSchedState(bountyAutomationSyncErrorKey, "could not read saved researcher credentials")
		return
	}
	if !hasBountyCredentials(creds) {
		_ = s.m.PG().SetSchedState(bountyAutomationSyncErrorKey, "complete researcher credentials are not configured")
		return
	}
	discovered := bounty.NewClient().Discover(ctx, creds)
	syncErrors := make([]string, 0, len(discovered.Errors))
	for provider := range discovered.Errors {
		syncErrors = append(syncErrors, provider+" discovery failed")
	}
	sort.Strings(syncErrors)
	rows := make([]db.BountyAutomationCandidate, 0, len(discovered.Programs))
	for _, program := range discovered.Programs {
		rows = append(rows, db.BountyAutomationCandidate{Provider: program.Provider, ProgramID: program.ID, Name: program.Name, URL: program.URL})
	}
	if err := s.m.PG().UpsertBountyAutomationCandidates(ctx, rows); err != nil {
		log.Printf("[bounty-auto] discovery queue update failed: %v", err)
		_ = s.m.PG().SetSchedState(bountyAutomationSyncErrorKey, "discovery results could not be queued")
		return
	}
	_ = s.m.PG().SetSchedState(bountyAutomationLastSyncKey, time.Now().UTC().Format(time.RFC3339))
	_ = s.m.PG().SetSchedState(bountyAutomationSyncErrorKey, strings.Join(syncErrors, "; "))
	s.refreshBountyAutomationQueue(ctx, creds)
}

func hasBountyCredentials(creds bounty.Credentials) bool {
	return (creds.HackerOneUsername != "" && creds.HackerOneToken != "") || (creds.BugcrowdUsername != "" && creds.BugcrowdToken != "")
}

func (s *Server) refreshBountyAutomationQueue(ctx context.Context, creds bounty.Credentials) {
	candidates, err := s.m.PG().ListBountyAutomationCandidates(ctx, 250)
	if err != nil {
		log.Printf("[bounty-auto] queue read failed: %v", err)
		return
	}
	client := bounty.NewClient()
	enabled, limit := s.m.ConcurrencyLimit()
	if enabled && (s.runningTaskCount("") >= limit || s.hasReadyQueuedTask("")) {
		return
	}
	active, err := s.m.PG().BountyTaskSlotCount(ctx)
	if err != nil || active >= bountyAutomationLimit {
		return
	}
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			return
		}
		if candidate.Status == "running" || candidate.Status == "starting" {
			continue
		}
		program, err := refreshBountyProgram(ctx, client, candidate.Provider, candidate.ProgramID, creds)
		if err != nil {
			candidate.Status, candidate.Reason = "pending", "could not refresh program rules and scope; will retry"
			_ = s.m.PG().UpdateBountyAutomationCandidate(ctx, candidate)
			continue
		}
		updated, ready := evaluateBountyProgram(program)
		updated.Provider, updated.ProgramID = program.Provider, program.ID
		if (candidate.Status == "completed" || candidate.Status == "failed") && candidate.ScopeHash == updated.ScopeHash {
			continue
		}
		if err := s.m.PG().UpdateBountyAutomationCandidate(ctx, updated); err != nil {
			continue
		}
		_ = ready
	}
}

func (s *Server) promoteBountyAutomation(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	if err := s.m.PG().RecoverBountyAutomationQueue(ctx); err != nil {
		return
	}
	completed, err := s.m.PG().CompleteTerminalBountyAutomationTasks(ctx)
	if err != nil {
		return
	}
	if completed {
		s.wakeBountyAutomation()
		return
	}
	creds, err := s.readBountyCredentials()
	if err != nil {
		return
	}
	candidates, err := s.m.PG().ListBountyAutomationCandidates(ctx, 250)
	if err != nil {
		return
	}
	for _, candidate := range candidates {
		if candidate.Status != "ready" || ctx.Err() != nil {
			continue
		}
		if enabled, limit := s.m.ConcurrencyLimit(); enabled && (s.runningTaskCount("") >= limit || s.hasReadyQueuedTask("")) {
			return
		}
		active, err := s.m.PG().BountyTaskSlotCount(ctx)
		if err != nil || active >= bountyAutomationLimit {
			return
		}
		program, err := refreshBountyProgram(ctx, bounty.NewClient(), candidate.Provider, candidate.ProgramID, creds)
		if err != nil {
			continue
		}
		latest, ready := evaluateBountyProgram(program)
		latest.Provider, latest.ProgramID = candidate.Provider, candidate.ProgramID
		if err := s.m.PG().UpdateBountyAutomationCandidate(ctx, latest); err != nil || !ready {
			continue
		}
		s.tryStartBountyAutomation(ctx, latest, program)
	}
}

func refreshBountyProgram(ctx context.Context, client *bounty.Client, provider, id string, creds bounty.Credentials) (bounty.Program, error) {
	switch provider {
	case "hackerone":
		if creds.HackerOneUsername == "" || creds.HackerOneToken == "" {
			return bounty.Program{}, context.Canceled
		}
		return client.HackerOneDetails(ctx, id, creds.HackerOneUsername, creds.HackerOneToken)
	case "bugcrowd":
		if creds.BugcrowdUsername == "" || creds.BugcrowdToken == "" {
			return bounty.Program{}, context.Canceled
		}
		return client.BugcrowdDetails(ctx, id, creds.BugcrowdUsername, creds.BugcrowdToken)
	default:
		return bounty.Program{}, context.Canceled
	}
}

func evaluateBountyProgram(program bounty.Program) (db.BountyAutomationCandidate, bool) {
	row := db.BountyAutomationCandidate{Provider: program.Provider, ProgramID: program.ID, Name: program.Name, URL: program.URL, Status: "needs_review"}
	hash, err := bountyScopeHash(program)
	if err != nil {
		row.Reason = "could not fingerprint current program rules and scope"
		return row, false
	}
	row.ScopeHash = hash
	snapshot, err := json.Marshal(program)
	if err != nil || len(snapshot) > 256<<10 {
		row.Reason = "current program scope is unavailable or too large"
		return row, false
	}
	row.Details = snapshot
	hasCashReward := program.RewardStatus == bounty.RewardAmountPublished || (program.Provider == "hackerone" && program.OffersBounties)
	if !hasCashReward {
		row.Status, row.Reason = "skipped", "cash reward is not published"
		return row, false
	}
	allowed, reason := bounty.AutomationAllowed(program.Policy)
	if !allowed {
		row.Status, row.Reason = "needs_review", reason
		if strings.Contains(reason, "prohibits") {
			row.Status = "skipped"
		}
		return row, false
	}
	targets := append([]bounty.ScopeTarget(nil), program.Scope...)
	sort.SliceStable(targets, func(i, j int) bool { return targets[i].Value < targets[j].Value })
	for _, target := range targets {
		if !target.RewardEligible || !bountyScopeTargetIsRewardEligible(program.Scope, target.Value) {
			continue
		}
		if _, err := bountyHost(target.Value); err != nil {
			continue
		}
		row.Target = target.Value
		row.Status = "ready"
		row.Reason = "cash bounty, explicit automation permission, and exact public host verified"
		return row, true
	}
	row.Status, row.Reason = "needs_review", "no published-reward exact public host is supported; wildcard, IP, path, query, and port targets require review"
	return row, false
}

func (s *Server) tryStartBountyAutomation(ctx context.Context, candidate db.BountyAutomationCandidate, program bounty.Program) bool {
	// The caller just refreshed details outside locks. No provider I/O occurs
	// while either the process mutex or PostgreSQL reservation lock is held.
	latest, ready := evaluateBountyProgram(program)
	latest.Provider, latest.ProgramID = candidate.Provider, candidate.ProgramID
	if err := s.m.PG().UpdateBountyAutomationCandidate(ctx, latest); err != nil || !ready {
		return false
	}

	s.concMu.Lock()
	defer s.concMu.Unlock()
	var task *Task
	err := s.m.PG().WithBountyAutomationAdmissionLock(ctx, func() error {
		if enabled, limit := s.m.ConcurrencyLimit(); enabled && (s.runningTaskCount("") >= limit || s.hasReadyQueuedTask("")) {
			return nil
		}
		active, err := s.m.PG().BountyTaskSlotCount(ctx)
		if err != nil || active >= bountyAutomationLimit {
			return err
		}
		claimed, err := s.m.PG().ClaimBountyAutomationCandidate(ctx, candidate.Provider, candidate.ProgramID)
		if err != nil || !claimed {
			return err
		}
		task, err = s.createBountyResearchTask(ctx, program, latest.Target, true, false)
		if err != nil {
			_ = s.m.PG().SetBountyAutomationTask(ctx, candidate.Provider, candidate.ProgramID, "ready", "eligible program is waiting for an available task slot", nil)
			return nil
		}
		taskID, err := parseBountyAutomationTaskID(task.ID)
		if err != nil {
			return err
		}
		return s.m.PG().SetBountyAutomationTask(ctx, candidate.Provider, candidate.ProgramID, "running", "automated research task created; no report is submitted automatically", &taskID)
	})
	if err != nil {
		log.Printf("[bounty-auto] admission reservation failed: %v", err)
		return false
	}
	if task == nil {
		return false
	}
	go s.launchTask(task, task.Name+" "+task.Goal, false)
	return true
}

func parseBountyAutomationTaskID(taskID string) (int64, error) {
	return strconv.ParseInt(taskID, 10, 64)
}

package server

import (
	"context"
	"encoding/json"
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/bugbounty"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type bugBountyStoreAdapter struct {
	pg interface {
		ListBugBountyPrograms(int64) ([]bugbounty.Program, error)
		ListBugBountyRewards() ([]bugbounty.RewardTier, error)
		SaveBugBountyScopeAsset(*bugbounty.ScopeAsset) (int64, error)
		ListBugBountyScopeAssets(int64, string) ([]bugbounty.ScopeAsset, error)
		SaveBugBountyReport(*bugbounty.Report) (int64, error)
		ListBugBountyReports(int64, string) ([]bugbounty.Report, error)
		UpdateBugBountyReportTriage(int64, string, string, string) error
		AwardBugBountyReport(int64, string, float64) error
		SetBugBountyReportDisclosure(int64, string, string) error
	}
}

func (a bugBountyStoreAdapter) ListPrograms(taskID int64) ([]bugbounty.Program, error) {
	return a.pg.ListBugBountyPrograms(taskID)
}

func (a bugBountyStoreAdapter) ListRewards() ([]bugbounty.RewardTier, error) {
	return a.pg.ListBugBountyRewards()
}

func (a bugBountyStoreAdapter) SaveScopeAsset(asset *bugbounty.ScopeAsset) (int64, error) {
	return a.pg.SaveBugBountyScopeAsset(asset)
}

func (a bugBountyStoreAdapter) ListScopeAssets(taskID int64, programKey string) ([]bugbounty.ScopeAsset, error) {
	return a.pg.ListBugBountyScopeAssets(taskID, programKey)
}

func (a bugBountyStoreAdapter) SaveReport(report *bugbounty.Report) (int64, error) {
	return a.pg.SaveBugBountyReport(report)
}

func (a bugBountyStoreAdapter) ListReports(taskID int64, programKey string) ([]bugbounty.Report, error) {
	return a.pg.ListBugBountyReports(taskID, programKey)
}

func (a bugBountyStoreAdapter) UpdateReportTriage(taskID int64, reportKey, status, triageState string) error {
	return a.pg.UpdateBugBountyReportTriage(taskID, reportKey, status, triageState)
}

func (a bugBountyStoreAdapter) AwardReport(taskID int64, reportKey string, amount float64) error {
	return a.pg.AwardBugBountyReport(taskID, reportKey, amount)
}

func (a bugBountyStoreAdapter) SetDisclosure(taskID int64, reportKey, state string) error {
	return a.pg.SetBugBountyReportDisclosure(taskID, reportKey, state)
}

func (s *Server) initBUGBOUNTY() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	s.bugbounty = bugbounty.New(bugBountyStoreAdapter{pg: s.m.pg})
}

func (s *Server) bugbountyHostTools() []actool.CoreTool {
	if s.bugbounty == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, len(s.bugbounty.Tools()))
	for _, base := range s.bugbounty.Tools() {
		out = append(out, actool.Build(actool.Spec{
			Name: base.Name(), Description: base.Description(), Prompt: base.Prompt(),
			Schema: base.InputSchema(),
			ReadOnly: func(in json.RawMessage) bool {
				return base.IsReadOnly(in)
			},
			Concurrent: func(in json.RawMessage) bool {
				return base.IsConcurrencySafe(in)
			},
			Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
				return base.CheckPermissions(ctx, in, pc)
			},
			Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
				ri := agent.RunInfoFrom(ctx)
				return base.Call(bugbounty.WithTaskID(ctx, ri.TaskID), in, tc)
			},
		}))
	}
	return out
}

func (s *Server) seedBUGBOUNTYTools() {
	if s.bugbounty == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range bugbounty.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := s.m.pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[bugbounty] seed tool %s: %v", meta.Name, err)
		}
	}
}


package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vpatch"
	"github.com/Autumn-27/norma/llm"
)

type startVirtualPatchReq struct {
	HARCorpus    string `json:"har_corpus,omitempty"`
	InitialRules string `json:"rules_conf,omitempty"`
	MaxRounds    int    `json:"max_rounds,omitempty"`
}

func snapshotToExchange(b db.FindingTrafficBinding) vpatch.Exchange {
	hdrs := map[string][]string{}
	for _, line := range strings.Split(b.Snapshot.ReqHead, "\n") {
		line = strings.TrimRight(line, "\r")
		if k, v, ok := strings.Cut(line, ":"); ok {
			k = strings.TrimSpace(k)
			if k != "" && !strings.Contains(k, " ") {
				hdrs[k] = append(hdrs[k], strings.TrimSpace(v))
			}
		}
	}
	return vpatch.Exchange{
		ID:      b.Snapshot.SourceTrafficID,
		Method:  b.Snapshot.Method,
		URL:     b.Snapshot.URL,
		Headers: hdrs,
		Source:  b.Role,
	}
}

func (s *Server) listFindingVirtualPatches(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	runs, err := pg.ListVirtualPatchRunsForFinding(id, 20)
	if err != nil {
		log.Printf("[vpatch] list runs failed for finding %d: %v", id, err)
		writeErr(w, 500, "failed to load virtual patch runs")
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func (s *Server) startFindingVirtualPatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil || f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	var req startVirtualPatchReq
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, vpatch.MaxCorpusBytes+128<<10)).Decode(&req); err != nil && err.Error() != "EOF" {
			writeErr(w, 400, "bad json: "+err.Error())
			return
		}
	}
	ft, err := pg.GetFindingTraffic(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "failed to load finding traffic")
		return
	}
	var proofs, baseline []vpatch.Exchange
	var targetHost string
	if ft != nil {
		for _, b := range ft.Bindings {
			ex := snapshotToExchange(b)
			if targetHost == "" && ex.URL != "" {
				if u, perr := url.Parse(ex.URL); perr == nil {
					targetHost = u.Hostname()
				}
			}
			if b.Role == "baseline" {
				baseline = append(baseline, ex)
			} else {
				proofs = append(proofs, ex)
			}
		}
	}
	if len(proofs) == 0 {
		writeErr(w, 422, "finding has no bound HTTP proof traffic; bind verified traffic before generating a virtual patch")
		return
	}
	var opExchanges []vpatch.Exchange
	if strings.TrimSpace(req.HARCorpus) != "" {
		opExchanges, err = vpatch.ParseHARCorpus([]byte(req.HARCorpus), targetHost, vpatch.DefaultMaxCorpusEntries)
		if err != nil {
			writeErr(w, 400, "invalid har_corpus: "+err.Error())
			return
		}
	}
	corpus := vpatch.BuildCorpus(opExchanges, baseline)
	maxRounds := req.MaxRounds
	if maxRounds <= 0 {
		maxRounds = vpatch.DefaultMaxLoopRounds
	}
	if maxRounds > vpatch.HardMaxLoopRounds {
		maxRounds = vpatch.HardMaxLoopRounds
	}

	var findingTaskID int64
	if f.TaskID != nil {
		findingTaskID = *f.TaskID
	}
	if findingTaskID <= 0 {
		writeErr(w, 422, "virtual patching requires a task-scoped finding")
		return
	}
	var synth vpatch.Synthesizer
	if strings.TrimSpace(req.InitialRules) == "" {
		var prov llm.Provider
		if t, ok := s.m.Task(strconv.FormatInt(findingTaskID, 10)); ok && t.ActiveLLMProfileID != nil && *t.ActiveLLMProfileID > 0 {
			if p, _, found := s.providerForProfile(*t.ActiveLLMProfileID); found {
				prov = p
			}
		}
		if prov == nil {
			if p, _, found := s.globalProvider(); found {
				prov = p
			}
		}
		if prov == nil {
			writeErr(w, 503, "no active LLM provider available for virtual patch synthesis; supply rules_conf or configure an LLM profile")
			return
		}
		synth = &vpatch.LLMSynthesizer{Provider: prov}
	}

	run, err := pg.CreateVirtualPatchRun(db.VirtualPatchRun{
		TaskID:              findingTaskID,
		FindingID:           f.ID,
		Status:              "running",
		MaxRounds:           maxRounds,
		CorpusOperatorCount: corpus.OperatorCount,
		CorpusCapturedCount: corpus.CapturedCount,
		CorpusWarning:       corpus.Warning,
		TriggeredBy:         s.approver(r),
	})
	if err != nil {
		log.Printf("[vpatch] create run failed: %v", err)
		writeErr(w, 500, "failed to create virtual patch run")
		return
	}

	loopRes, loopErr := vpatch.RunConvergenceLoop(r.Context(), vpatch.LoopConfig{
		FindingID:    f.ID,
		Title:        f.Name,
		VulnClass:    f.VulnClass,
		Severity:     f.Severity,
		Summary:      f.Summary,
		Proofs:       proofs,
		Corpus:       corpus,
		InitialRules: req.InitialRules,
		MaxRounds:    maxRounds,
		Synthesizer:  synth,
		OnIteration: func(rec vpatch.IterationRecord) {
			it := db.VirtualPatchIteration{
				RunID:     run.ID,
				Round:     rec.Round,
				RulesConf: rec.RulesConf,
				Notes:     rec.Notes,
			}
			if rec.Shadow != nil {
				it.ShadowTested = rec.Shadow.Tested
				it.ShadowFalsePositives = rec.Shadow.FalsePositives
				it.ProofTested = rec.Shadow.ProofTested
				it.ProofBlocked = rec.Shadow.ProofBlocked
			}
			if rec.Retest != nil {
				it.RetestVerdict = rec.Retest.Verdict
				it.BypassCount = len(rec.Retest.Bypasses)
			}
			_, _ = pg.RecordVirtualPatchIteration(it)
		},
	})
	status := "failed"
	finalRules := ""
	errMsg := ""
	if loopRes != nil {
		status = loopRes.Status
		finalRules = loopRes.FinalRulesConf
		errMsg = loopRes.Error
	}
	if loopErr != nil && errMsg == "" {
		errMsg = loopErr.Error()
	}
	_ = pg.CompleteVirtualPatchRun(run.ID, status, finalRules, errMsg)
	saved, _ := pg.GetVirtualPatchRun(run.ID)
	if saved == nil {
		saved = run
		saved.Status = status
		saved.FinalRulesConf = finalRules
	}
	writeJSON(w, 200, saved)
}

func (s *Server) exportVirtualPatchConf(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	runID, err := strconv.ParseInt(r.PathValue("run_id"), 10, 64)
	if err != nil || runID <= 0 {
		writeErr(w, 400, "invalid virtual patch run_id")
		return
	}
	run, err := pg.GetVirtualPatchRun(runID)
	if err != nil {
		writeErr(w, 500, "failed to load virtual patch run")
		return
	}
	if run == nil {
		writeErr(w, 404, "virtual patch run not found")
		return
	}
	if run.Status != "verified" || strings.TrimSpace(run.FinalRulesConf) == "" {
		writeErr(w, http.StatusConflict, "virtual patch run is not verified; refusing to export unverified rules")
		return
	}
	header := fmt.Sprintf("# ARTEX Verified Virtual Patch (run=%d finding=%d rounds=%d corpus_operator=%d corpus_captured=%d)\n",
		run.ID, run.FindingID, run.Round, run.CorpusOperatorCount, run.CorpusCapturedCount)
	if run.CorpusWarning != "" {
		header += "# WARNING: " + strings.ReplaceAll(run.CorpusWarning, "\n", " ") + "\n"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="artex-vpatch-%d.conf"`, run.ID))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(header + "\n" + run.FinalRulesConf + "\n"))
}

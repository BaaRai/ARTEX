package server

import (
	"net/http"

	"github.com/Autumn-27/artex/server/perm"
)

// apiMux is the /api/ mux plus the permission recorded for each pattern.
// Routes are added with Server.handle. requirePerm applies the recorded
// permission and denies a pattern that has none, so a route added with a
// plain HandleFunc call answers 403 instead of being served.
type apiMux struct {
	*http.ServeMux
	perms map[string]perm.Perm
}

func newAPIMux() *apiMux {
	return &apiMux{ServeMux: http.NewServeMux(), perms: map[string]perm.Perm{}}
}

// handle registers h for pattern and records the permission it needs.
func (s *Server) handle(mux *apiMux, pattern string, p perm.Perm, h http.HandlerFunc) {
	if p == 0 {
		panic("server: route " + pattern + " registered without a permission")
	}
	mux.perms[pattern] = p
	mux.HandleFunc(pattern, h)
}

// requirePerm runs after requireAuth and applies the permission recorded for
// the pattern that would serve the request:
//   - no recorded permission: 403, so a route added with a plain HandleFunc
//     call is denied instead of served;
//   - perm.Authenticated: needs the principal requireAuth resolved. The
//     session is not checked a second time: a second store read could fail
//     after the first passed. requireAuth exempts paths by prefix
//     (/api/auth/...), and a wildcard pattern such as "GET /api/{kind}/items"
//     also matches /api/auth/items; such a request has no principal yet, so
//     it is resolved here, with the same 401 and 503 answers.
//
// Requests that match no pattern (404, 405) go to the mux unchanged.
func (s *Server) requirePerm(mux *apiMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			switch p := mux.perms[pattern]; p {
			case perm.Public:
			case perm.Authenticated:
				if _, ok := requestPrincipal(r); !ok {
					pr, err := s.authenticate(r)
					if err != nil {
						writeAuthError(w, err)
						return
					}
					r = withPrincipal(r, pr)
				}
			default:
				writeErr(w, 403, "Forbidden")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// --- Tabela de rotas (A10, onda 17): movida byte-exato de server/server.go;
// server.go fica com lifecycle e orquestração. Regra do repo: rotas de API só
// entram por Server.handle (routes_test.go). ---

// apiRoutes builds the /api/ mux with every API route and its permission.
func (s *Server) apiRoutes() *apiMux {
	mux := newAPIMux()
	s.registerSideRoutes(mux)
	s.registerSharedBrowserRoutes(mux)

	// Auth routes — exempt from JWT check (handled in requireAuth)
	s.handle(mux, "GET /api/auth/status", perm.Public, s.authStatus)
	s.handle(mux, "POST /api/auth/init", perm.Public, s.authInit)
	s.handle(mux, "POST /api/auth/login", perm.Public, s.authLogin)
	s.handle(mux, "POST /api/auth/change-password", perm.Public, s.authChangePassword)
	s.handle(mux, "POST /api/auth/logout", perm.Public, s.authLogout)
	s.handle(mux, "GET /api/me", perm.Authenticated, s.me)

	s.handle(mux, "GET /api/health", perm.Public, s.health)
	s.handle(mux, "GET /api/ready", perm.Public, s.ready)
	s.handle(mux, "GET /api/stats", perm.Authenticated, s.stats)
	s.handle(mux, "GET /api/metrics", perm.Authenticated, s.metrics) // A6/ADR-004: promtext mínimo, sem container Prometheus
	s.handle(mux, "GET /api/logs", perm.Authenticated, s.getLogs)
	s.handle(mux, "GET /api/logs/history", perm.Authenticated, s.getLogsHistory)
	s.handle(mux, "GET /api/logs/stream", perm.Authenticated, s.streamLogs)

	s.handle(mux, "GET /api/tasks", perm.Authenticated, s.listTasks)
	s.handle(mux, "POST /api/tasks", perm.Authenticated, s.createTask)
	s.handle(mux, "GET /api/skill-gaps", perm.Authenticated, s.skillGaps)
	s.handle(mux, "GET /api/task-categories", perm.Authenticated, s.pgListTaskCategories)
	s.handle(mux, "POST /api/task-categories", perm.Authenticated, s.pgCreateTaskCategory)
	s.handle(mux, "PATCH /api/task-categories/{id}", perm.Authenticated, s.pgRenameTaskCategory)
	s.handle(mux, "DELETE /api/task-categories/{id}", perm.Authenticated, s.pgDeleteTaskCategory)
	s.handle(mux, "POST /api/tasks/category/batch", perm.Authenticated, s.updateTasksCategoryBatch)
	s.handle(mux, "GET /api/task-templates", perm.Authenticated, s.pgListTaskTemplates)
	s.handle(mux, "POST /api/task-templates", perm.Authenticated, s.pgCreateTaskTemplate)
	s.handle(mux, "PATCH /api/task-templates/{id}", perm.Authenticated, s.pgUpdateTaskTemplate)
	s.handle(mux, "DELETE /api/task-templates/{id}", perm.Authenticated, s.pgDeleteTaskTemplate)
	s.handle(mux, "GET /api/tasks/{id}", perm.Authenticated, s.getTask)
	s.handle(mux, "GET /api/tasks/{id}/outcome", perm.Authenticated, s.taskOutcome)
	s.handle(mux, "GET /api/tasks/{id}/egress", perm.Authenticated, s.taskEgress)
	s.handle(mux, "GET /api/tasks/{id}/jepa", perm.Authenticated, s.taskJepa)
	s.handle(mux, "GET /api/jepa/status", perm.Authenticated, s.jepaStatus)
	s.handle(mux, "GET /api/tasks/{id}/lessons", perm.Authenticated, s.taskLessons)
	s.handle(mux, "GET /api/tasks/{id}/dreamer/candidates", perm.Authenticated, s.taskDreamerCandidates)
	s.handle(mux, "GET /api/tasks/{id}/dreamer/settings", perm.Authenticated, s.taskDreamerSettings)
	s.handle(mux, "PUT /api/tasks/{id}/dreamer/settings", perm.Authenticated, s.taskDreamerSettings)
	s.handle(mux, "POST /api/tasks/{id}/lessons/extract", perm.Authenticated, s.extractTaskLessons)
	s.handle(mux, "PATCH /api/tasks/{id}", perm.Authenticated, s.updateTaskMetadata)
	s.handle(mux, "PATCH /api/tasks/{id}/category", perm.Authenticated, s.updateTaskCategory)
	// rotas do fork preservadas na forma perm-aware do base:
	s.handle(mux, "GET /api/tasks/{id}/package", perm.Authenticated, s.taskPackage) // o "pacote do cliente" numa chamada (onda 14)
	s.handle(mux, "GET /api/tasks/{id}/assessment", perm.Authenticated, s.taskAssessmentGet)
	s.handle(mux, "PUT /api/tasks/{id}/assessment", perm.Authenticated, s.taskAssessmentPut)
	// task-level asset interception/allow rules
	s.handle(mux, "GET /api/tasks/{id}/intercept-rules", perm.Authenticated, s.taskInterceptListRules)
	s.handle(mux, "POST /api/tasks/{id}/intercept-rules", perm.Authenticated, s.taskInterceptCreateRule)
	s.handle(mux, "PUT /api/tasks/{id}/intercept-rules/{rid}", perm.Authenticated, s.taskInterceptUpdateRule)
	s.handle(mux, "DELETE /api/tasks/{id}/intercept-rules/{rid}", perm.Authenticated, s.taskInterceptDeleteRule)
	s.handle(mux, "POST /api/tasks/{id}/intercept-rules/{rid}/toggle", perm.Authenticated, s.taskInterceptToggleRule)
	s.handle(mux, "GET /api/tasks/{id}/target-pins", perm.Authenticated, s.taskListTargetPins)
	s.handle(mux, "POST /api/tasks/{id}/target-pins/{pid}/revoke", perm.Authenticated, s.taskRevokeTargetPin)
	s.handle(mux, "POST /api/tasks/control/batch", perm.Authenticated, s.controlTasksBatch)
	s.handle(mux, "GET /api/task-archives", perm.Authenticated, s.listTaskArchives)
	s.handle(mux, "GET /api/task-archives/{id}", perm.Authenticated, s.getTaskArchive)
	s.handle(mux, "GET /api/tasks/{id}/credentials", perm.Authenticated, s.listTaskCredentials)
	s.handle(mux, "POST /api/tasks/{id}/credentials", perm.Authenticated, s.addTaskCredential)
	s.handle(mux, "DELETE /api/tasks/{id}/credentials/{cid}", perm.Authenticated, s.deleteTaskCredential)
	s.handle(mux, "POST /api/tasks/{id}/archive", perm.Authenticated, s.queueTaskArchive)
	s.handle(mux, "POST /api/tasks/archive/batch", perm.Authenticated, s.queueTaskArchivesBatch)
	s.handle(mux, "POST /api/task-archives/{id}/restore", perm.Authenticated, s.queueTaskArchiveRestore)
	s.handle(mux, "POST /api/task-archives/restore/batch", perm.Authenticated, s.restoreTaskArchivesBatch)
	s.handle(mux, "DELETE /api/task-archives/{id}", perm.Authenticated, s.queueTaskArchiveDelete)
	s.handle(mux, "POST /api/task-archives/delete/batch", perm.Authenticated, s.deleteTaskArchivesBatch)
	s.handle(mux, "GET /api/tasks/{id}/coverage", perm.Authenticated, s.taskCoverage)
	s.handle(mux, "GET /api/tasks/{id}/coverage/frontier", perm.Authenticated, s.taskCoverageFrontier)
	s.handle(mux, "POST /api/tasks/{id}/coverage/waive", perm.Authenticated, s.waiveTaskCoverageFrontier)
	s.handle(mux, "GET /api/tasks/{id}/coverage-graph", perm.Authenticated, s.taskCoverageGraph)
	s.handle(mux, "GET /api/tasks/{id}/asset-refs", perm.Authenticated, s.taskAssetRefs)
	s.handle(mux, "POST /api/tasks/{id}/assets", perm.Authenticated, s.attachTaskAssets)
	s.handle(mux, "DELETE /api/tasks/{id}/assets/{assetID}", perm.Authenticated, s.detachTaskAsset)
	s.handle(mux, "GET /api/tasks/{id}/intent-assets", perm.Authenticated, s.taskIntentAssets)

	// workspace file manager (over workDir)
	s.handle(mux, "GET /api/workspace/list", perm.Authenticated, s.wsList)
	s.handle(mux, "GET /api/workspace/read", perm.Authenticated, s.wsRead)
	s.handle(mux, "POST /api/workspace/write", perm.Authenticated, s.wsWrite)
	s.handle(mux, "POST /api/workspace/mkdir", perm.Authenticated, s.wsMkdir)
	s.handle(mux, "DELETE /api/workspace/delete", perm.Authenticated, s.wsDelete)
	s.handle(mux, "GET /api/workspace/download", perm.Authenticated, s.wsDownload)
	s.handle(mux, "POST /api/workspace/upload", perm.Authenticated, s.wsUpload)
	s.handle(mux, "GET /api/tasks/{id}/scope", perm.Authenticated, s.taskScopeList)
	s.handle(mux, "POST /api/tasks/{id}/scope", perm.Authenticated, s.taskScopeAdd)
	s.handle(mux, "DELETE /api/tasks/{id}/scope/{sid}", perm.Authenticated, s.taskScopeDelete)
	s.handle(mux, "GET /api/tasks/{id}/goals", perm.Authenticated, s.listGoals)                       // goal management: list all goals of this task
	s.handle(mux, "POST /api/tasks/{id}/goals", perm.Authenticated, s.addGoal)                        // goal management: human-added goal (revives the task)
	s.handle(mux, "PATCH /api/tasks/{id}/goals/{gid}", perm.Authenticated, s.editGoal)                // goal management: edit a goal (revives the task)
	s.handle(mux, "DELETE /api/tasks/{id}/goals/{gid}", perm.Authenticated, s.deleteGoal)             // goal management: hard-delete a goal (no revival)
	s.handle(mux, "GET /api/tasks/{id}/constraints", perm.Authenticated, s.listConstraints)           // constraint management: list this task's operation constraints
	s.handle(mux, "POST /api/tasks/{id}/constraints", perm.Authenticated, s.addConstraint)            // constraint management: add a constraint (planner not notified)
	s.handle(mux, "PATCH /api/tasks/{id}/constraints/{cid}", perm.Authenticated, s.editConstraint)    // constraint management: edit a constraint
	s.handle(mux, "DELETE /api/tasks/{id}/constraints/{cid}", perm.Authenticated, s.deleteConstraint) // constraint management: delete a constraint
	s.handle(mux, "POST /api/tasks/{id}/control", perm.Authenticated, s.control)
	s.handle(mux, "POST /api/tasks/{id}/retarget", perm.Authenticated, s.retargetTaskHandler)
	s.handle(mux, "POST /api/tasks/{id}/extend", perm.Authenticated, s.extendTaskHandler)
	s.handle(mux, "DELETE /api/tasks/{id}/timeout", perm.Authenticated, s.clearTaskTimeoutHandler)
	s.handle(mux, "PUT /api/tasks/{id}/llm", perm.Authenticated, s.updateTaskLLMProfiles)
	s.handle(mux, "GET /api/tasks/{id}/llm/resolution", perm.Authenticated, s.taskLLMResolutionHandler)
	s.handle(mux, "POST /api/tasks/{id}/intents/{iid}/control", perm.Authenticated, s.controlIntent)
	s.handle(mux, "POST /api/tasks/{id}/intents/{iid}/messages", perm.Authenticated, s.sendWorkerMessage)
	s.handle(mux, "POST /api/tasks/{id}/intents/{iid}/rerun", perm.Authenticated, s.rerunIntent)    // rerun one blocked/exhausted/stopped intent
	s.handle(mux, "POST /api/tasks/{id}/intents/rerun-blocked", perm.Authenticated, s.rerunBlocked) // batch-rerun all blocked intents of this task
	s.handle(mux, "POST /api/active", perm.Authenticated, s.setActive)
	// rotas do fork preservadas na forma perm-aware do base:
	s.handle(mux, "POST /api/tasks/{id}/canary/rotate", perm.Authenticated, s.rotateTaskCanary) // rotate this task's canary token (new version, immediate reload)
	s.handle(mux, "GET /api/tasks/{id}/cost-ledger", perm.Authenticated, s.costLedger)          // per-task cost ledger (lane x model) + re-tier advice (onda 2.2)
	s.handle(mux, "GET /api/tasks/{id}/cells", perm.Authenticated, s.cells)                     // per-cell token/cost report (intent/planning/main/...) (onda 2.3)
	s.handle(mux, "GET /api/refusals/stats", perm.Authenticated, s.refusalStats)                // refusal corpus per category + terminal split (onda 3.2)
	s.handle(mux, "GET /api/refusals/playbook", perm.Authenticated, s.refusalPlaybook)          // o corpus vira decisão: advice por categoria (onda 14)

	s.handle(mux, "GET /api/llm", perm.Authenticated, s.getLLM)
	s.handle(mux, "POST /api/llm", perm.Authenticated, s.setLLM)
	s.handle(mux, "POST /api/llm/test", perm.Authenticated, s.testLLM)
	s.handle(mux, "POST /api/llm/policy", perm.Authenticated, s.previewLLMPolicy)

	// asset system
	s.handle(mux, "GET /api/assets", perm.Authenticated, s.listAssets)
	s.handle(mux, "GET /api/assets/counts", perm.Authenticated, s.assetCounts)
	s.handle(mux, "POST /api/assets", perm.Authenticated, s.insertAssets)
	s.handle(mux, "DELETE /api/assets", perm.Authenticated, s.deleteAssets)

	// company system
	s.handle(mux, "GET /api/companies", perm.Authenticated, s.listCompanies)
	s.handle(mux, "POST /api/companies", perm.Authenticated, s.createCompany)
	s.handle(mux, "GET /api/companies/{id}", perm.Authenticated, s.getCompany)
	s.handle(mux, "DELETE /api/companies/{id}", perm.Authenticated, s.deleteCompany)
	s.handle(mux, "POST /api/companies/{id}/scope", perm.Authenticated, s.addCompanyScope)
	s.handle(mux, "POST /api/companies/reattribute", perm.Authenticated, s.reattribute)

	s.handle(mux, "GET /api/exploration/frontier", perm.Authenticated, s.frontier)
	s.handle(mux, "GET /api/exploration/findings", perm.Authenticated, s.findings)
	s.handle(mux, "GET /api/exploration/findings/groups", perm.Authenticated, s.findingGroups)
	s.handle(mux, "GET /api/exploration/findings/asset-tree", perm.Authenticated, s.findingAssetTree)
	s.handle(mux, "GET /api/exploration/findings/stats", perm.Authenticated, s.findingStats)
	s.handle(mux, "GET /api/exploration/findings/export", perm.Authenticated, s.findingsExport)
	s.registerFindingTraffic(mux)
	s.handle(mux, "GET /api/exploration/findings/{id}", perm.Authenticated, s.getFinding)
	s.handle(mux, "GET /api/exploration/findings/{id}/lineage", perm.Authenticated, s.findingLineage)
	s.handle(mux, "POST /api/exploration/findings/{id}/deepen", perm.Authenticated, s.deepenFinding)
	s.handle(mux, "GET /api/exploration/findings/{id}/retests", perm.Authenticated, s.listFindingRetests)
	s.handle(mux, "GET /api/exploration/findings/retests/active", perm.Authenticated, s.listActiveFindingRetests)
	s.handle(mux, "POST /api/exploration/findings/{id}/retests", perm.Authenticated, s.startFindingRetest)
	s.handle(mux, "PATCH /api/exploration/findings/{id}", perm.Authenticated, s.patchFinding)
	s.handle(mux, "POST /api/exploration/findings/bulk-status", perm.Authenticated, s.bulkPatchFindingStatus)
	s.handle(mux, "POST /api/exploration/findings/bulk-report-state", perm.Authenticated, s.bulkPatchFindingReportState)
	s.handle(mux, "DELETE /api/exploration/findings/{id}", perm.Authenticated, s.deleteFinding)
	s.handle(mux, "GET /api/exploration/intents", perm.Authenticated, s.intents)
	s.handle(mux, "GET /api/exploration/graph", perm.Authenticated, s.explorationGraph)
	s.handle(mux, "GET /api/exploration/nodes", perm.Authenticated, s.explorationNodes)
	s.handle(mux, "GET /api/exploration/activity", perm.Authenticated, s.activity)
	s.handle(mux, "GET /api/exploration/activity/history", perm.Authenticated, s.activityHistory)
	s.handle(mux, "GET /api/exploration/main-sessions", perm.Authenticated, s.mainSessions)
	s.handle(mux, "POST /api/exploration/main-session/new", perm.Authenticated, s.newMainSession)
	s.handle(mux, "GET /api/exploration/activity/stream", perm.Authenticated, s.streamActivity)
	s.handle(mux, "GET /api/exploration/activity/{seq}", perm.Authenticated, s.activityDetail)
	s.handle(mux, "GET /api/exploration/tokens", perm.Authenticated, s.tokenStats)
	s.handle(mux, "GET /api/tokens/daily", perm.Authenticated, s.tokenDailyStats)
	s.handle(mux, "GET /api/tokens/conversations", perm.Authenticated, s.conversationTokens)
	s.handle(mux, "GET /api/tokens/usage", perm.Authenticated, s.pgUsageStats) // global llm_usage aggregation (new dashboard view)

	s.handle(mux, "GET /api/audit", perm.Authenticated, s.getAudit)
	s.handle(mux, "POST /api/gc", perm.Authenticated, s.gc)
	s.handle(mux, "GET /api/traffic", perm.Authenticated, s.getTraffic)
	s.handle(mux, "GET /api/traffic/hosts", perm.Authenticated, s.getTrafficHosts)
	s.handle(mux, "DELETE /api/traffic", perm.Authenticated, s.deleteTraffic)
	s.handle(mux, "DELETE /api/traffic/hosts", perm.Authenticated, s.deleteTrafficHosts)
	s.handle(mux, "DELETE /api/traffic/all", perm.Authenticated, s.deleteAllTraffic)
	s.handle(mux, "POST /api/traffic/retention/run", perm.Authenticated, s.pruneTrafficRetention)
	s.handle(mux, "GET /api/traffic/exchange", perm.Authenticated, s.getTrafficExchange)
	s.handle(mux, "GET /api/traffic/stream", perm.Authenticated, s.getTrafficStream)
	s.handle(mux, "GET /api/traffic/blob", perm.Authenticated, s.getTrafficBlob)
	s.handle(mux, "POST /api/traffic/ingest", perm.Authenticated, s.ingestTraffic)
	s.handle(mux, "POST /api/traffic/replay", perm.Authenticated, s.replayTraffic)
	s.handle(mux, "POST /api/traffic/import/har", perm.Authenticated, s.importTrafficHAR)
	s.handle(mux, "GET /api/traffic/export/har", perm.Authenticated, s.exportTrafficHAR)
	s.handle(mux, "GET /api/commands", perm.Authenticated, s.pgListCommands)
	s.handle(mux, "GET /api/commands/stats", perm.Authenticated, s.pgToolStats) // aggregate call counts per tool
	s.handle(mux, "GET /api/llm/records", perm.Authenticated, s.pgListLLMRecords)
	s.handle(mux, "GET /api/llm/context/summary", perm.Authenticated, s.pgLLMContextSummary)
	s.handle(mux, "DELETE /api/llm/records", perm.Authenticated, s.pgDeleteLLMRecords)
	s.handle(mux, "GET /api/llm/records/tasks", perm.Authenticated, s.pgLLMTasks)
	s.handle(mux, "GET /api/llm/records/by-model", perm.Authenticated, s.pgTokenByModel) // aggregate this task's token usage by model
	s.handle(mux, "GET /api/llm/records/{id}", perm.Authenticated, s.pgGetLLMRecord)
	s.handle(mux, "GET /api/settings/dnslog", perm.Authenticated, s.getDNSLog)
	s.handle(mux, "PUT /api/settings/dnslog", perm.Authenticated, s.putDNSLog)
	s.handle(mux, "POST /api/settings/dnslog/test", perm.Authenticated, s.testDNSLog)
	s.handle(mux, "GET /api/settings/ssrf-verification", perm.Authenticated, s.getSSRFVerification)
	s.handle(mux, "PUT /api/settings/ssrf-verification", perm.Authenticated, s.putSSRFVerification)
	s.handle(mux, "GET /api/settings", perm.Authenticated, s.getSettings)
	s.handle(mux, "PUT /api/settings", perm.Authenticated, s.putSettings)
	s.handle(mux, "GET /api/settings/noise", perm.Authenticated, s.noiseStatus) // current noise profile + per-host counters (no reset)
	// rotas do fork preservadas na forma perm-aware do base:
	s.handle(mux, "PATCH /api/exploration/findings/{id}/cvss", perm.Authenticated, s.patchFindingCVSS)
	s.handle(mux, "POST /api/traffic/stream-replay", perm.Authenticated, s.streamReplayTraffic)
	// Vulnerability IM push. Channels are "multi-instance + per-instance filter rules" resources, so they get their own group of
	// REST endpoints instead of being stuffed into the flat /api/settings key-value store.
	s.handle(mux, "GET /api/notify/meta", perm.Authenticated, s.notifyMeta)
	s.handle(mux, "GET /api/notify/channels", perm.Authenticated, s.notifyListChannels)
	s.handle(mux, "POST /api/notify/channels", perm.Authenticated, s.notifyCreateChannel)
	s.handle(mux, "PATCH /api/notify/channels/{id}", perm.Authenticated, s.notifyUpdateChannel)
	s.handle(mux, "DELETE /api/notify/channels/{id}", perm.Authenticated, s.notifyDeleteChannel)
	s.handle(mux, "POST /api/notify/channels/{id}/test", perm.Authenticated, s.notifyTestChannel)
	s.handle(mux, "GET /api/notify/deliveries", perm.Authenticated, s.notifyListDeliveries)
	s.handle(mux, "POST /api/notify/deliveries/{id}/retry", perm.Authenticated, s.notifyRetryDelivery)
	// Inbound chat bridges, one per transport kind (telegram).
	s.handle(mux, "GET /api/chat-bridges", perm.Authenticated, s.chatBridgeList)
	s.handle(mux, "PUT /api/chat-bridges/{kind}", perm.Authenticated, s.chatBridgeSave)
	s.handle(mux, "POST /api/chat-bridges/{kind}/test", perm.Authenticated, s.chatBridgeTest)
	s.handle(mux, "POST /api/settings/web-search/test", perm.Authenticated, s.testWebSearch)
	s.handle(mux, "POST /api/settings/global-proxy/test", perm.Authenticated, s.testGlobalProxy)
	s.handle(mux, "GET /api/report", perm.Authenticated, s.getReport)
	s.handle(mux, "GET /api/chat/mentions", perm.Authenticated, s.searchChatMentions)
	s.handle(mux, "POST /api/chat", perm.Authenticated, s.chat)
	s.handle(mux, "POST /api/chat/upload", perm.Authenticated, s.chatUpload) // upload method 1: files land in uploads/ under the conversation/task work dir
	s.handle(mux, "GET /api/tasks/{id}/chat/status", perm.Authenticated, s.taskChatStatus)
	s.handle(mux, "POST /api/tasks/{id}/chat/stop", perm.Authenticated, s.stopChat)

	// --- Admin API (PostgreSQL data source; new database & admin console plan) ---
	s.handle(mux, "DELETE /api/tasks/{id}", perm.Authenticated, s.pgDeleteTask)
	// Agents
	// conversations (chat page)
	s.handle(mux, "GET /api/conversations", perm.Authenticated, s.pgListConversations)
	s.handle(mux, "POST /api/conversations", perm.Authenticated, s.pgCreateConversation)
	s.handle(mux, "POST /api/conversations/delete/batch", perm.Authenticated, s.pgDeleteConversationsBatch)
	s.handle(mux, "PATCH /api/conversations/{id}", perm.Authenticated, s.pgRenameConversation)
	s.handle(mux, "PATCH /api/conversations/{id}/profile", perm.Authenticated, s.pgUpdateConversation)
	s.handle(mux, "DELETE /api/conversations/{id}", perm.Authenticated, s.pgDeleteConversation)
	s.handle(mux, "GET /api/conversations/{id}/messages", perm.Authenticated, s.pgConversationMessages)
	s.handle(mux, "POST /api/conversations/{id}/messages", perm.Authenticated, s.pgSendConversationMessage)
	s.handle(mux, "POST /api/conversations/{id}/stop", perm.Authenticated, s.pgStopConversation)
	s.handle(mux, "GET /api/conversations/{id}/messages/{seq}", perm.Authenticated, s.pgConversationMsgDetail)
	s.handle(mux, "GET /api/conversations/{id}/target-pins", perm.Authenticated, s.convListTargetPins)
	s.handle(mux, "POST /api/conversations/{id}/target-pins/{pid}/revoke", perm.Authenticated, s.convRevokeTargetPin)

	s.handle(mux, "GET /api/agents", perm.Authenticated, s.pgListAgents)
	s.handle(mux, "POST /api/agents", perm.Authenticated, s.pgCreateAgent)
	s.handle(mux, "GET /api/agents/{key}", perm.Authenticated, s.pgGetAgent)
	s.handle(mux, "PATCH /api/agents/{key}", perm.Authenticated, s.pgUpdateAgent)
	s.handle(mux, "DELETE /api/agents/{key}", perm.Authenticated, s.pgDeleteAgent)
	s.handle(mux, "PUT /api/agents/{key}/config", perm.Authenticated, s.pgSaveAgentConfig)
	s.handle(mux, "PUT /api/agents/{key}/prompt", perm.Authenticated, s.pgSavePrompt)
	s.handle(mux, "POST /api/agents/{key}/prompt/reset", perm.Authenticated, s.pgResetPrompt)
	s.handle(mux, "PUT /api/agents/{key}/wrapup", perm.Authenticated, s.pgSaveWrapup)
	s.handle(mux, "POST /api/agents/{key}/wrapup/reset", perm.Authenticated, s.pgResetWrapup)
	s.handle(mux, "PUT /api/agents/{key}/wrapup/task-timeout", perm.Authenticated, s.pgSaveTaskTimeoutWrapup)
	s.handle(mux, "POST /api/agents/{key}/wrapup/task-timeout/reset", perm.Authenticated, s.pgResetTaskTimeoutWrapup)
	s.handle(mux, "GET /api/agents/{key}/triggers", perm.Authenticated, s.pgListTriggers)
	s.handle(mux, "POST /api/agents/{key}/triggers", perm.Authenticated, s.pgCreateTrigger)
	s.handle(mux, "PATCH /api/triggers/{id}", perm.Authenticated, s.pgUpdateTrigger)
	s.handle(mux, "DELETE /api/triggers/{id}", perm.Authenticated, s.pgDeleteTrigger)
	s.handle(mux, "GET /api/agents/{key}/prompts", perm.Authenticated, s.pgListPromptVersions)
	s.handle(mux, "GET /api/agents/{key}/variables", perm.Authenticated, s.pgPromptVars)
	s.handle(mux, "POST /api/agents/{key}/prompt/preview", perm.Authenticated, s.pgPreviewPrompt)
	s.handle(mux, "GET /api/agents/{key}/visibility", perm.Authenticated, s.pgGetAgentVisibility)
	s.handle(mux, "PUT /api/agents/{key}/visibility", perm.Authenticated, s.pgSetAgentVisibility)
	// built-in tool catalog (description/param defaults editable, bound per agent; key and handler live in code)
	s.handle(mux, "GET /api/tools", perm.Authenticated, s.pgListTools)
	s.handle(mux, "PUT /api/tools/{key}", perm.Authenticated, s.pgUpdateTool)
	s.handle(mux, "POST /api/tools/custom", perm.Authenticated, s.pgCreateCustomTool)
	s.handle(mux, "POST /api/tools/custom/test", perm.Authenticated, s.pgTestCustomTool)
	s.handle(mux, "PUT /api/tools/custom/{key}", perm.Authenticated, s.pgUpdateCustomTool)
	s.handle(mux, "DELETE /api/tools/custom/{key}", perm.Authenticated, s.pgDeleteCustomTool)
	s.handle(mux, "POST /api/settings/python/detect", perm.Authenticated, s.pgDetectPython)
	s.handle(mux, "POST /api/tools/{key}/reset", perm.Authenticated, s.pgResetTool)
	// MCP CRUD
	s.handle(mux, "GET /api/mcp", perm.Authenticated, s.pgListMCP)
	s.handle(mux, "POST /api/mcp", perm.Authenticated, s.pgSaveMCP)
	s.handle(mux, "DELETE /api/mcp/{id}", perm.Authenticated, s.pgDeleteMCP)
	s.handle(mux, "GET /api/mcp/{id}/tools", perm.Authenticated, s.pgMCPTools)
	s.handle(mux, "POST /api/mcp/{id}/refresh", perm.Authenticated, s.pgRefreshMCP)
	// asset sync — ScopeSentry data source
	s.handle(mux, "GET /api/sync/scopesentry/status", perm.Authenticated, s.syncSSStatus)
	s.handle(mux, "POST /api/sync/scopesentry/datasource", perm.Authenticated, s.syncSSDatasource)
	s.handle(mux, "GET /api/sync/scopesentry/projects", perm.Authenticated, s.syncSSProjects)
	s.handle(mux, "GET /api/sync/scopesentry/tasks", perm.Authenticated, s.syncSSTasks)
	s.handle(mux, "POST /api/sync/scopesentry/sync", perm.Authenticated, s.syncSSRun)
	// Skill CRUD (filesystem)
	s.handle(mux, "GET /api/skills", perm.Authenticated, s.fsListSkills)
	s.handle(mux, "POST /api/skills", perm.Authenticated, s.fsCreateSkill)
	s.handle(mux, "POST /api/skills/upload", perm.Authenticated, s.fsUploadSkill)
	s.handle(mux, "DELETE /api/skills/{name}", perm.Authenticated, s.fsDeleteSkill)
	s.handle(mux, "GET /api/skills/missing", perm.Authenticated, s.fsMissingSkills)   // names of skills that were invoked but do not exist
	s.handle(mux, "GET /api/skills/{name}/usage", perm.Authenticated, s.fsSkillUsage) // recent invocations of one skill
	s.handle(mux, "PUT /api/skills/{name}/meta", perm.Authenticated, s.fsUpdateSkillMeta)
	s.handle(mux, "POST /api/skills/{name}/dirs", perm.Authenticated, s.fsCreateDir)
	s.handle(mux, "GET /api/skills/{name}/files", perm.Authenticated, s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	s.handle(mux, "GET /api/skills/{name}/files/{file...}", perm.Authenticated, s.fsReadFile)
	s.handle(mux, "PUT /api/skills/{name}/files/{file...}", perm.Authenticated, s.fsWriteFile)
	s.handle(mux, "DELETE /api/skills/{name}/files/{file...}", perm.Authenticated, s.fsDeletePath)
	// MCP resource-side visibility (more specific skill routes match first)
	s.handle(mux, "GET /api/visibility/{kind}/{id}", perm.Authenticated, s.pgResourceVisibility)
	s.handle(mux, "POST /api/visibility/toggle", perm.Authenticated, s.pgToggleVisibility)
	// Skill visibility (by name, more specific, takes priority over the wildcard routes above)
	s.handle(mux, "GET /api/visibility/skill/{name}", perm.Authenticated, s.pgSkillVisibility)
	s.handle(mux, "POST /api/visibility/skill/toggle", perm.Authenticated, s.pgToggleSkillVisibility)
	// LLM multi-profile
	s.handle(mux, "GET /api/llm/profiles", perm.Authenticated, s.pgListProfiles)
	s.handle(mux, "POST /api/llm/profiles", perm.Authenticated, s.pgSaveProfile)
	s.handle(mux, "DELETE /api/llm/profiles/{id}", perm.Authenticated, s.pgDeleteProfile)
	s.handle(mux, "POST /api/llm/profiles/active", perm.Authenticated, s.pgActivateProfile)
	s.handle(mux, "GET /api/llm/retry-policy", perm.Authenticated, s.pgGetLLMRetryPolicy)
	s.handle(mux, "POST /api/llm/retry-policy", perm.Authenticated, s.pgSaveLLMRetryPolicy)
	s.handle(mux, "GET /api/llm/pool", perm.Authenticated, s.pgLLMPoolStatus)
	s.handle(mux, "POST /api/llm/pool/reset", perm.Authenticated, s.pgLLMPoolReset)
	s.handle(mux, "POST /api/llm/models", perm.Authenticated, s.pgListModels)

	// interception rule management
	s.handle(mux, "GET /api/intercept/rules", perm.Authenticated, s.interceptListRules)
	s.handle(mux, "POST /api/intercept/rules", perm.Authenticated, s.interceptCreateRule)
	s.handle(mux, "PUT /api/intercept/rules/{id}", perm.Authenticated, s.interceptUpdateRule)
	s.handle(mux, "DELETE /api/intercept/rules/{id}", perm.Authenticated, s.interceptDeleteRule)
	s.handle(mux, "POST /api/intercept/rules/{id}/toggle", perm.Authenticated, s.interceptToggleRule)

	// capture-proxy rewrite rule management (stored and compiled; not applied by the proxy yet)
	s.handle(mux, "GET /api/traffic/rewrite-rules", perm.Authenticated, s.rewriteListRules)
	s.handle(mux, "POST /api/traffic/rewrite-rules", perm.Authenticated, s.rewriteCreateRule)
	s.handle(mux, "PUT /api/traffic/rewrite-rules/{id}", perm.Authenticated, s.rewriteUpdateRule)
	s.handle(mux, "DELETE /api/traffic/rewrite-rules/{id}", perm.Authenticated, s.rewriteDeleteRule)
	s.handle(mux, "POST /api/traffic/rewrite-rules/{id}/toggle", perm.Authenticated, s.rewriteToggleRule)
	// Proxy pool (#545): stored candidates for the global proxy; activating one
	// sets it, checking one probes it (stored entries only).
	s.handle(mux, "GET /api/proxy-pool", perm.Authenticated, s.proxyPoolList)
	s.handle(mux, "POST /api/proxy-pool", perm.Authenticated, s.proxyPoolCreate)
	s.handle(mux, "PATCH /api/proxy-pool/{id}", perm.Authenticated, s.proxyPoolUpdate)
	s.handle(mux, "DELETE /api/proxy-pool/{id}", perm.Authenticated, s.proxyPoolDelete)
	s.handle(mux, "POST /api/proxy-pool/{id}/activate", perm.Authenticated, s.proxyPoolActivate)
	s.handle(mux, "POST /api/proxy-pool/{id}/check", perm.Authenticated, s.proxyPoolCheck)

	// capture-proxy constrained Go tampering hooks (P4.2, operator-only, opt-in via ARTEX_TAMPER_HOOKS_ENABLED)
	s.handle(mux, "GET /api/traffic/hooks", perm.Authenticated, s.tamperListHooks)
	s.handle(mux, "POST /api/traffic/hooks", perm.Authenticated, s.tamperCreateHook)
	s.handle(mux, "PUT /api/traffic/hooks/{id}", perm.Authenticated, s.tamperUpdateHook)
	s.handle(mux, "DELETE /api/traffic/hooks/{id}", perm.Authenticated, s.tamperDeleteHook)
	s.handle(mux, "POST /api/traffic/hooks/{id}/toggle", perm.Authenticated, s.tamperToggleHook)
	s.handle(mux, "GET /api/traffic/hooks/{id}/versions", perm.Authenticated, s.tamperListHookVersions)
	s.handle(mux, "POST /api/traffic/hooks/{id}/rollback", perm.Authenticated, s.tamperRollbackHook)
	s.handle(mux, "POST /api/traffic/hooks/dry-run", perm.Authenticated, s.tamperDryRunHook)

	// asset interception rule management (global blocklist: domains/IPs/URLs/CIDRs)
	s.handle(mux, "GET /api/asset-intercept/rules", perm.Authenticated, s.assetInterceptListRules)
	s.handle(mux, "POST /api/asset-intercept/rules", perm.Authenticated, s.assetInterceptCreateRule)
	s.handle(mux, "PUT /api/asset-intercept/rules/{id}", perm.Authenticated, s.assetInterceptUpdateRule)
	s.handle(mux, "DELETE /api/asset-intercept/rules/{id}", perm.Authenticated, s.assetInterceptDeleteRule)
	s.handle(mux, "POST /api/asset-intercept/rules/{id}/toggle", perm.Authenticated, s.assetInterceptToggleRule)

	s.handle(mux, "GET /api/intercept/pending", perm.Authenticated, s.interceptListPending)
	s.handle(mux, "GET /api/intercept/pending/{id}", perm.Authenticated, s.interceptGetOne)
	s.handle(mux, "POST /api/intercept/pending/{id}/decide", perm.Authenticated, s.interceptDecide)
	s.handle(mux, "POST /api/intercept/pending/batch-decide", perm.Authenticated, s.interceptBatchDecide)
	s.handle(mux, "POST /api/intercept/pending/{id}/always-allow", perm.Authenticated, s.interceptAlwaysAllow) // creates an argv allow rule; the request stays pending
	s.handle(mux, "GET /api/intercept/history", perm.Authenticated, s.interceptHistory)
	s.handle(mux, "GET /api/intercept/history/{id}", perm.Authenticated, s.interceptDetail)
	s.handle(mux, "GET /api/intercept/history/{id}/execution", perm.Authenticated, s.interceptExecution)
	s.handle(mux, "GET /api/intercept/task/{taskID}", perm.Authenticated, s.interceptListTaskItems)
	s.handle(mux, "GET /api/intercept/task/{taskID}/pending-summary", perm.Authenticated, s.interceptTaskPendingSummary)
	s.handle(mux, "GET /api/intercept/tool-config", perm.Authenticated, s.interceptGetToolConfig)
	s.handle(mux, "PUT /api/intercept/tool-config", perm.Authenticated, s.interceptSetToolConfig)
	s.handle(mux, "GET /api/target-gate/exemptions", perm.Authenticated, s.targetGateGetExemptions)
	s.handle(mux, "PUT /api/target-gate/exemptions", perm.Authenticated, s.targetGateSetExemptions)
	s.handle(mux, "GET /api/target-gate/exemptions/history", perm.Authenticated, s.targetGateExemptionHistory)
	s.handle(mux, "GET /api/target-gate/posture", perm.Authenticated, s.targetGatePosture)
	s.handle(mux, "GET /api/intercept/judge", perm.Authenticated, s.interceptGetJudgeConfig)
	s.handle(mux, "PUT /api/intercept/judge", perm.Authenticated, s.interceptSetJudgeConfig)
	s.handle(mux, "GET /api/intercept/judge/usage", perm.Authenticated, s.interceptJudgeUsage) // cumulative token usage of fallback approval
	// rotas do fork preservadas na forma perm-aware do base:
	s.handle(mux, "GET /api/intercept/decisions", perm.Authenticated, s.interceptListDecisions) // append-only decision ledger (every resolved intercept)

	return mux
}

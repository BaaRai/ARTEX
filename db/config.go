package db

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
)

// ---------- LLM profiles ----------

type LLMProfile struct {
	llmpolicy.Options
	ID                 int64   `json:"id"`
	Name               string  `json:"name"`
	Format             string  `json:"format"`
	BaseURL            string  `json:"base_url,omitempty"`
	Proxy              string  `json:"proxy,omitempty"` // LLM outbound proxy (http/https/socks5); empty = use environment variables
	Model              string  `json:"model"`
	APIKey             string  `json:"-"` // never serialized to UI
	CustomHeaders      string  `json:"-"` // encrypted at rest; never serialized to UI
	ClearCustomHeaders bool    `json:"-"`
	APIKeyHint         string  `json:"api_key_hint,omitempty"`
	RatePerSecond      float64 `json:"rate_per_second"`
	RatePerMinute      float64 `json:"rate_per_minute"`
	// ContextWindowK is the model's context window in K tokens, used to size
	// compaction thresholds. 0 = use a 200K default; capped at 1000 (1M).
	ContextWindowK int `json:"context_window_k"`
	// ThinkingType independently controls the thinking "switch" (thinking.type):
	// "" = do not send (default); "disabled" = explicitly off; "enabled" = on.
	// Decoupled from ReasoningEffort.
	ThinkingType string `json:"thinking_type"`
	// ReasoningEffort independently controls the thinking "intensity":
	// "" = do not send (default); "low"/"medium"/"high"/"xhigh"/"max" = the
	// corresponding intensity. See agent.Config.NewProvider.
	ReasoningEffort string `json:"reasoning_effort"`
	IsDefault       bool   `json:"is_default"`
	// Priority orders the failover chain: higher goes first. The ACTIVE profile
	// (IsDefault) always heads the chain regardless of this value.
	Priority int `json:"priority"`
	// PoolExclude=true keeps this profile out of the failover chain — it stays
	// usable when an agent/task binds it explicitly, it just never gets picked up
	// as a fallback target.
	PoolExclude bool `json:"pool_exclude"`
	// Streaming selects the wire protocol: true (default) = streaming (SSE);
	// false = real non-streaming (stream:false, single JSON response via
	// Provider.Complete). Non-streaming sidesteps flaky gateway SSE at the cost of
	// live in-run progress. Maps to agent.Config.Stream.
	Streaming bool `json:"streaming"`
	// MaxTokens caps a single reply's output in tokens. 0 = send no cap and let
	// the endpoint's own default apply (the historical behaviour). Unlike
	// ContextWindowK — the model's total capacity, used locally to size compaction
	// — this value travels with every request.
	MaxTokens int `json:"max_tokens"`
	// MaxTokensField picks the request key carrying MaxTokens, for format
	// "openai" only: "" = max_tokens (default); "max_completion_tokens" = the
	// newer key, which OpenAI's reasoning models require and whose budget covers
	// reasoning tokens plus visible output. Ignored by anthropic and
	// openai-responses, which name the field themselves.
	MaxTokensField string `json:"max_tokens_field"`
	// ExtraBody is a JSON object of additional top-level Responses API arguments.
	// An empty object leaves the generated request unchanged.
	ExtraBody string `json:"extra_body"`
	// SessionHeaderKey is the custom routing header name. Options controls
	// automatic defaults, custom use, or explicit disabling.
	SessionHeaderKey string `json:"session_header_key"`
	// UserAgent, when non-empty, overrides the User-Agent header on every outbound
	// request built from this profile. "" = don't override (keep the default UA);
	// old profiles behave exactly as before. Maps to agent.Config.UserAgent.
	UserAgent string `json:"user_agent"`
	// Cost ledger: EUR per 1M tokens (0 = unset; cost is computed only when a
	// price is set). Set through the same profile API/SaveProfile path.
	PriceInputPerM      float64 `json:"price_input_per_m,omitempty"`
	PriceOutputPerM     float64 `json:"price_output_per_m,omitempty"`
	PriceCacheReadPerM  float64 `json:"price_cache_read_per_m,omitempty"`
	PriceCacheWritePerM float64 `json:"price_cache_write_per_m,omitempty"`
	// Retry overrides this profile's share of the retry ladder. Zero value =
	// inherit the global policy (LLMRetryPolicy), so an untouched profile behaves
	// exactly as before. See RetryOverride.
	Retry RetryOverride `json:"retry"`
	// RequestTimeoutSeconds limits the wait for headers and each response chunk.
	// 0 = inherit server limits, -1 = no timeout, >0 = seconds.
	// Clamped to [-1, 86400] on save. Maps to agent.Config.RequestTimeout.
	RequestTimeoutSeconds int `json:"request_timeout_seconds"`
	// KeepRequestTimeout preserves the current database value on partial updates.
	KeepRequestTimeout bool `json:"-"`
}

// MaxLLMRequestTimeoutSeconds bounds the per-profile LLM HTTP request timeout
// stored in request_timeout_seconds (24 hours).
const MaxLLMRequestTimeoutSeconds = 86400

// ClampRequestTimeoutSeconds bounds a profile's request_timeout_seconds:
// -1 disables the timeout, 0 inherits the server limits, positive values are
// seconds, capped at MaxLLMRequestTimeoutSeconds.
func ClampRequestTimeoutSeconds(v int) int {
	if v < -1 {
		return -1
	}
	if v > MaxLLMRequestTimeoutSeconds {
		return MaxLLMRequestTimeoutSeconds
	}
	return v
}

// RetryOverride is one profile's optional override of the three retry layers
// that are per-endpoint: connect (connection setup) / empty (empty response) /
// same-provider safety window (stream). Each rule's zero value means "inherit
// the global policy"; see RetryRule for the -1 / 0 / >0 semantics.
type RetryOverride struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
}

// profileCols is the read column list (hint variant, no api key) shared by the
// list query; profileColsKey is the same with api_key for the single-row loads.
const profileRetryCols = `COALESCE(retry_connect_attempts,0),COALESCE(retry_connect_interval_ms,0),COALESCE(retry_empty_attempts,0),COALESCE(retry_empty_interval_ms,0),COALESCE(retry_stream_attempts,0),COALESCE(retry_stream_interval_ms,0)`
const profileCols = `id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key_hint,''),rate_per_second,rate_per_minute,context_window_k,COALESCE(reasoning_effort,''),is_default,priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),` + profileRetryCols + `,COALESCE(price_input_per_m,0),COALESCE(price_output_per_m,0),COALESCE(price_cache_read_per_m,0),COALESCE(price_cache_write_per_m,0),COALESCE(user_agent,''),COALESCE(custom_headers,''),COALESCE(session_header_mode,'off'),COALESCE(session_recovery_mode,'off'),COALESCE(prompt_cache_key_mode,'off'),COALESCE(extra_body,'{}'),COALESCE(request_timeout_seconds,0)`
const profileColsKey = `id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key,''),rate_per_second,rate_per_minute,context_window_k,COALESCE(reasoning_effort,''),is_default,priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),` + profileRetryCols + `,COALESCE(price_input_per_m,0),COALESCE(price_output_per_m,0),COALESCE(price_cache_read_per_m,0),COALESCE(price_cache_write_per_m,0),COALESCE(user_agent,''),COALESCE(custom_headers,''),COALESCE(session_header_mode,'off'),COALESCE(session_recovery_mode,'off'),COALESCE(prompt_cache_key_mode,'off'),COALESCE(extra_body,'{}'),COALESCE(request_timeout_seconds,0)`

// scanProfile reads one row in the profileCols / profileColsKey column order. The
// 7th column lands in APIKeyHint or APIKey depending on which list the caller used.
func scanProfile(sc interface{ Scan(...any) error }, into *string, p *LLMProfile) error {
	err := sc.Scan(&p.ID, &p.Name, &p.Format, &p.BaseURL, &p.Proxy, &p.Model, into,
		&p.RatePerSecond, &p.RatePerMinute, &p.ContextWindowK, &p.ReasoningEffort, &p.IsDefault, &p.Priority, &p.PoolExclude, &p.ThinkingType, &p.Streaming,
		&p.MaxTokens, &p.MaxTokensField, &p.SessionHeaderKey,
		&p.Retry.Connect.Attempts, &p.Retry.Connect.IntervalMS,
		&p.Retry.Empty.Attempts, &p.Retry.Empty.IntervalMS,
		&p.Retry.Stream.Attempts, &p.Retry.Stream.IntervalMS,
		&p.PriceInputPerM, &p.PriceOutputPerM, &p.PriceCacheReadPerM, &p.PriceCacheWritePerM,
		&p.UserAgent, &p.CustomHeaders, &p.SessionHeaderMode, &p.SessionRecoveryMode, &p.PromptCacheKeyMode, &p.ExtraBody,
		&p.RequestTimeoutSeconds)
	if err != nil {
		return err
	}
	if p.Proxy, err = openSecret(colLLMProxy, p.Proxy); err != nil || into != &p.APIKey {
		return err
	}
	if p.CustomHeaders, err = openSecret(colLLMHeaders, p.CustomHeaders); err != nil {
		return err
	}
	p.APIKey, err = openSecret(colLLMKey, p.APIKey)
	return err
}

func (d *DB) ListProfiles() ([]*LLMProfile, error) {
	rows, err := d.Query(`SELECT ` + profileCols + ` FROM llm_profiles ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LLMProfile
	for rows.Next() {
		var p LLMProfile
		if err := scanProfile(rows, &p.APIKeyHint, &p); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// ActiveProfile returns the default (active) profile with its api key, or nil.
func (d *DB) ActiveProfile() (*LLMProfile, error) {
	var p LLMProfile
	err := scanProfile(d.QueryRow(`SELECT `+profileColsKey+` FROM llm_profiles WHERE is_default LIMIT 1`), &p.APIKey, &p)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &p, err
}

// ActiveProfileForShareTx locks and returns the active profile inside tx so a
// concurrent profile edit cannot change it until the transaction commits.
func (d *DB) ActiveProfileForShareTx(ctx context.Context, tx *sql.Tx) (*LLMProfile, error) {
	var p LLMProfile
	err := scanProfile(tx.QueryRowContext(ctx, `SELECT `+profileColsKey+` FROM llm_profiles WHERE is_default LIMIT 1 FOR SHARE`), &p.APIKey, &p)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ProfileByIDForShareTx locks and returns one profile inside tx so a concurrent
// profile edit (model, endpoint, headers) cannot change it until commit.
func (d *DB) ProfileByIDForShareTx(ctx context.Context, tx *sql.Tx, id int64) (*LLMProfile, error) {
	var p LLMProfile
	err := scanProfile(tx.QueryRowContext(ctx, `SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1 FOR SHARE`, id), &p.APIKey, &p)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ProfileByID returns one profile with its api key by id, or nil if not found.
// Used to run a task on a specific (non-default) LLM profile.
func (d *DB) ProfileByID(id int64) (*LLMProfile, error) {
	var p LLMProfile
	err := scanProfile(d.QueryRow(`SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1`, id), &p.APIKey, &p)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &p, err
}

// PoolProfiles returns the failover chain in run order, api keys included: the
// active profile first, then every other usable profile that isn't excluded, by
// priority DESC (id ASC to stay stable). Profiles without an api key can't serve
// a request — except Ollama ('ollama'), which is a keyless local server — so
// they never enter the chain. The ordering IS the policy — callers walk the
// slice front to back.
func (d *DB) PoolProfiles() ([]*LLMProfile, error) {
	rows, err := d.Query(`SELECT ` + profileColsKey + ` FROM llm_profiles
WHERE (COALESCE(api_key,'') <> '' OR format='ollama') AND (is_default OR NOT pool_exclude)
ORDER BY is_default DESC, priority DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LLMProfile
	for rows.Next() {
		var p LLMProfile
		if err := scanProfile(rows, &p.APIKey, &p); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// SaveProfile inserts (id==0) or updates a profile. Empty apiKey on update keeps existing.
func (d *DB) SaveProfile(p *LLMProfile) (int64, error) {
	{
		opts, err := p.Options.Normalize(p.SessionHeaderKey)
		if err != nil {
			return 0, err
		}
		p.Options = opts
	}
	if strings.TrimSpace(p.ExtraBody) == "" {
		p.ExtraBody = "{}"
	}
	p.RequestTimeoutSeconds = ClampRequestTimeoutSeconds(p.RequestTimeoutSeconds)

	// Pasted keys can carry surrounding whitespace; every reader that goes
	// through ConfigFrom trims, so store the trimmed form or the raw value
	// leaks into paths that assign it directly (the llm/test fallback).
	p.APIKey = strings.TrimSpace(p.APIKey)
	hint := p.APIKeyHint
	if len(p.APIKey) >= 4 {
		hint = "…" + p.APIKey[len(p.APIKey)-4:]
	}
	key, err := sealSecret(colLLMKey, p.APIKey)
	if err != nil {
		return 0, err
	}
	proxy, err := sealSecret(colLLMProxy, p.Proxy)
	if err != nil {
		return 0, err
	}
	// Keep the endpoint and its secret headers in the same SQL write. A second
	// UPDATE would let a concurrent reader see a new gateway with old headers.
	replaceHeaders := p.CustomHeaders != "" || p.ClearCustomHeaders
	if p.Format != "bedrock-gateway" {
		p.CustomHeaders = ""
		replaceHeaders = true
	}
	headerValue := ""
	if replaceHeaders {
		headerValue, err = sealSecret(colLLMHeaders, p.CustomHeaders)
		if err != nil {
			return 0, err
		}
	}
	// Readers must see the profile, timeout and prices from the same save.
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	r := p.Retry.Clamped()
	id := p.ID
	if id == 0 {
		err = tx.QueryRow(`INSERT INTO llm_profiles(name,format,base_url,proxy,model,api_key,api_key_hint,rate_per_second,rate_per_minute,context_window_k,reasoning_effort,priority,pool_exclude,thinking_type,streaming,max_tokens,max_tokens_field,session_header_key,retry_connect_attempts,retry_connect_interval_ms,retry_empty_attempts,retry_empty_interval_ms,retry_stream_attempts,retry_stream_interval_ms,user_agent,custom_headers,session_header_mode,session_recovery_mode,prompt_cache_key_mode,extra_body)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),$5,NULLIF($6,''),NULLIF($7,''),$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30) RETURNING id`,
			p.Name, p.Format, p.BaseURL, proxy, p.Model, key, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
			r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.UserAgent, headerValue, p.SessionHeaderMode, p.SessionRecoveryMode, p.PromptCacheKeyMode, p.ExtraBody).Scan(&id)
	} else if p.APIKey == "" {
		_, err = tx.Exec(`UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,api_key=CASE WHEN $2='bedrock-gateway' AND (format <> $2 OR COALESCE(base_url,'') <> $3) THEN '' ELSE api_key END,api_key_hint=CASE WHEN $2='bedrock-gateway' AND (format <> $2 OR COALESCE(base_url,'') <> $3) THEN '' ELSE api_key_hint END,rate_per_second=$6,rate_per_minute=$7,context_window_k=$8,reasoning_effort=$9,priority=$10,pool_exclude=$11,thinking_type=$12,streaming=$13,max_tokens=$14,max_tokens_field=$15,session_header_key=$16,retry_connect_attempts=$17,retry_connect_interval_ms=$18,retry_empty_attempts=$19,retry_empty_interval_ms=$20,retry_stream_attempts=$21,retry_stream_interval_ms=$22,user_agent=$23,custom_headers=CASE WHEN $25 THEN $26 WHEN format <> $2 OR COALESCE(base_url,'') <> $3 THEN '' ELSE custom_headers END,session_header_mode=$27,session_recovery_mode=$28,prompt_cache_key_mode=$29,extra_body=$30 WHERE id=$24`,
			p.Name, p.Format, p.BaseURL, proxy, p.Model, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
			r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.UserAgent, p.ID, replaceHeaders, headerValue, p.SessionHeaderMode, p.SessionRecoveryMode, p.PromptCacheKeyMode, p.ExtraBody)
	} else {
		_, err = tx.Exec(`UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,api_key=$6,api_key_hint=$7,rate_per_second=$8,rate_per_minute=$9,context_window_k=$10,reasoning_effort=$11,priority=$12,pool_exclude=$13,thinking_type=$14,streaming=$15,max_tokens=$16,max_tokens_field=$17,session_header_key=$18,retry_connect_attempts=$19,retry_connect_interval_ms=$20,retry_empty_attempts=$21,retry_empty_interval_ms=$22,retry_stream_attempts=$23,retry_stream_interval_ms=$24,user_agent=$25,custom_headers=CASE WHEN $27 THEN $28 WHEN format <> $2 OR COALESCE(base_url,'') <> $3 THEN '' ELSE custom_headers END,session_header_mode=$29,session_recovery_mode=$30,prompt_cache_key_mode=$31,extra_body=$32 WHERE id=$26`,
			p.Name, p.Format, p.BaseURL, proxy, p.Model, key, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
			r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.UserAgent, p.ID, replaceHeaders, headerValue, p.SessionHeaderMode, p.SessionRecoveryMode, p.PromptCacheKeyMode, p.ExtraBody)
	}
	if err != nil {
		return 0, err
	}

	// An omitted timeout keeps the value held under the row lock.
	timeout := &p.RequestTimeoutSeconds
	if p.KeepRequestTimeout {
		timeout = nil
	}
	err = tx.QueryRow(`UPDATE llm_profiles SET
		price_input_per_m=$1, price_output_per_m=$2, price_cache_read_per_m=$3, price_cache_write_per_m=$4,
		request_timeout_seconds=COALESCE($5, request_timeout_seconds)
		WHERE id=$6 RETURNING request_timeout_seconds`,
		p.PriceInputPerM, p.PriceOutputPerM, p.PriceCacheReadPerM, p.PriceCacheWritePerM, timeout, id).Scan(&p.RequestTimeoutSeconds)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

var (
	ErrActiveLLMProfileDelete      = errors.New("cannot delete the active LLM profile; activate another profile first")
	ErrLLMProfileReferencesChanged = errors.New("LLM profile references changed while deleting; retry the request")
	ErrLLMProfileNotFound          = errors.New("LLM profile not found")
)

func (d *DB) DeleteProfile(id int64) error {
	return d.DeleteProfileContext(context.Background(), id)
}

// DeleteProfileContext removes a non-default profile while preserving the task
// failover cursor. Reference changes are retried because a task, agent, or
// conversation may start pointing at the profile between the initial scan and
// the profile row lock. A bound prevents a continuously changing workload from
// keeping an HTTP request alive forever.
func (d *DB) DeleteProfileContext(ctx context.Context, id int64) error {
	const (
		maxAttempts = 8
		maxDuration = 15 * time.Second
	)
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	for range maxAttempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		retry, err := d.deleteProfile(ctx, id)
		if err != nil || !retry {
			return err
		}
	}
	return fmt.Errorf("%w: profile %d", ErrLLMProfileReferencesChanged, id)
}

func (d *DB) deleteProfile(ctx context.Context, id int64) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	// Reference setters lock their task/agent/conversation row before an
	// llm_profiles row can be locked by a foreign-key check. Keep deletion in the
	// same order: the old profile -> child order deadlocked with a setter's child
	// -> profile order. Sorting also gives concurrent profile deletions a stable
	// order when their chains overlap multiple tasks.
	lockedTasks, err := lockProfileReferenceRows(ctx, tx, `SELECT t.id
FROM tasks t
WHERE t.llm_profile_id=$1
   OR t.active_llm_profile_id=$1
   OR EXISTS (
       SELECT 1 FROM task_llm_profiles x
       WHERE x.task_id=t.id AND x.profile_id=$1
   )
ORDER BY t.id
FOR UPDATE OF t`, id)
	if err != nil {
		return false, err
	}
	lockedAgents, err := lockProfileReferenceRows(ctx, tx, `SELECT id FROM agents
WHERE llm_profile_id=$1
ORDER BY id
FOR UPDATE`, id)
	if err != nil {
		return false, err
	}
	lockedConversations, err := lockProfileReferenceRows(ctx, tx, `SELECT id FROM conversations
WHERE llm_profile_id=$1
ORDER BY id
FOR UPDATE`, id)
	if err != nil {
		return false, err
	}

	var isDefault bool
	if err := tx.QueryRowContext(ctx, `SELECT is_default FROM llm_profiles WHERE id=$1 FOR UPDATE`, id).Scan(&isDefault); err != nil {
		if err == sql.ErrNoRows {
			return false, ErrLLMProfileNotFound
		}
		return false, err
	}
	if isDefault {
		return false, ErrActiveLLMProfileDelete
	}

	type affectedTask struct {
		id        int64
		position  int
		wasActive bool
	}
	// A task may have committed a new reference after the first statement took
	// its snapshot but before this transaction acquired the profile lock. The
	// profile lock now prevents further references; retry if that committed task
	// was not part of the task-first lock set. Never acquire a new task lock while
	// holding the profile lock, because that would recreate the inversion.
	rows, err := tx.QueryContext(ctx, `SELECT ref_kind, ref_id FROM (
	SELECT 'task'::text AS ref_kind, t.id AS ref_id
FROM tasks t
WHERE t.llm_profile_id=$1
   OR t.active_llm_profile_id=$1
   OR EXISTS (
       SELECT 1 FROM task_llm_profiles x
       WHERE x.task_id=t.id AND x.profile_id=$1
   )
	UNION ALL
	SELECT 'agent', a.id FROM agents a WHERE a.llm_profile_id=$1
	UNION ALL
	SELECT 'conversation', c.id FROM conversations c WHERE c.llm_profile_id=$1
) refs
ORDER BY ref_kind, ref_id`, id)
	if err != nil {
		return false, err
	}
	for rows.Next() {
		var (
			kind  string
			rowID int64
		)
		if err := rows.Scan(&kind, &rowID); err != nil {
			rows.Close()
			return false, err
		}
		locked := false
		switch kind {
		case "task":
			_, locked = lockedTasks[rowID]
		case "agent":
			_, locked = lockedAgents[rowID]
		case "conversation":
			_, locked = lockedConversations[rowID]
		}
		if !locked {
			rows.Close()
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}

	rows, err = tx.QueryContext(ctx, `SELECT x.task_id, x.position, COALESCE(t.active_llm_profile_id=$1, false)
FROM task_llm_profiles x
JOIN tasks t ON t.id=x.task_id
WHERE x.profile_id=$1
ORDER BY x.task_id`, id)
	if err != nil {
		return false, err
	}
	var affected []affectedTask
	for rows.Next() {
		var task affectedTask
		if err := rows.Scan(&task.id, &task.position, &task.wasActive); err != nil {
			rows.Close()
			return false, err
		}
		affected = append(affected, task)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM llm_profiles WHERE id=$1`, id); err != nil {
		return false, err
	}
	// Only a successor after the deleted cursor is eligible. If there is none,
	// clear the explicit chain so the task falls back to its Agent/global provider;
	// profiles before a manually selected cursor must never be revived.
	for _, task := range affected {
		if !task.wasActive {
			if _, err := tx.ExecContext(ctx, `UPDATE tasks SET llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, task.id); err != nil {
				return false, err
			}
			continue
		}
		var next int64
		err := tx.QueryRowContext(ctx, `SELECT profile_id FROM task_llm_profiles
WHERE task_id=$1 AND position>$2 AND status='ready'
ORDER BY position
LIMIT 1`, task.id, task.position).Scan(&next)
		if err != nil && err != sql.ErrNoRows {
			return false, err
		}
		if err == sql.ErrNoRows {
			if _, err := tx.ExecContext(ctx, `DELETE FROM task_llm_profiles WHERE task_id=$1`, task.id); err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE tasks
SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, task.id); err != nil {
				return false, err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tasks
SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, task.id, next); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return false, nil
}

func lockProfileReferenceRows(ctx context.Context, tx *sql.Tx, query string, profileID int64) (map[int64]struct{}, error) {
	rows, err := tx.QueryContext(ctx, query, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	locked := make(map[int64]struct{})
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		locked[id] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return locked, nil
}

// SetActiveProfile makes one profile the global default (single-default invariant).
func (d *DB) SetActiveProfile(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE llm_profiles SET is_default=false WHERE is_default`); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE llm_profiles SET is_default=true WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrLLMProfileNotFound
	}
	return tx.Commit()
}

// ---------- Agents / prompts ----------

type Agent struct {
	ID               int64  `json:"id"`
	Key              string `json:"key"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Role             string `json:"role"`
	Builtin          bool   `json:"builtin"`
	Enabled          bool   `json:"enabled"`
	LLMProfileID     *int64 `json:"llm_profile_id"`    // bound LLM profile; nil = follow the task/conversation pin, then fall back to the globally active one
	MaxTurns         int    `json:"max_turns"`         // max turns per run; 0 = unlimited
	RunSecs          int    `json:"run_seconds"`       // worker per-run wall-clock limit (seconds); 0 = unlimited
	WebSearch        bool   `json:"web_search"`        // whether web search is enabled (gated by the system-wide switch)
	InteractiveShell bool   `json:"interactive_shell"` // whether the interactive shell is enabled (persistent PTY session tool family)
	WrapupPrompt     string `json:"wrapup_prompt"`     // wrap-up prompt (settlement prompt on timeout/step exhaustion); empty = use the built-in code default
	WrapupMaxTurns   int    `json:"wrapup_max_turns"`  // the wrap-up phase's own turn budget; 0 = use the built-in code default (per agent)
	// Task-level timeout wrap-up prompt (a separate set from per-run; only used by
	// worker/planner); empty/0 = use the built-in code default.
	TaskTimeoutWrapupPrompt   string `json:"task_timeout_wrapup_prompt"`
	TaskTimeoutWrapupMaxTurns int    `json:"task_timeout_wrapup_max_turns"`
	// P3 trigger post-processing policy (only meaningful for custom agents):
	// TriggerRunMode  serial|parallel — serial queueing / each trigger spawns its own concurrent conversation
	// TriggerMergeMode by_task|all|none — serial only: merge by task / merge all / no merge
	// TriggerMaxParallel — per-agent concurrency cap for parallel only; 0 = unlimited
	TriggerRunMode     string `json:"trigger_run_mode"`
	TriggerMergeMode   string `json:"trigger_merge_mode"`
	TriggerMaxParallel int    `json:"trigger_max_parallel"`
}

const agentCols = `id,key,name,COALESCE(description,''),role,builtin,enabled,COALESCE(max_turns,0),COALESCE(run_seconds,1200),COALESCE(web_search,false),COALESCE(interactive_shell,false),COALESCE(wrapup_prompt,''),COALESCE(wrapup_max_turns,0),COALESCE(task_timeout_wrapup_prompt,''),COALESCE(task_timeout_wrapup_max_turns,0),COALESCE(trigger_run_mode,'serial'),COALESCE(trigger_merge_mode,'all'),COALESCE(trigger_max_parallel,5),llm_profile_id`

func scanAgent(sc interface{ Scan(...any) error }) (*Agent, error) {
	var a Agent
	var prof sql.NullInt64 // llm_profile_id is nullable: NULL when unbound
	err := sc.Scan(&a.ID, &a.Key, &a.Name, &a.Description, &a.Role, &a.Builtin, &a.Enabled, &a.MaxTurns, &a.RunSecs, &a.WebSearch, &a.InteractiveShell, &a.WrapupPrompt, &a.WrapupMaxTurns, &a.TaskTimeoutWrapupPrompt, &a.TaskTimeoutWrapupMaxTurns, &a.TriggerRunMode, &a.TriggerMergeMode, &a.TriggerMaxParallel, &prof)
	if err == nil && prof.Valid {
		v := prof.Int64
		a.LLMProfileID = &v
	}
	return &a, err
}

func (d *DB) ListAgents() ([]*Agent, error) {
	return queryList(d, func(rows *sql.Rows) (*Agent, error) {
		a, err := scanAgent(rows)
		if err != nil {
			return a, err
		}
		return a, nil
	}, `SELECT `+agentCols+` FROM agents ORDER BY id`)
}

func (d *DB) GetAgentByKey(key string) (*Agent, error) {
	a, err := scanAgent(d.QueryRow(`SELECT `+agentCols+` FROM agents WHERE key=$1`, key))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// AgentBindingCounts returns per-agent binding counts in a few grouped queries
// (NO N+1): visible MCP servers and skills keyed by agent id, and bound tools
// keyed by agent key (tools.agents is a JSONB array of agent keys). Missing keys
// mean zero. Used to show "MCP N · Skill N · Tool N" on the agent cards.
func (d *DB) AgentBindingCounts() (mcp map[int64]int, skill map[int64]int, tools map[string]int, err error) {
	mcp, skill, tools = map[int64]int{}, map[int64]int{}, map[string]int{}
	byID := func(q string, into map[int64]int) error {
		rows, e := d.Query(q)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var n int
			if e := rows.Scan(&id, &n); e != nil {
				return e
			}
			into[id] = n
		}
		return rows.Err()
	}
	if err = byID(`SELECT agent_id, count(DISTINCT resource_id) FROM agent_visibility WHERE resource_kind='mcp' AND mcp_tool_name='' AND enabled GROUP BY agent_id`, mcp); err != nil {
		return
	}
	if err = byID(`SELECT agent_id, count(*) FROM agent_skill_visibility WHERE enabled GROUP BY agent_id`, skill); err != nil {
		return
	}
	rows, e := d.Query(`SELECT elem, count(*) FROM tools, jsonb_array_elements_text(agents) AS elem GROUP BY elem`)
	if e != nil {
		err = e
		return
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if e := rows.Scan(&k, &n); e != nil {
			err = e
			return
		}
		tools[k] = n
	}
	err = rows.Err()
	return
}

// CreateAgent inserts a custom (builtin=false) conversational agent with role
// 'assistant'. Returns the new row. Callers validate key/name upstream; the DB
// enforces key charset + uniqueness and the role check constraint.
func (d *DB) CreateAgent(key, name, description string) (*Agent, error) {
	a, err := scanAgent(d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled)
VALUES ($1, $2, NULLIF($3,''), 'assistant', false, true)
RETURNING `+agentCols, key, name, description))
	if err != nil {
		return nil, err
	}
	return a, nil
}

// UpdateAgentMeta updates a custom agent's display name + description. Built-in
// agents are left untouched (guarded by the caller / the builtin flag).
func (d *DB) UpdateAgentMeta(key, name, description string) error {
	_, err := d.Exec(`UPDATE agents SET name=$2, description=NULLIF($3,'') WHERE key=$1 AND builtin=false`, key, name, description)
	return err
}

// DeleteAgent removes a custom agent. Built-in agents are protected by the
// builtin=false guard. agent_prompts / agent_prompt_vars / visibility rows cascade
// via FK; tools.agents bindings for the key are cleaned by the caller.
func (d *DB) DeleteAgent(key string) error {
	_, err := d.Exec(`DELETE FROM agents WHERE key=$1 AND builtin=false`, key)
	return err
}

// SetAgentMaxTurns updates an agent's max_turns (0 = unlimited).
func (d *DB) SetAgentMaxTurns(key string, maxTurns int) error {
	if maxTurns < 0 {
		maxTurns = 0
	}
	_, err := d.Exec(`UPDATE agents SET max_turns=$1 WHERE key=$2`, maxTurns, key)
	return err
}

// SetAgentLLMProfile binds an agent to a specific LLM profile (id != nil), or clears
// the binding (id == nil) so the agent follows the task/conversation pin, else the
// global active profile. Precedence at runtime: agent binding → task/conv pin → active.
func (d *DB) SetAgentLLMProfile(key string, id *int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// DeleteProfile locks reference rows before the profile row. Keep the same
	// order here so a concurrent rebind cannot form a child/profile deadlock.
	var agentID int64
	if err := tx.QueryRow(`SELECT id FROM agents WHERE key=$1 FOR UPDATE`, key).Scan(&agentID); err != nil {
		if err == sql.ErrNoRows {
			// Preserve the previous UPDATE semantics: an unknown key is a no-op.
			return tx.Commit()
		}
		return err
	}
	if err := lockLLMProfileForReference(tx, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE agents SET llm_profile_id=$1 WHERE id=$2`, id, agentID); err != nil {
		return err
	}
	return tx.Commit()
}

// lockLLMProfileForReference makes the profile side of the shared lock-order
// protocol explicit. Callers must already own the referencing child row.
func lockLLMProfileForReference(tx *sql.Tx, profileID *int64) error {
	if profileID == nil {
		return nil
	}
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM llm_profiles WHERE id=$1 FOR KEY SHARE`, *profileID).Scan(&lockedID); err != nil {
		if err == sql.ErrNoRows {
			return ErrLLMProfileNotFound
		}
		return err
	}
	return nil
}

// SetAgentWebSearch toggles whether an agent uses network search (still gated by
// the global web-search master switch + backend/key config).
func (d *DB) SetAgentWebSearch(key string, on bool) error {
	_, err := d.Exec(`UPDATE agents SET web_search=$1 WHERE key=$2`, on, key)
	return err
}

// SetAgentInteractiveShell toggles whether an agent gets the interactive shell
// (persistent PTY session) tool family + Bash prompt linkage (see
// docs/interactive-shell-design.md §14.2).
func (d *DB) SetAgentInteractiveShell(key string, on bool) error {
	_, err := d.Exec(`UPDATE agents SET interactive_shell=$1 WHERE key=$2`, on, key)
	return err
}

// SetAgentWrapupPrompt stores an agent's wrap-up (settlement) prompt. Empty string
// means "use the code built-in default" — resolved at runtime by resolveWrapup.
func (d *DB) SetAgentWrapupPrompt(key, prompt string) error {
	_, err := d.Exec(`UPDATE agents SET wrapup_prompt=$1 WHERE key=$2`, prompt, key)
	return err
}

// SetAgentWrapupMaxTurns stores the wrap-up phase's own turn budget. 0 means "use
// the code built-in default" — resolved at runtime by resolveWrapupTurns.
func (d *DB) SetAgentWrapupMaxTurns(key string, n int) error {
	_, err := d.Exec(`UPDATE agents SET wrapup_max_turns=$1 WHERE key=$2`, n, key)
	return err
}

// SetAgentTaskTimeoutWrapup stores an agent's task-timeout wrap-up prompt (empty =
// use code built-in default; only worker/planner have one) and its turn budget
// (0 = default). Resolved at runtime by resolveTaskTimeoutWrapup / …Turns.
func (d *DB) SetAgentTaskTimeoutWrapup(key, prompt string, maxTurns int) error {
	_, err := d.Exec(`UPDATE agents SET task_timeout_wrapup_prompt=$1, task_timeout_wrapup_max_turns=$2 WHERE key=$3`, prompt, maxTurns, key)
	return err
}

// SetAgentRunSeconds updates an agent's run_seconds wall-clock budget (0 = unlimited).
func (d *DB) SetAgentRunSeconds(key string, runSecs int) error {
	if runSecs < 0 {
		runSecs = 0
	}
	_, err := d.Exec(`UPDATE agents SET run_seconds=$1 WHERE key=$2`, runSecs, key)
	return err
}

// SetAgentTriggerBehavior stores an agent's P3 trigger post-processing policy:
// runMode(serial|parallel) / mergeMode(by_task|all|none) / maxParallel (for parallel; 0 = unlimited).
// Enums are whitelist-validated; invalid values fall back to defaults, so dirty
// data cannot throw off the scheduling pump.
func (d *DB) SetAgentTriggerBehavior(key, runMode, mergeMode string, maxParallel int) error {
	switch runMode {
	case "serial", "parallel":
	default:
		runMode = "serial"
	}
	switch mergeMode {
	case "by_task", "all", "none":
	default:
		mergeMode = "by_task"
	}
	if maxParallel < 0 {
		maxParallel = 0
	}
	_, err := d.Exec(`UPDATE agents SET trigger_run_mode=$1, trigger_merge_mode=$2, trigger_max_parallel=$3 WHERE key=$4`,
		runMode, mergeMode, maxParallel, key)
	return err
}

type PromptVar struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Example     string `json:"example"`
	Source      string `json:"source"`
}

func (d *DB) PromptVars(agentID int64) ([]PromptVar, error) {
	return queryList(d, func(rows *sql.Rows) (PromptVar, error) {
		var v PromptVar
		err := rows.Scan(&v.Name, &v.Description, &v.Example, &v.Source)
		return v, err
	}, `SELECT var_name,COALESCE(description,''),COALESCE(example,''),source FROM agent_prompt_vars WHERE agent_id=$1 ORDER BY var_name`, agentID)
}

// CurrentPrompt returns the agent's active template text ("" if none set yet).
func (d *DB) CurrentPrompt(agentID int64) (string, error) {
	var tmpl sql.NullString
	err := d.QueryRow(`SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1`, agentID).Scan(&tmpl)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return tmpl.String, err
}

// SeedPromptIfEmpty writes the code-default template as the agent's first prompt
// version ONLY when it has none yet (current_prompt_id IS NULL). Mirrors
// SeedTool's first-insert-only philosophy: a user's edited prompt is never
// clobbered on restart. Idempotent — a no-op once any version exists.
func (d *DB) SeedPromptIfEmpty(agentID int64, tmpl string) error {
	var cur sql.NullInt64
	if err := d.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1`, agentID).Scan(&cur); err != nil {
		return err
	}
	if cur.Valid {
		return nil // already seeded or user-edited → leave it
	}
	_, err := d.SavePrompt(agentID, tmpl, "built-in default", "system")
	return err
}

// ResetPromptToDefault appends the code-default template as a new version and
// points current at it — the explicit "restore to built-in default" action.
func (d *DB) ResetPromptToDefault(agentID int64, tmpl string) (int, error) {
	return d.SavePrompt(agentID, tmpl, "restore to built-in default", "system")
}

// SavePrompt appends a new version and points current_prompt_id at it.
func (d *DB) SavePrompt(agentID int64, template, note, by string) (int, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var ver int
	if err := tx.QueryRow(`SELECT COALESCE(max(version),0)+1 FROM agent_prompts WHERE agent_id=$1`, agentID).Scan(&ver); err != nil {
		return 0, err
	}
	var pid int64
	if err := tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by) VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,'')) RETURNING id`,
		agentID, ver, template, note, by).Scan(&pid); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID); err != nil {
		return 0, err
	}
	return ver, tx.Commit()
}

type PromptVersion struct {
	Version   int       `json:"version"`
	Template  string    `json:"template_text"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"ts"`
}

func (d *DB) ListPromptVersions(agentID int64) ([]PromptVersion, error) {
	return queryList(d, func(rows *sql.Rows) (PromptVersion, error) {
		var v PromptVersion
		err := rows.Scan(&v.Version, &v.Template, &v.Note, &v.CreatedAt)
		return v, err
	}, `SELECT version,template_text,COALESCE(note,''),created_at FROM agent_prompts WHERE agent_id=$1 ORDER BY version DESC`, agentID)
}

// ---------- MCP servers ----------

type MCPServer struct {
	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	Transport      string          `json:"transport"`
	Command        string          `json:"command,omitempty"`
	Args           json.RawMessage `json:"args"`
	Env            json.RawMessage `json:"env"`
	URL            string          `json:"url,omitempty"`
	Enabled        bool            `json:"enabled"`
	Insecure       bool            `json:"insecure"`          // http: skip TLS cert verification (self-signed servers, issue #108)
	TimeoutSeconds int             `json:"timeout_seconds"`   // http: per-request timeout in seconds; 0 = default 120
	CACert         string          `json:"ca_cert,omitempty"` // http/sse: PEM root CA for an operator-owned endpoint
	// EagerSchema puts this server's tool schemas in the prompt from the start
	// instead of withholding them until they are searched for (default false,
	// the pre-existing deferred behaviour). Skill-gated servers stay deferred.
	EagerSchema    bool       `json:"eager_schema,omitempty"`
	AuthScheme     string     `json:"auth_scheme,omitempty"`
	AuthHeader     string     `json:"auth_header,omitempty"`
	LastConnectAt  *time.Time `json:"last_connect_at,omitempty"`
	LastConnectOK  *bool      `json:"last_connect_ok,omitempty"`
	LastConnectErr *string    `json:"last_connect_err,omitempty"`
	LastConnectMs  *int64     `json:"last_connect_ms,omitempty"` // latency of the last connect attempt
	UpdatedAt      time.Time  `json:"updated_at,omitempty"`      // configuration revision (row trigger); fences stale health writes
	Tools          []string   `json:"tools,omitempty"`           // cached tool names (mcp_tools_cache)
}

func (d *DB) ListMCP() ([]*MCPServer, error) {
	return d.ListMCPContext(context.Background())
}

// ListMCPContext is ListMCP bounded by ctx, so a disconnected caller does not
// leave the queries running.
func (d *DB) ListMCPContext(ctx context.Context) ([]*MCPServer, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,name,transport,COALESCE(command,''),args,env,COALESCE(url,''),enabled,insecure,COALESCE(timeout_seconds,120),last_connect_at,last_connect_ok,last_connect_err,last_connect_ms,COALESCE(ca_cert,''),eager_schema,COALESCE(auth_scheme,''),COALESCE(auth_header,''),updated_at FROM mcp_servers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var out []*MCPServer
	for rows.Next() {
		var m MCPServer
		var args, env []byte
		if err := rows.Scan(&m.ID, &m.Name, &m.Transport, &m.Command, &args, &env, &m.URL, &m.Enabled, &m.Insecure, &m.TimeoutSeconds, &m.LastConnectAt, &m.LastConnectOK, &m.LastConnectErr, &m.LastConnectMs, &m.CACert, &m.EagerSchema, &m.AuthScheme, &m.AuthHeader, &m.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		plainEnv, err := openSecret(colMCPEnv, string(env))
		if err != nil {
			rows.Close()
			return nil, err
		}
		m.Args, m.Env = json.RawMessage(args), json.RawMessage(plainEnv)
		out = append(out, &m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close() // free the connection before the tool-cache query below
	if len(out) == 0 {
		return out, nil
	}
	// Attach each server's cached tool names in one query (best-effort; empty
	// until discovered). The old per-server query made ListMCP an N+1 that ran
	// on every agent run.
	byID := make(map[int64]*MCPServer, len(out))
	for _, m := range out {
		byID[m.ID] = m
	}
	trows, terr := d.QueryContext(ctx, `SELECT server_id, tool_name FROM mcp_tools_cache ORDER BY server_id, tool_name`)
	if terr != nil {
		return out, nil
	}
	defer trows.Close()
	for trows.Next() {
		var id int64
		var name string
		if err := trows.Scan(&id, &name); err != nil {
			return out, nil
		}
		if m := byID[id]; m != nil {
			m.Tools = append(m.Tools, name)
		}
	}
	return out, nil
}

// MCPToolNames returns the cached tool names for a server (empty until discovered).
func (d *DB) MCPToolNames(serverID int64) ([]string, error) {
	return queryList(d, scanString, `SELECT tool_name FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`, serverID)
}

// MCPTool is one cached tool of an MCP server (name, description, schema).
type MCPTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema,omitempty"`
}

// MCPToolsDetailed returns the cached tools (name, description, schema) for a server.
func (d *DB) MCPToolsDetailed(serverID int64) ([]MCPTool, error) {
	return queryList(d, func(rows *sql.Rows) (MCPTool, error) {
		var t MCPTool
		var schema string
		if err := rows.Scan(&t.Name, &t.Description, &schema); err != nil {
			return t, err
		}
		if strings.TrimSpace(schema) != "" {
			t.Schema = json.RawMessage(schema)
		}
		return t, nil
	}, `SELECT tool_name, COALESCE(description,''), COALESCE(schema::text,'') FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`, serverID)
}

// SaveMCPTools replaces the cached tool list for a server (called after
// discovery). Rows of tools that still exist are upserted before the removed
// ones are deleted, so a refresh that supplies only names and descriptions keeps
// the cached input schema (its COALESCE has a row to fall back on).
func (d *DB) SaveMCPTools(serverID int64, tools []MCPTool) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := replaceMCPToolCache(tx, serverID, tools); err != nil {
		return err
	}
	return tx.Commit()
}

// PublishMCPDiscovery records a successful discovery (health ok + tool cache)
// only if the server row still carries the configuration revision the
// discovery connected with. The revision check and both writes are one
// transaction, so an operator edit landing mid-discovery cannot resurrect the
// old endpoint's tools or health under the new configuration. Reports false
// when the revision no longer matches (edited or deleted since).
func (d *DB) PublishMCPDiscovery(id int64, updatedAt time.Time, tools []MCPTool) (bool, error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE mcp_servers
		SET last_connect_at = now(), last_connect_ok = true, last_connect_err = NULL, last_connect_ms = NULL
		WHERE id = $1 AND updated_at = $2`, id, updatedAt)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, nil
	}
	if err := replaceMCPToolCache(tx, id, tools); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// SaveMCPToolsAt replaces the cached tool list only if the server row still
// carries the configuration revision the caller read: a late assembly result
// for an old endpoint must not overwrite the new endpoint's cache. Reports
// false when the revision no longer matches (edited or deleted since).
func (d *DB) SaveMCPToolsAt(serverID int64, updatedAt time.Time, tools []MCPTool) (bool, error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var current time.Time
	if err := tx.QueryRow(`SELECT updated_at FROM mcp_servers WHERE id=$1 FOR UPDATE`, serverID).Scan(&current); err != nil {
		if err == sql.ErrNoRows {
			return false, nil
		}
		return false, err
	}
	if !current.Equal(updatedAt) {
		return false, nil
	}
	if err := replaceMCPToolCache(tx, serverID, tools); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func replaceMCPToolCache(tx *sql.Tx, serverID int64, tools []MCPTool) error {
	keep := make(map[string]bool, len(tools))
	for _, t := range tools {
		keep[t.Name] = true
		schema := ""
		if len(t.Schema) > 0 {
			schema = string(t.Schema)
		}
		if _, err := tx.Exec(`INSERT INTO mcp_tools_cache(server_id, tool_name, description, schema) VALUES ($1,$2,$3,NULLIF($4,'')::jsonb)
ON CONFLICT (server_id, tool_name) DO UPDATE SET description=EXCLUDED.description, schema=COALESCE(EXCLUDED.schema, mcp_tools_cache.schema)`, serverID, t.Name, t.Description, schema); err != nil {
			return err
		}
	}
	rows, err := tx.Query(`SELECT tool_name FROM mcp_tools_cache WHERE server_id=$1`, serverID)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		if !keep[name] {
			stale = append(stale, name)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, name := range stale {
		if _, err := tx.Exec(`DELETE FROM mcp_tools_cache WHERE server_id=$1 AND tool_name=$2`, serverID, name); err != nil {
			return err
		}
	}
	return nil
}

// UpdateMCPHealth records the outcome of one connect attempt. The attempt
// timestamp always advances (the UI and the health TTL must see the latest
// probe even when the outcome repeats), and the latency of an earlier timed
// probe is cleared: it does not describe this attempt.
func (d *DB) UpdateMCPHealth(id int64, ok bool, errMsg string) error {
	_, err := d.Exec(`UPDATE mcp_servers
		SET last_connect_at = now(), last_connect_ok = $2, last_connect_err = NULLIF($3, ''), last_connect_ms = NULL
		WHERE id = $1`,
		id, ok, errMsg)
	return err
}

// UpdateMCPHealthTimed is UpdateMCPHealth plus the attempt latency, so an
// operator can tell a slow server from a hanging one.
func (d *DB) UpdateMCPHealthTimed(id int64, ok bool, errMsg string, latency time.Duration) error {
	_, err := d.Exec(`UPDATE mcp_servers
		SET last_connect_at = now(), last_connect_ok = $2, last_connect_err = NULLIF($3, ''), last_connect_ms = $4
		WHERE id = $1`,
		id, ok, errMsg, latency.Milliseconds())
	return err
}

// UpdateMCPHealthTimedAt is UpdateMCPHealthTimed fenced on the configuration
// revision the probe connected with: an edit that landed while the probe ran
// changes updated_at, so the stale outcome is dropped instead of being
// recorded against the new configuration. Reports whether the write applied.
func (d *DB) UpdateMCPHealthTimedAt(id int64, updatedAt time.Time, ok bool, errMsg string, latency time.Duration) (bool, error) {
	res, err := d.Exec(`UPDATE mcp_servers
		SET last_connect_at = now(), last_connect_ok = $3, last_connect_err = NULLIF($4, ''), last_connect_ms = $5
		WHERE id = $1 AND updated_at = $2`,
		id, updatedAt, ok, errMsg, latency.Milliseconds())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// UpdateMCPHealthAt is UpdateMCPHealth fenced on the configuration revision,
// clearing any earlier latency like UpdateMCPHealth does.
func (d *DB) UpdateMCPHealthAt(id int64, updatedAt time.Time, ok bool, errMsg string) (bool, error) {
	res, err := d.Exec(`UPDATE mcp_servers
		SET last_connect_at = now(), last_connect_ok = $3, last_connect_err = NULLIF($4, ''), last_connect_ms = NULL
		WHERE id = $1 AND updated_at = $2`,
		id, updatedAt, ok, errMsg)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// mcpServerNameRE matches the runner's container-name constraint
// (sandbox/mcp.go mcpNameRE): a name the panel accepts must also be usable when
// the MCP runs in a task container.
var mcpServerNameRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// ValidateMCPServerName rejects a name the runner cannot turn into a container
// label, so a save fails at the panel instead of at task time.
func ValidateMCPServerName(name string) error {
	if !mcpServerNameRE.MatchString(name) {
		return fmt.Errorf("mcp name %q must match ^[a-zA-Z0-9_-]{1,64}$", name)
	}
	return nil
}

// prepareMCP normalizes and seals the fields every MCP save writes.
func prepareMCP(m *MCPServer) (args, env string, timeout int, err error) {
	if err := ValidateMCPServerName(m.Name); err != nil {
		return "", "", 0, err
	}
	// A CA the operator pasted is validated here, so a malformed PEM fails at
	// save time instead of as an opaque TLS error at connect time.
	m.CACert = strings.TrimSpace(m.CACert)
	if m.CACert != "" {
		if pool := x509.NewCertPool(); !pool.AppendCertsFromPEM([]byte(m.CACert)) {
			return "", "", 0, fmt.Errorf("ca_cert contains no valid PEM certificate")
		}
	}
	args, env = string(m.Args), string(m.Env)
	if args == "" {
		args = "[]"
	}
	if env == "" {
		env = "{}"
	}
	env, err = sealSecret(colMCPEnv, env)
	if err != nil {
		return "", "", 0, err
	}
	timeout = m.TimeoutSeconds
	if timeout <= 0 {
		timeout = 120
	}
	return args, env, timeout, nil
}

func (d *DB) SaveMCP(m *MCPServer) (int64, error) {
	return d.SaveMCPResetting(m, false)
}

// SaveMCPResetting saves an MCP server and, when reset is set, clears its
// cached health and tools in the same transaction so a discovery that publishes
// against the just-saved revision cannot leave state the reset would delete.
func renameMCPVisibilityTx(tx *sql.Tx, serverID int64, oldName, newName string) error {
	if oldName == "" || newName == "" || oldName == newName {
		return nil
	}
	oldPrefix := "mcp__" + oldName + "__"
	newPrefix := "mcp__" + newName + "__"
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(oldPrefix)
	if _, err := tx.Exec(`UPDATE agent_visibility
SET mcp_tool_name = $2 || substring(mcp_tool_name FROM length($1) + 1)
WHERE resource_kind='mcp' AND resource_id=$3
  AND mcp_tool_name LIKE ($4 || '%') ESCAPE '\'`, oldPrefix, newPrefix, serverID, escaped); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE mcp_tools_cache
SET tool_name = $2 || substring(tool_name FROM length($1) + 1)
WHERE server_id=$3
  AND tool_name LIKE ($4 || '%') ESCAPE '\'`, oldPrefix, newPrefix, serverID, escaped)
	return err
}

func (d *DB) SaveMCPResetting(m *MCPServer, reset bool) (int64, error) {
	args, env, timeout, err := prepareMCP(m)
	if err != nil {
		return 0, err
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	id := m.ID
	var oldName string
	if m.ID == 0 {
		if err := tx.QueryRow(`INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled,insecure,timeout_seconds,ca_cert,eager_schema,auth_scheme,auth_header) VALUES ($1,$2,NULLIF($3,''),$4,$5,NULLIF($6,''),$7,$8,$9,NULLIF($10,''),$11,NULLIF($12,''),NULLIF($13,'')) RETURNING id`,
			m.Name, m.Transport, m.Command, args, env, m.URL, m.Enabled, m.Insecure, timeout, m.CACert, m.EagerSchema, m.AuthScheme, m.AuthHeader).Scan(&id); err != nil {
			return 0, err
		}
	} else {
		if err := tx.QueryRow(`SELECT name FROM mcp_servers WHERE id=$1 FOR UPDATE`, m.ID).Scan(&oldName); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE mcp_servers SET name=$1,transport=$2,command=NULLIF($3,''),args=$4,env=$5,url=NULLIF($6,''),enabled=$7,insecure=$8,timeout_seconds=$9,ca_cert=NULLIF($10,''),eager_schema=$11,auth_scheme=NULLIF($12,''),auth_header=NULLIF($13,'') WHERE id=$14`,
			m.Name, m.Transport, m.Command, args, env, m.URL, m.Enabled, m.Insecure, timeout, m.CACert, m.EagerSchema, m.AuthScheme, m.AuthHeader, m.ID); err != nil {
			return 0, err
		}
		if err := renameMCPVisibilityTx(tx, m.ID, oldName, m.Name); err != nil {
			return 0, err
		}
	}
	if reset {
		if err := resetMCPStateTx(tx, id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// SaveMCPAt updates an existing row only if its configuration revision still
// equals revision, the value the caller read. A caller that preserves omitted
// fields from that read must not write them back over a newer edit: reports
// false instead (the row was changed or deleted since).
func (d *DB) SaveMCPAt(m *MCPServer, revision time.Time) (bool, error) {
	return d.SaveMCPAtResetting(m, revision, false)
}

// SaveMCPAtResetting is SaveMCPAt and, when reset is set, clears the cached
// health and tools in the same transaction as the fenced update. The reset is
// conditioned on the same revision check, so it cannot delete state published
// by a discovery for the configuration just saved in a gap after commit.
func (d *DB) SaveMCPAtResetting(m *MCPServer, revision time.Time, reset bool) (bool, error) {
	if m.ID == 0 {
		return false, fmt.Errorf("mcp id is required")
	}
	args, env, timeout, err := prepareMCP(m)
	if err != nil {
		return false, err
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var oldName string
	if err := tx.QueryRow(`SELECT name FROM mcp_servers WHERE id=$1 AND updated_at=$2 FOR UPDATE`, m.ID, revision).Scan(&oldName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	res, err := tx.Exec(`UPDATE mcp_servers SET name=$1,transport=$2,command=NULLIF($3,''),args=$4,env=$5,url=NULLIF($6,''),enabled=$7,insecure=$8,timeout_seconds=$9,ca_cert=NULLIF($10,''),eager_schema=$11,auth_scheme=NULLIF($12,''),auth_header=NULLIF($13,'') WHERE id=$14 AND updated_at=$15`,
		m.Name, m.Transport, m.Command, args, env, m.URL, m.Enabled, m.Insecure, timeout, m.CACert, m.EagerSchema, m.AuthScheme, m.AuthHeader, m.ID, revision)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	if err := renameMCPVisibilityTx(tx, m.ID, oldName, m.Name); err != nil {
		return false, err
	}
	if reset {
		if err := resetMCPStateTx(tx, m.ID); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func resetMCPStateTx(tx *sql.Tx, id int64) error {
	if _, err := tx.Exec(`UPDATE mcp_servers SET last_connect_at=NULL, last_connect_ok=NULL, last_connect_err=NULL, last_connect_ms=NULL WHERE id=$1`, id); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM mcp_tools_cache WHERE server_id=$1`, id)
	return err
}

// ResetMCPState clears a server's last connect outcome and cached tools when
// its configuration changed, so a stale "ok" or tool list cannot outlive an
// edit. Discovery repopulates the cache.
func (d *DB) ResetMCPState(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := resetMCPStateTx(tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) DeleteMCP(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ---------- Skill visibility (agent × skill_name) ----------

// AgentSkillNames returns the skill directory names visible to an agent.
func (d *DB) AgentSkillNames(agentID int64) ([]string, error) {
	return queryList(d, scanString, `SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled ORDER BY skill_name`, agentID)
}

// SkillAgents returns the agent IDs that can see a skill.
func (d *DB) SkillAgents(skillName string) ([]int64, error) {
	return queryList(d, scanInt64, `SELECT agent_id FROM agent_skill_visibility WHERE skill_name=$1 AND enabled`, skillName)
}

// SetAgentSkillVisibility replaces all skill visibility for an agent.
//
// Rows are disabled rather than deleted. Every read path filters on `enabled`, so
// the visible set is unchanged, but the row survives as the record of an explicit
// decision: seedBuiltinSkillVisibility is insert-if-absent, so a deleted row would
// read as "never seeded" on the next start and the builtin skill would come back.
// DeleteSkillVisibility is the one place that still deletes, because there the
// skill itself is gone from disk.
func (d *DB) SetAgentSkillVisibility(agentID int64, names []string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE agent_skill_visibility SET enabled=false WHERE agent_id=$1`, agentID); err != nil {
		return err
	}
	for _, name := range names {
		if _, err := tx.Exec(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`, agentID, name); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ToggleSkillVisibility sets one (agent, skill_name) visibility on/off.
//
// Turning a skill off writes enabled=false instead of removing the row, including
// when no row exists yet: "explicitly off" and "never seeded" must not look the
// same to an insert-if-absent seed, or the builtin skill is resurrected on the
// next start.
func (d *DB) ToggleSkillVisibility(agentID int64, skillName string, on bool) error {
	if on {
		_, err := d.Exec(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`, agentID, skillName)
		return err
	}
	_, err := d.Exec(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,false)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=false`, agentID, skillName)
	return err
}

// DeleteSkillVisibility removes all visibility rows for a skill (called on skill delete).
func (d *DB) DeleteSkillVisibility(skillName string) error {
	_, err := d.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name=$1`, skillName)
	return err
}

// ---------- Visibility (agent × mcp) ----------

// AgentVisible returns the resource ids of a kind visible to an agent. Only
// the server-level row decides visibility: per-tool MCP overrides
// (mcp_tool_name<>”) refine an already-visible server and must never keep it
// visible after the operator turned the server off.
func (d *DB) AgentVisible(agentID int64, kind string) ([]int64, error) {
	return queryList(d, scanInt64, `SELECT resource_id FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND enabled AND mcp_tool_name=''`, agentID, kind)
}

// ResourceAgents returns the agent ids that can see a resource (server-level
// rows only, for the same reason as AgentVisible).
func (d *DB) ResourceAgents(kind string, resourceID int64) ([]int64, error) {
	return queryList(d, scanInt64, `SELECT agent_id FROM agent_visibility WHERE resource_kind=$1 AND resource_id=$2 AND enabled AND mcp_tool_name=''`, kind, resourceID)
}

// SetAgentVisibilityKind replaces the full set of visible resources of a kind for
// an agent (agent-side bulk write). Bidirectional with the resource-side view —
// both read/write the same agent_visibility rows. Per-tool MCP overrides are a
// separate dimension (mcp_tool_name) and are preserved.
func (d *DB) SetAgentVisibilityKind(agentID int64, kind string, resourceIDs []int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND mcp_tool_name=''`, agentID, kind); err != nil {
		return err
	}
	for _, rid := range resourceIDs {
		if _, err := tx.Exec(`INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,mcp_tool_name,enabled) VALUES ($1,$2,$3,'',true)
ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`, agentID, kind, rid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ToggleVisibility sets one (agent, kind, resource) visibility on/off (idempotent).
// For MCP the row without a tool name is the server-level switch: turning it off
// must not wipe the operator's per-tool overrides.
func (d *DB) ToggleVisibility(agentID int64, kind string, resourceID int64, on bool) error {
	if on {
		_, err := d.Exec(`INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,mcp_tool_name,enabled) VALUES ($1,$2,$3,'',true)
ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`, agentID, kind, resourceID)
		return err
	}
	_, err := d.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND resource_id=$3 AND mcp_tool_name=''`, agentID, kind, resourceID)
	return err
}

// ErrStaleMCPToolName reports that a per-tool visibility override referenced an
// MCP tool name whose server prefix does not match the server's current name.
var ErrStaleMCPToolName = errors.New("mcp tool name does not match the current server name; reload and retry")

// ToggleMCPToolVisibility sets one agent's per-tool override for an MCP server.
// The override is explicit state (enabled=false is remembered), so toggling it
// back on is a real decision rather than a missing row. When toolName carries an
// mcp__ prefix it is validated against the server's current name inside the
// same transaction so a concurrent rename cannot leave a stale orphaned row.
func (d *DB) ToggleMCPToolVisibility(agentID, serverID int64, toolName string, on bool) error {
	if strings.TrimSpace(toolName) == "" {
		return fmt.Errorf("tool name is required")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var serverName string
	if err := tx.QueryRow(`SELECT name FROM mcp_servers WHERE id=$1 FOR SHARE`, serverID).Scan(&serverName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("mcp server %d not found", serverID)
		}
		return err
	}
	if strings.HasPrefix(toolName, "mcp__") && !strings.HasPrefix(toolName, "mcp__"+serverName+"__") {
		return ErrStaleMCPToolName
	}
	if _, err := tx.Exec(`INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,mcp_tool_name,enabled) VALUES ($1,'mcp',$2,$3,$4)
ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=$4`, agentID, serverID, toolName, on); err != nil {
		return err
	}
	return tx.Commit()
}

// MCPToolVisibility returns the agent's explicit per-tool overrides for one MCP
// server: tool_name -> enabled. Tools without a row stay visible by default.
func (d *DB) MCPToolVisibility(agentID, serverID int64) (map[string]bool, error) {
	rows, err := d.Query(`SELECT mcp_tool_name, enabled FROM agent_visibility
WHERE agent_id=$1 AND resource_kind='mcp' AND resource_id=$2 AND mcp_tool_name<>''`, agentID, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		var on bool
		if err := rows.Scan(&name, &on); err != nil {
			return nil, err
		}
		out[name] = on
	}
	return out, rows.Err()
}

// MCPToolOverrides lists every explicit per-tool override row for one server,
// for the management API: agent_id, tool_name, enabled.
type MCPToolOverride struct {
	AgentID  int64  `json:"agent_id"`
	ToolName string `json:"tool_name"`
	Enabled  bool   `json:"enabled"`
}

func (d *DB) ListMCPToolOverrides(serverID int64) ([]MCPToolOverride, error) {
	rows, err := d.Query(`SELECT agent_id, mcp_tool_name, enabled FROM agent_visibility
WHERE resource_kind='mcp' AND resource_id=$1 AND mcp_tool_name<>'' ORDER BY agent_id, mcp_tool_name`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MCPToolOverride{}
	for rows.Next() {
		var o MCPToolOverride
		if err := rows.Scan(&o.AgentID, &o.ToolName, &o.Enabled); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

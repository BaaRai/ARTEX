package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Machine-checked verification state of a finding (S1). Kept apart from
// findings.status, which is the human disposition. Values are validated here
// (server-side), not by a CHECK constraint, like the other findings columns.
const (
	VerificationVerified      = "verified"
	VerificationUnverified    = "unverified"
	VerificationBlocked       = "blocked"
	VerificationNotAssessed   = "not_assessed"
	VerificationFalsePositive = "false_positive"
)

// ActivityKindOOBCallback identifies an actually observed out-of-band callback.
// The activity writer, not the reporting model, supplies its metadata.
const (
	ActivityKindOOBCallback       = "oob_callback"
	ActivityKindOOBCallbackReview = "oob_callback_review"
	OOBCallbackToolDNSLog         = "dnslog"
	OOBCallbackToolBuiltin        = "oob_probe"
	OOBCallbackSourceTarget       = "target_response"
)

// OOBCallbackActivityMetadata is the DNSLog writer's evidence-linkage contract.
// Only stable identifiers participate in validation; payload contents and other
// sensitive observations remain outside this structure.
type OOBCallbackActivityMetadata struct {
	Source                 string `json:"source"`
	OOBCallback            bool   `json:"oob_callback"`
	TaskID                 int64  `json:"task_id"`
	AllocationID           string `json:"allocation_id"`
	IntentID               int64  `json:"intent_id"`
	Target                 string `json:"target"`
	PayloadClass           string `json:"payload_class"`
	LateCallback           bool   `json:"late_callback,omitempty"`
	ReviewStatus           string `json:"review_status,omitempty"`
	RecordedEventRef       string `json:"recorded_event_ref,omitempty"`
	FindingVerificationRef string `json:"finding_verification_ref,omitempty"`
	InteractionID          string `json:"interaction_id,omitempty"`
	OriginExchangeID       string `json:"origin_exchange_id,omitempty"`
	OriginHost             string `json:"origin_host,omitempty"`
	OriginMethod           string `json:"origin_method,omitempty"`
	OriginTemplate         string `json:"origin_template,omitempty"`
	OriginAmbiguous        bool   `json:"origin_ambiguous,omitempty"`
}

var (
	ErrOOBCallbackAlreadyBound       = errors.New("recorded OOB callback is already bound to another finding")
	ErrOOBCallbackNotFound           = errors.New("recorded OOB callback not found in the finding task")
	ErrOOBCallbackCorrelationChanged = errors.New("recorded OOB callback correlation changed after assessment")
)

// FindingOOBVerificationCorrelation contains server-owned graph and consumption
// linkage for one candidate callback. Activity task ownership is checked
// separately by FindingRecordedActivity.
type FindingOOBVerificationCorrelation struct {
	IntentIDs      []int64
	BoundFindingID int64
}

// FindingOOBVerificationAssetIdentity contains exactly the asset fields used by
// OOB target matching. Other asset metadata may change without invalidating the
// assessed endpoint, service, domain or IP correlation.
type FindingOOBVerificationAssetIdentity struct {
	ID     int64
	Type   string
	Domain string
	IP     string
	URL    string
}

// FindingOOBVerificationExpectation is the server-assessed correlation snapshot
// that must still hold while the callback claim transaction owns its row locks.
type FindingOOBVerificationExpectation struct {
	FindingVulnClass   string
	FindingAssetIDs    []int64
	ProducingIntentIDs []int64
	CallbackMetadata   OOBCallbackActivityMetadata
	AssetIdentities    []FindingOOBVerificationAssetIdentity // ordered by asset ID
	CallbackTool       string
	// SourceGuard revalidates a built-in OOB interaction while the durable
	// finding/activity correlation is locked. DNSLog rows are already immutable
	// server-owned records and leave this nil.
	SourceGuard func() bool
}

// FindingOOBVerificationScope reads the finding's producing-intent edges and
// whether the candidate activity has already been claimed by a finding.
func (d *DB) FindingOOBVerificationScope(findingID, activityID int64) (*FindingOOBVerificationCorrelation, error) {
	var explorationID int64
	var nodeID sql.NullInt64
	if err := d.QueryRow(`SELECT t.exploration_id, f.node_id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL
		WHERE f.id=$1`, findingID).Scan(&explorationID, &nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	out := &FindingOOBVerificationCorrelation{}
	if err := d.QueryRow(`SELECT COALESCE(verification_finding_id,0) FROM activity WHERE id=$1`, activityID).Scan(&out.BoundFindingID); err != nil {
		return nil, err
	}
	if !nodeID.Valid {
		return out, nil
	}
	rows, err := d.Query(`SELECT e.src_id
		FROM exploration_edges e
		JOIN exploration_nodes n ON n.id=e.src_id AND n.exploration_id=e.exploration_id
		WHERE e.exploration_id=$1 AND e.dst_id=$2 AND e.rel=$3 AND n.kind='intent'
		ORDER BY e.src_id`, explorationID, nodeID.Int64, RelYields)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var intentID int64
		if err := rows.Scan(&intentID); err != nil {
			return nil, err
		}
		out.IntentIDs = append(out.IntentIDs, intentID)
	}
	return out, rows.Err()
}

// ValidVerificationStatus reports whether s is a known verification state.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationVerified, VerificationUnverified, VerificationBlocked,
		VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
}

// FindingRecordedActivity reads one recorded activity only when it belongs to
// the finding's live originating task or that task's authorized direct sources.
// In particular, a globally valid activity ID from an unrelated task is not a
// valid verification reference. It reuses the source-aware activity read
// boundary rather than introducing a parallel provenance store.
func (d *DB) FindingRecordedActivity(findingID, activityID int64) (*Activity, int64, error) {
	var explorationID, taskID int64
	err := d.QueryRow(`SELECT t.exploration_id, t.id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL
		WHERE f.id=$1`, findingID).Scan(&explorationID, &taskID)
	if err == sql.ErrNoRows {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	activities, err := d.Exploration(explorationID).ActivityByIDsWithSources([]int64{activityID})
	if err != nil {
		return nil, 0, err
	}
	if len(activities) == 0 {
		return nil, 0, nil
	}
	if len(activities) != 1 {
		return nil, 0, fmt.Errorf("ambiguous recorded activity %d", activityID)
	}
	return &activities[0], taskID, nil
}

type recordedActivityScanner interface {
	Scan(dest ...any) error
}

func scanRecordedOOBActivity(scanner recordedActivityScanner) (*Activity, error) {
	var act Activity
	var nodeID sql.NullInt64
	var metadata []byte
	if err := scanner.Scan(&act.ID, &nodeID, &act.Worker, &act.Kind, &act.Tool, &act.ToolUseID,
		&act.IsError, &act.Summary, &act.Detail, &metadata, &act.CreatedAt); err != nil {
		return nil, err
	}
	if nodeID.Valid {
		act.NodeID = new(int64)
		*act.NodeID = nodeID.Int64
	}
	act.Metadata = metadata
	return &act, nil
}

// recordedOOBActivityByIdentity reuses the earliest durable record for a stable
// callback identity. The advisory lock in each writer prevents new duplicates;
// choosing the earliest row also makes pre-existing duplicate data readable.
func recordedOOBActivityByIdentity(ctx context.Context, tx *sql.Tx, explorationID int64, tool, identity string) (*Activity, error) {
	act, err := scanRecordedOOBActivity(tx.QueryRowContext(ctx, `SELECT a.id, a.node_id,
		COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), COALESCE(a.tool_use_id,''),
		a.is_error, COALESCE(a.summary,''), COALESCE(a.detail,''), a.metadata, a.created_at
		FROM activity a
		WHERE a.exploration_id=$1 AND a.tool_use_id=$2 AND a.kind IN ($3,$4) AND a.worker=$5 AND a.tool=$5
		ORDER BY a.id LIMIT 1`, explorationID, identity, ActivityKindOOBCallback, ActivityKindOOBCallbackReview, tool))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return act, err
}

// EnsureBuiltInOOBCallbackActivity durably projects one authentic interaction
// from the built-in oob store into the same claim boundary used by DNSLog. It
// creates no fact, edge, execution notification or task state change. The
// process-local interaction supplies the evidence; tool_use_id supplies a stable
// identity for safe retries after an ambiguous projection commit.
func (d *DB) EnsureBuiltInOOBCallbackActivity(ctx context.Context, findingID int64, act Activity) (*Activity, int64, error) {
	if findingID <= 0 || !strings.HasPrefix(act.ToolUseID, "builtin-oob:v1:") {
		return nil, 0, fmt.Errorf("built-in OOB callback requires a finding and stable interaction identity")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	act.Worker = OOBCallbackToolBuiltin
	act.Tool = OOBCallbackToolBuiltin
	act.Kind = ActivityKindOOBCallback
	act.IsError = false
	var out *Activity
	var findingTaskID int64
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var explorationID int64
		err := tx.QueryRowContext(ctx, `SELECT t.id, t.exploration_id
			FROM findings f JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL
			WHERE f.id=$1`, findingID).Scan(&findingTaskID, &explorationID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		existing, err := recordedOOBActivityByIdentity(ctx, tx, explorationID, OOBCallbackToolBuiltin, act.ToolUseID)
		if err != nil {
			return err
		}
		if existing != nil {
			out = existing
			return nil
		}
		if act.NodeID != nil {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2)`,
				*act.NodeID, explorationID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				act.NodeID = nil
			}
		}
		actID, createdAt, err := d.Exploration(explorationID).appendActivityCtx(ctx, tx, act)
		if err != nil {
			return err
		}
		act.ID = actID
		act.CreatedAt = createdAt
		copy := act
		out = &copy
		return nil
	})
	return out, findingTaskID, err
}

// VerifyFindingWithRecordedOOBCallback atomically claims one recorded callback
// for findingID and marks that finding verified. Repeating the same binding is
// idempotent; claiming it for another finding fails. Only the scalar claim and
// findings verification fields change: no facts, graph edges, goals or task
// execution state are created or resumed, including for late review callbacks.
func (d *DB) VerifyFindingWithRecordedOOBCallback(ctx context.Context, findingID, activityID int64, expected FindingOOBVerificationExpectation) error {
	if findingID <= 0 || activityID <= 0 {
		return fmt.Errorf("finding and activity IDs must be positive")
	}
	if expected.CallbackTool != OOBCallbackToolDNSLog && expected.CallbackTool != OOBCallbackToolBuiltin {
		return fmt.Errorf("unsupported recorded OOB callback tool %q", expected.CallbackTool)
	}
	if expected.CallbackTool == OOBCallbackToolBuiltin && expected.SourceGuard == nil {
		return fmt.Errorf("built-in OOB callback requires a live source correlation guard")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var boundFindingID, activityNodeID, findingNodeID sql.NullInt64
		var explorationID int64
		var findingVulnClass string
		var findingAssetRaw, activityMetadataRaw []byte
		err := tx.QueryRowContext(ctx, `SELECT a.verification_finding_id,
			f.vulnclass, COALESCE(f.asset_ids,'[]'::jsonb), COALESCE(a.metadata,'{}'::jsonb),
			a.node_id, t.exploration_id, f.node_id
			FROM activity a
			JOIN tasks t ON t.exploration_id=a.exploration_id AND t.deleted_at IS NULL
			JOIN findings f ON f.id=$2 AND f.task_id=t.id
			JOIN exploration_nodes fn ON fn.id=f.node_id AND fn.exploration_id=t.exploration_id AND fn.kind='finding'
			WHERE a.id=$1 AND a.kind IN ($3,$4) AND a.worker=$5 AND a.tool=$5 AND NOT a.is_error
			FOR UPDATE OF a, f, fn`, activityID, findingID, ActivityKindOOBCallback, ActivityKindOOBCallbackReview, expected.CallbackTool).
			Scan(&boundFindingID, &findingVulnClass, &findingAssetRaw, &activityMetadataRaw, &activityNodeID, &explorationID, &findingNodeID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrOOBCallbackNotFound
		}
		if err != nil {
			return err
		}
		if boundFindingID.Valid && boundFindingID.Int64 != findingID {
			return ErrOOBCallbackAlreadyBound
		}
		if expected.SourceGuard != nil && !expected.SourceGuard() {
			return ErrOOBCallbackCorrelationChanged
		}

		// The destination-node lock also serializes foreign-key checks for a new
		// producing-intent edge. If an insertion is already in flight, this statement
		// waits for it and the later edge query reads its committed result.
		// Assessment necessarily happens before this transaction. Compare its exact
		// correlation inputs while the activity and finding rows are locked, so a
		// completed class or asset-list edit cannot be verified through stale data.
		var findingAssetIDs []int64
		var callbackMetadata OOBCallbackActivityMetadata
		if json.Unmarshal(findingAssetRaw, &findingAssetIDs) != nil || json.Unmarshal(activityMetadataRaw, &callbackMetadata) != nil ||
			findingVulnClass != expected.FindingVulnClass || !slices.Equal(findingAssetIDs, expected.FindingAssetIDs) ||
			callbackMetadata != expected.CallbackMetadata || !activityNodeID.Valid || activityNodeID.Int64 != callbackMetadata.IntentID {
			return ErrOOBCallbackCorrelationChanged
		}

		// Lock and reread the producing-intent edges selected during assessment.
		// The associated intent nodes are locked as well, preventing replacement of
		// an existing correlation while this claim is in flight.
		var intentIDs []int64
		if findingNodeID.Valid {
			rows, err := tx.QueryContext(ctx, `SELECT e.src_id
				FROM exploration_edges e
				JOIN exploration_nodes n ON n.id=e.src_id AND n.exploration_id=e.exploration_id
				WHERE e.exploration_id=$1 AND e.dst_id=$2 AND e.rel=$3 AND n.kind='intent'
				ORDER BY e.src_id FOR UPDATE OF e, n`, explorationID, findingNodeID.Int64, RelYields)
			if err != nil {
				return err
			}
			for rows.Next() {
				var intentID int64
				if err := rows.Scan(&intentID); err != nil {
					rows.Close()
					return err
				}
				intentIDs = append(intentIDs, intentID)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			rows.Close()
		}
		if !slices.Equal(intentIDs, expected.ProducingIntentIDs) {
			return ErrOOBCallbackCorrelationChanged
		}

		// The raw target matcher ran during assessment. Lock and compare only the
		// identity fields it consumed; unrelated asset enrichment remains mutable.
		var assetIdentities []FindingOOBVerificationAssetIdentity
		if len(findingAssetIDs) > 0 {
			rows, err := tx.QueryContext(ctx, `SELECT id, type, COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'')
				FROM assets WHERE id=ANY($1::bigint[]) ORDER BY id FOR UPDATE`, findingAssetIDs)
			if err != nil {
				return err
			}
			for rows.Next() {
				var asset FindingOOBVerificationAssetIdentity
				if err := rows.Scan(&asset.ID, &asset.Type, &asset.Domain, &asset.IP, &asset.URL); err != nil {
					rows.Close()
					return err
				}
				assetIdentities = append(assetIdentities, asset)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			rows.Close()
		}
		if !slices.Equal(assetIdentities, expected.AssetIdentities) {
			return ErrOOBCallbackCorrelationChanged
		}
		// Recheck after all relational lock waits as well: an origin can become
		// ambiguous while assessment is waiting on the durable correlation rows.
		if expected.SourceGuard != nil && !expected.SourceGuard() {
			return ErrOOBCallbackCorrelationChanged
		}

		if !boundFindingID.Valid {
			if _, err := tx.ExecContext(ctx, `UPDATE activity SET verification_finding_id=$2 WHERE id=$1`, activityID, findingID); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE findings
			SET verification_status=$2, poe_level=0, verification_note='' WHERE id=$1`,
			findingID, VerificationVerified)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrFindingNotFound
		}
		return nil
	})
}

// SetFindingVerification records the verification state, POE level and note on
// the standalone findings row. It does not touch status, report or evidence.
func (d *DB) SetFindingVerification(findingID int64, status string, poe int, note string) error {
	if !ValidVerificationStatus(status) {
		return fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	res, err := d.Exec(`UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1`,
		findingID, status, poe, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

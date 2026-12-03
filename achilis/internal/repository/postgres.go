package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Erfuni/Achilis/achilis/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Postgres struct {
	Pool *pgxpool.Pool
}

func Open(ctx context.Context, dsn string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &Postgres{Pool: pool}, nil
}

func (p *Postgres) Close() {
	p.Pool.Close()
}

func (p *Postgres) Ping(ctx context.Context) error {
	return p.Pool.Ping(ctx)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (p *Postgres) CreateOrganization(ctx context.Context, input domain.CreateOrganizationInput, requestID *string) (domain.Organization, error) {
	if err := input.Validate(); err != nil {
		return domain.Organization{}, err
	}

	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return domain.Organization{}, err
	}
	defer tx.Rollback(ctx)

	var row domain.Organization
	err = tx.QueryRow(ctx, `
INSERT INTO organizations(name, code)
VALUES ($1, $2)
RETURNING id, name, code, status, created_at, updated_at`,
		strings.TrimSpace(input.Name), strings.TrimSpace(input.Code),
	).Scan(&row.ID, &row.Name, &row.Code, &row.Status, &row.CreatedAt, &row.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.Organization{}, domain.ErrConflict
		}
		return domain.Organization{}, err
	}

	if err := appendAudit(ctx, tx, row.ID, nil, nil, nil, nil,
		"organization.created", "organization", fmt.Sprintf("%d", row.ID),
		nil, map[string]any{"name": row.Name, "code": row.Code}, requestID, nil,
	); err != nil {
		return domain.Organization{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return domain.Organization{}, err
	}
	return row, nil
}

func (p *Postgres) ListOrganizations(ctx context.Context) ([]domain.Organization, error) {
	rows, err := p.Pool.Query(ctx, `
SELECT id, name, code, status, created_at, updated_at
FROM organizations
WHERE status != 'archived'
ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]domain.Organization, 0)
	for rows.Next() {
		var row domain.Organization
		if err := rows.Scan(&row.ID, &row.Name, &row.Code, &row.Status, &row.CreatedAt, &row.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, row)
	}
	return items, rows.Err()
}

func (p *Postgres) CreateProject(ctx context.Context, input domain.CreateProjectInput, requestID *string) (domain.Project, error) {
	if err := input.Validate(); err != nil {
		return domain.Project{}, err
	}

	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return domain.Project{}, err
	}
	defer tx.Rollback(ctx)

	var exists bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM organizations WHERE id=$1 AND status='active')`,
		input.OrganizationID,
	).Scan(&exists); err != nil {
		return domain.Project{}, err
	}
	if !exists {
		return domain.Project{}, domain.ErrNotFound
	}

	var row domain.Project
	err = tx.QueryRow(ctx, `
INSERT INTO projects(organization_id, name, code, description, location, start_at, target_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id, organization_id, name, code, description, status, location, start_at, target_at, created_at, updated_at`,
		input.OrganizationID, strings.TrimSpace(input.Name), strings.TrimSpace(input.Code),
		strings.TrimSpace(input.Description), strings.TrimSpace(input.Location),
		input.StartAt, input.TargetAt,
	).Scan(&row.ID, &row.OrganizationID, &row.Name, &row.Code, &row.Description,
		&row.Status, &row.Location, &row.StartAt, &row.TargetAt, &row.CreatedAt, &row.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.Project{}, domain.ErrConflict
		}
		return domain.Project{}, err
	}

	if err := appendAudit(ctx, tx, row.OrganizationID, &row.ID, nil, nil, nil,
		"project.created", "project", fmt.Sprintf("%d", row.ID),
		nil, map[string]any{"name": row.Name, "code": row.Code}, requestID, nil,
	); err != nil {
		return domain.Project{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.Project{}, err
	}
	return row, nil
}

func (p *Postgres) ListProjects(ctx context.Context, organizationID int64) ([]domain.Project, error) {
	rows, err := p.Pool.Query(ctx, `
SELECT id, organization_id, name, code, description, status, location,
       start_at, target_at, created_at, updated_at
FROM projects
WHERE organization_id=$1 AND status!='archived'
ORDER BY id`, organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]domain.Project, 0)
	for rows.Next() {
		var row domain.Project
		if err := rows.Scan(&row.ID, &row.OrganizationID, &row.Name, &row.Code,
			&row.Description, &row.Status, &row.Location, &row.StartAt, &row.TargetAt,
			&row.CreatedAt, &row.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, row)
	}
	return items, rows.Err()
}

func (p *Postgres) CreateGroup(ctx context.Context, input domain.CreateGroupInput, requestID *string) (domain.Group, error) {
	if err := input.Validate(); err != nil {
		return domain.Group{}, err
	}

	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return domain.Group{}, err
	}
	defer tx.Rollback(ctx)

	if input.ProjectID != nil {
		var sameOrganization bool
		if err := tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM projects
    WHERE id=$1 AND organization_id=$2 AND status!='archived'
)`, *input.ProjectID, input.OrganizationID).Scan(&sameOrganization); err != nil {
			return domain.Group{}, err
		}
		if !sameOrganization {
			return domain.Group{}, domain.ErrNotFound
		}
	}

	var row domain.Group
	err = tx.QueryRow(ctx, `
INSERT INTO groups(organization_id, project_id, name, code, kind, visibility, description)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id, organization_id, project_id, name, code, kind, visibility, status, description, created_at, updated_at`,
		input.OrganizationID, input.ProjectID, strings.TrimSpace(input.Name), strings.TrimSpace(input.Code),
		input.Kind, input.Visibility, strings.TrimSpace(input.Description),
	).Scan(&row.ID, &row.OrganizationID, &row.ProjectID, &row.Name, &row.Code,
		&row.Kind, &row.Visibility, &row.Status, &row.Description, &row.CreatedAt, &row.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.Group{}, domain.ErrConflict
		}
		return domain.Group{}, err
	}

	if err := appendAudit(ctx, tx, row.OrganizationID, row.ProjectID, &row.ID, nil, nil,
		"group.created", "group", fmt.Sprintf("%d", row.ID),
		nil, map[string]any{"name": row.Name, "code": row.Code, "kind": row.Kind}, requestID, nil,
	); err != nil {
		return domain.Group{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.Group{}, err
	}
	return row, nil
}

func (p *Postgres) ListGroups(ctx context.Context, organizationID int64, projectID *int64) ([]domain.Group, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if projectID == nil {
		rows, err = p.Pool.Query(ctx, `
SELECT id, organization_id, project_id, name, code, kind, visibility, status, description, created_at, updated_at
FROM groups
WHERE organization_id=$1 AND status!='archived'
ORDER BY id`, organizationID)
	} else {
		rows, err = p.Pool.Query(ctx, `
SELECT id, organization_id, project_id, name, code, kind, visibility, status, description, created_at, updated_at
FROM groups
WHERE organization_id=$1 AND project_id=$2 AND status!='archived'
ORDER BY id`, organizationID, *projectID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]domain.Group, 0)
	for rows.Next() {
		var row domain.Group
		if err := rows.Scan(&row.ID, &row.OrganizationID, &row.ProjectID, &row.Name,
			&row.Code, &row.Kind, &row.Visibility, &row.Status, &row.Description,
			&row.CreatedAt, &row.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, row)
	}
	return items, rows.Err()
}

func (p *Postgres) CreateCADDocument(ctx context.Context, input domain.CreateCADDocumentInput, requestID *string) (domain.CADDocument, error) {
	if err := input.Validate(); err != nil {
		return domain.CADDocument{}, err
	}

	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return domain.CADDocument{}, err
	}
	defer tx.Rollback(ctx)

	var organizationID int64
	err = tx.QueryRow(ctx, `
SELECT organization_id
FROM projects
WHERE id=$1 AND status!='archived'`, input.ProjectID).Scan(&organizationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.CADDocument{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.CADDocument{}, err
	}

	var inspectionJSON []byte
	if input.Inspection != nil {
		inspectionJSON, err = json.Marshal(input.Inspection)
		if err != nil {
			return domain.CADDocument{}, err
		}
	}
	reviewStatus := "not_inspected"
	if input.Inspection != nil {
		reviewStatus = "needs_review"
	}

	var inspectionBytes []byte
	row := domain.CADDocument{OrganizationID: organizationID}
	err = tx.QueryRow(ctx, `
INSERT INTO cad_documents(
    project_id, document_number, revision, file_name, sha256, file_size,
    dwg_version, review_status, inspection
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
RETURNING id, project_id, document_number, revision, file_name, sha256,
          file_size, dwg_version, review_status, inspection, created_at`,
		input.ProjectID, strings.TrimSpace(input.DocumentNumber), strings.TrimSpace(input.Revision),
		input.FileName, input.SHA256, input.FileSize, input.DWGVersion, reviewStatus,
		nullableJSON(inspectionJSON),
	).Scan(&row.ID, &row.ProjectID, &row.DocumentNumber, &row.Revision, &row.FileName,
		&row.SHA256, &row.FileSize, &row.DWGVersion, &row.ReviewStatus, &inspectionBytes, &row.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.CADDocument{}, domain.ErrConflict
		}
		return domain.CADDocument{}, err
	}
	row.Inspection, err = decodeCADInspection(inspectionBytes)
	if err != nil {
		return domain.CADDocument{}, err
	}

	if err := appendAudit(ctx, tx, organizationID, &row.ProjectID, nil, nil, nil,
		"cad_document.uploaded", "cad_document", row.ID.String(), nil,
		map[string]any{
			"document_number": row.DocumentNumber,
			"revision":        row.Revision,
			"file_name":       row.FileName,
			"sha256":          row.SHA256,
			"file_size":       row.FileSize,
			"dwg_version":     row.DWGVersion,
			"review_status":   row.ReviewStatus,
		}, requestID, nil,
	); err != nil {
		return domain.CADDocument{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.CADDocument{}, err
	}
	return row, nil
}

func (p *Postgres) ListCADDocuments(ctx context.Context, projectID int64) ([]domain.CADDocument, error) {
	rows, err := p.Pool.Query(ctx, `
SELECT d.id, p.organization_id, d.project_id, d.document_number, d.revision,
       d.file_name, d.file_size, d.sha256, d.dwg_version, d.review_status,
       d.inspection, d.created_at
FROM cad_documents d
JOIN projects p ON p.id=d.project_id
WHERE d.project_id=$1
ORDER BY d.created_at DESC, d.id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]domain.CADDocument, 0)
	for rows.Next() {
		item, err := scanCADDocument(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (p *Postgres) GetCADDocument(ctx context.Context, id uuid.UUID) (domain.CADDocument, error) {
	item, err := scanCADDocument(p.Pool.QueryRow(ctx, `
SELECT d.id, p.organization_id, d.project_id, d.document_number, d.revision,
       d.file_name, d.file_size, d.sha256, d.dwg_version, d.review_status,
       d.inspection, d.created_at
FROM cad_documents d
JOIN projects p ON p.id=d.project_id
WHERE d.id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.CADDocument{}, domain.ErrNotFound
	}
	return item, err
}

func scanCADDocument(row pgx.Row) (domain.CADDocument, error) {
	var item domain.CADDocument
	var inspection []byte
	err := row.Scan(&item.ID, &item.OrganizationID, &item.ProjectID, &item.DocumentNumber,
		&item.Revision, &item.FileName, &item.FileSize, &item.SHA256, &item.DWGVersion,
		&item.ReviewStatus, &inspection, &item.CreatedAt)
	if err != nil {
		return domain.CADDocument{}, err
	}
	item.Inspection, err = decodeCADInspection(inspection)
	if err != nil {
		return domain.CADDocument{}, err
	}
	return item, nil
}

func decodeCADInspection(value []byte) (*domain.CADInspection, error) {
	if len(value) == 0 {
		return nil, nil
	}
	var inspection domain.CADInspection
	if err := json.Unmarshal(value, &inspection); err != nil {
		return nil, fmt.Errorf("decode CAD inspection: %w", err)
	}
	return &inspection, nil
}

func nullableJSON(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return string(value)
}

func (p *Postgres) ListAudit(ctx context.Context, organizationID int64, limit int) ([]domain.AuditEvent, error) {
	if limit < 1 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := p.Pool.Query(ctx, `
SELECT id, organization_id, project_id, group_id, actor_user_id, actor_agent_key,
       action, entity_type, entity_id, before, after, metadata, request_id, created_at
FROM audit_events
WHERE organization_id=$1
ORDER BY id DESC
LIMIT $2`, organizationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]domain.AuditEvent, 0)
	for rows.Next() {
		var row domain.AuditEvent
		var before, after, metadata []byte
		if err := rows.Scan(&row.ID, &row.OrganizationID, &row.ProjectID, &row.GroupID,
			&row.ActorUserID, &row.ActorAgentKey, &row.Action, &row.EntityType, &row.EntityID,
			&before, &after, &metadata, &row.RequestID, &row.CreatedAt); err != nil {
			return nil, err
		}
		row.Before = decodeObject(before)
		row.After = decodeObject(after)
		row.Metadata = decodeObject(metadata)
		items = append(items, row)
	}
	return items, rows.Err()
}

func decodeObject(value []byte) map[string]any {
	if len(value) == 0 {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(value, &out); err != nil {
		return nil
	}
	return out
}

func appendAudit(
	ctx context.Context,
	tx pgx.Tx,
	organizationID int64,
	projectID *int64,
	groupID *int64,
	actorUserID *uuid.UUID,
	actorAgentKey *string,
	action string,
	entityType string,
	entityID string,
	before map[string]any,
	after map[string]any,
	requestID *string,
	metadata map[string]any,
) error {
	if metadata == nil {
		metadata = map[string]any{}
	}
	beforeJSON, err := json.Marshal(before)
	if err != nil {
		return err
	}
	afterJSON, err := json.Marshal(after)
	if err != nil {
		return err
	}
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return err
	}

	var actorUUID any
	if actorUserID != nil {
		actorUUID = actorUserID
	}
	_, err = tx.Exec(ctx, `
INSERT INTO audit_events(
    organization_id, project_id, group_id, actor_user_id, actor_agent_key,
    action, entity_type, entity_id, before, after, metadata, request_id
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,CASE WHEN $9='null' THEN NULL ELSE $9::jsonb END,
          CASE WHEN $10='null' THEN NULL ELSE $10::jsonb END,$11::jsonb,$12)`,
		organizationID, projectID, groupID, actorUUID, actorAgentKey,
		action, entityType, entityID, string(beforeJSON), string(afterJSON), string(metadataJSON), requestID,
	)
	return err
}

package domain

import (
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrValidation = errors.New("validation failed")
	ErrNotFound   = errors.New("not found")
	ErrConflict   = errors.New("conflict")
)

type Organization struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Code      string    `json:"code"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type User struct {
	ID             uuid.UUID  `json:"id"`
	OrganizationID int64      `json:"organization_id"`
	Email          string     `json:"email"`
	DisplayName    string     `json:"display_name"`
	Status         string     `json:"status"`
	LastLoginAt    *time.Time `json:"last_login_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type Project struct {
	ID             int64      `json:"id"`
	OrganizationID int64      `json:"organization_id"`
	Name           string     `json:"name"`
	Code           string     `json:"code"`
	Description    string     `json:"description"`
	Status         string     `json:"status"`
	Location       string     `json:"location"`
	StartAt        *time.Time `json:"start_at,omitempty"`
	TargetAt       *time.Time `json:"target_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type Group struct {
	ID             int64     `json:"id"`
	OrganizationID int64     `json:"organization_id"`
	ProjectID      *int64    `json:"project_id,omitempty"`
	Name           string    `json:"name"`
	Code           string    `json:"code"`
	Kind           string    `json:"kind"`
	Visibility     string    `json:"visibility"`
	Status         string    `json:"status"`
	Description    string    `json:"description"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type Role struct {
	ID             int64  `json:"id"`
	OrganizationID *int64 `json:"organization_id,omitempty"`
	Name           string `json:"name"`
	Key            string `json:"key"`
	IsSystem       bool   `json:"is_system"`
}

type Permission struct {
	ID          int64  `json:"id"`
	Key         string `json:"key"`
	Description string `json:"description"`
}

type AuditEvent struct {
	ID             int64          `json:"id"`
	OrganizationID int64          `json:"organization_id"`
	ProjectID      *int64         `json:"project_id,omitempty"`
	GroupID        *int64         `json:"group_id,omitempty"`
	ActorUserID    *uuid.UUID     `json:"actor_user_id,omitempty"`
	ActorAgentKey  *string        `json:"actor_agent_key,omitempty"`
	Action         string         `json:"action"`
	EntityType     string         `json:"entity_type"`
	EntityID       string         `json:"entity_id"`
	Before         map[string]any `json:"before,omitempty"`
	After          map[string]any `json:"after,omitempty"`
	Metadata       map[string]any `json:"metadata"`
	RequestID      *string        `json:"request_id,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

type CADInspection struct {
	Parser           string           `json:"parser"`
	ParserVersion    string           `json:"parser_version"`
	DrawingNumber    string           `json:"drawing_number"`
	DrawingTitle     string           `json:"drawing_title"`
	UnitsCode        int              `json:"units_code"`
	DeclaredUnits    string           `json:"declared_units"`
	EntityCount      int64            `json:"entity_count"`
	LayerCount       int              `json:"layer_count"`
	DimensionCount   int              `json:"dimension_count"`
	BlockInsertCount int              `json:"block_insert_count"`
	EntityTypes      map[string]int64 `json:"entity_types,omitempty"`
	LayerCounts      map[string]int64 `json:"layer_counts,omitempty"`
	Warnings         []string         `json:"warnings,omitempty"`
}

func (i CADInspection) Validate() error {
	if strings.TrimSpace(i.Parser) == "" || len(i.Parser) > 100 ||
		strings.TrimSpace(i.ParserVersion) == "" || len(i.ParserVersion) > 50 ||
		i.EntityCount < 1 || i.EntityCount > 100_000_000 ||
		i.LayerCount < 1 || i.LayerCount > 100_000 ||
		i.DimensionCount < 0 || int64(i.DimensionCount) > i.EntityCount ||
		i.BlockInsertCount < 0 || int64(i.BlockInsertCount) > i.EntityCount ||
		i.UnitsCode < 0 || i.UnitsCode > 24 ||
		len(i.DrawingNumber) > 256 || len(i.DrawingTitle) > 512 || len(i.DeclaredUnits) > 32 ||
		len(i.EntityTypes) > 100 || len(i.LayerCounts) > 200 ||
		len(i.Warnings) > 50 {
		return ErrValidation
	}
	for name, count := range i.EntityTypes {
		if strings.TrimSpace(name) == "" || len(name) > 128 || count < 0 || count > i.EntityCount {
			return ErrValidation
		}
	}
	for name, count := range i.LayerCounts {
		if strings.TrimSpace(name) == "" || len(name) > 256 || count < 0 || count > i.EntityCount {
			return ErrValidation
		}
	}
	for _, warning := range i.Warnings {
		if strings.TrimSpace(warning) == "" || len(warning) > 512 {
			return ErrValidation
		}
	}
	return nil
}

type CADDocument struct {
	ID             uuid.UUID      `json:"id"`
	OrganizationID int64          `json:"organization_id"`
	ProjectID      int64          `json:"project_id"`
	DocumentNumber string         `json:"document_number"`
	Revision       string         `json:"revision"`
	FileName       string         `json:"file_name"`
	FileSize       int64          `json:"file_size"`
	SHA256         string         `json:"sha256"`
	DWGVersion     string         `json:"dwg_version"`
	ReviewStatus   string         `json:"review_status"`
	Inspection     *CADInspection `json:"inspection,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

type CreateCADDocumentInput struct {
	ProjectID      int64
	DocumentNumber string
	Revision       string
	FileName       string
	FileSize       int64
	SHA256         string
	DWGVersion     string
	Inspection     *CADInspection
}

func (i CreateCADDocumentInput) Validate() error {
	if i.ProjectID <= 0 ||
		strings.TrimSpace(i.DocumentNumber) == "" || len(i.DocumentNumber) > 128 ||
		strings.TrimSpace(i.Revision) == "" || len(i.Revision) > 64 ||
		strings.TrimSpace(i.FileName) == "" || len(i.FileName) > 255 ||
		i.FileSize < 1 || i.FileSize > 100*1024*1024 ||
		!validSHA256(i.SHA256) || !IsSupportedDWGVersion(i.DWGVersion) {
		return ErrValidation
	}
	if i.Inspection != nil {
		return i.Inspection.Validate()
	}
	return nil
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func IsSupportedDWGVersion(value string) bool {
	switch value {
	case "AC1014", "AC1015", "AC1018", "AC1021", "AC1024", "AC1027", "AC1032":
		return true
	default:
		return false
	}
}

type CreateOrganizationInput struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

func (i CreateOrganizationInput) Validate() error {
	if strings.TrimSpace(i.Name) == "" {
		return ErrValidation
	}
	if len(strings.TrimSpace(i.Code)) < 1 {
		return ErrValidation
	}
	return nil
}

type CreateProjectInput struct {
	OrganizationID int64      `json:"organization_id"`
	Name           string     `json:"name"`
	Code           string     `json:"code"`
	Description    string     `json:"description"`
	Location       string     `json:"location"`
	StartAt        *time.Time `json:"start_at"`
	TargetAt       *time.Time `json:"target_at"`
}

func (i CreateProjectInput) Validate() error {
	if i.OrganizationID <= 0 || strings.TrimSpace(i.Name) == "" || len(strings.TrimSpace(i.Code)) < 1 {
		return ErrValidation
	}
	if i.StartAt != nil && i.TargetAt != nil && i.TargetAt.Before(*i.StartAt) {
		return ErrValidation
	}
	return nil
}

type CreateGroupInput struct {
	OrganizationID int64  `json:"organization_id"`
	ProjectID      *int64 `json:"project_id"`
	Name           string `json:"name"`
	Code           string `json:"code"`
	Kind           string `json:"kind"`
	Visibility     string `json:"visibility"`
	Description    string `json:"description"`
}

func (i CreateGroupInput) Validate() error {
	validKinds := map[string]bool{
		"organization": true, "project": true, "discipline": true,
		"work_package": true, "review": true, "contractor": true,
		"field": true, "custom": true,
	}
	if i.OrganizationID <= 0 || strings.TrimSpace(i.Name) == "" || len(strings.TrimSpace(i.Code)) < 1 {
		return ErrValidation
	}
	if !validKinds[i.Kind] {
		return ErrValidation
	}
	if i.Visibility != "private" && i.Visibility != "project" && i.Visibility != "organization" {
		return ErrValidation
	}
	if i.ProjectID == nil && i.Kind != "organization" && i.Kind != "custom" {
		return ErrValidation
	}
	return nil
}

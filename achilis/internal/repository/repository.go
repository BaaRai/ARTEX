package repository

import (
	"context"

	"github.com/Erfuni/Achilis/achilis/internal/domain"
	"github.com/google/uuid"
)

type Repository interface {
	CreateOrganization(context.Context, domain.CreateOrganizationInput, *string) (domain.Organization, error)
	ListOrganizations(context.Context) ([]domain.Organization, error)
	CreateProject(context.Context, domain.CreateProjectInput, *string) (domain.Project, error)
	ListProjects(context.Context, int64) ([]domain.Project, error)
	CreateGroup(context.Context, domain.CreateGroupInput, *string) (domain.Group, error)
	ListGroups(context.Context, int64, *int64) ([]domain.Group, error)
	CreateCADDocument(context.Context, domain.CreateCADDocumentInput, *string) (domain.CADDocument, error)
	ListCADDocuments(context.Context, int64) ([]domain.CADDocument, error)
	GetCADDocument(context.Context, uuid.UUID) (domain.CADDocument, error)
	ListAudit(context.Context, int64, int) ([]domain.AuditEvent, error)
	Ping(context.Context) error
	Close()
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Erfuni/Achilis/achilis/internal/domain"
	"github.com/google/uuid"
)

type fakeRepository struct{}

func (fakeRepository) Ping(context.Context) error { return nil }
func (fakeRepository) Close()                     {}
func (fakeRepository) ListOrganizations(context.Context) ([]domain.Organization, error) {
	return []domain.Organization{{ID: 1, Name: "Example", Code: "EXAMPLE", Status: "active"}}, nil
}
func (fakeRepository) CreateOrganization(context.Context, domain.CreateOrganizationInput, *string) (domain.Organization, error) {
	return domain.Organization{ID: 1, Name: "Example", Code: "EXAMPLE", Status: "active"}, nil
}
func (fakeRepository) CreateProject(context.Context, domain.CreateProjectInput, *string) (domain.Project, error) {
	return domain.Project{ID: 1, OrganizationID: 1, Name: "438", Code: "438", Status: "active"}, nil
}
func (fakeRepository) ListProjects(context.Context, int64) ([]domain.Project, error) {
	return []domain.Project{{ID: 1, OrganizationID: 1, Name: "438", Code: "438", Status: "active"}}, nil
}
func (fakeRepository) CreateGroup(context.Context, domain.CreateGroupInput, *string) (domain.Group, error) {
	projectID := int64(1)
	return domain.Group{ID: 1, OrganizationID: 1, ProjectID: &projectID, Name: "Electrical", Code: "E", Kind: "discipline", Visibility: "project", Status: "active"}, nil
}
func (fakeRepository) ListGroups(context.Context, int64, *int64) ([]domain.Group, error) {
	projectID := int64(1)
	return []domain.Group{{ID: 1, OrganizationID: 1, ProjectID: &projectID, Name: "Electrical", Code: "E", Kind: "discipline", Visibility: "project", Status: "active"}}, nil
}
func (fakeRepository) CreateCADDocument(context.Context, domain.CreateCADDocumentInput, *string) (domain.CADDocument, error) {
	return domain.CADDocument{}, domain.ErrNotFound
}
func (fakeRepository) ListCADDocuments(context.Context, int64) ([]domain.CADDocument, error) {
	return []domain.CADDocument{}, nil
}
func (fakeRepository) GetCADDocument(context.Context, uuid.UUID) (domain.CADDocument, error) {
	return domain.CADDocument{}, domain.ErrNotFound
}
func (fakeRepository) ListAudit(context.Context, int64, int) ([]domain.AuditEvent, error) {
	return []domain.AuditEvent{}, nil
}

func TestHealth(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	New(fakeRepository{}, nil).Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("health status=%d", rec.Code)
	}
}

func TestCreateOrganization(t *testing.T) {
	body := bytes.NewBufferString(`{"name":"Example","code":"EXAMPLE"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/organizations", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	New(fakeRepository{}, nil).Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create organization status=%d body=%s", rec.Code, rec.Body.String())
	}
	var row domain.Organization
	if err := json.Unmarshal(rec.Body.Bytes(), &row); err != nil {
		t.Fatal(err)
	}
	if row.Code != "EXAMPLE" {
		t.Fatalf("unexpected organization: %+v", row)
	}
}

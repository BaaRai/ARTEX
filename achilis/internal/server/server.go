package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Erfuni/Achilis/achilis/internal/cadstore"
	"github.com/Erfuni/Achilis/achilis/internal/domain"
	"github.com/Erfuni/Achilis/achilis/internal/repository"
)

type Server struct {
	repo     repository.Repository
	cadFiles *cadstore.Store
}

func New(repo repository.Repository, cadFiles *cadstore.Store) *Server {
	return &Server{repo: repo, cadFiles: cadFiles}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/organizations", s.listOrganizations)
	mux.HandleFunc("POST /api/organizations", s.createOrganization)
	mux.HandleFunc("GET /api/projects", s.listProjects)
	mux.HandleFunc("POST /api/projects", s.createProject)
	mux.HandleFunc("GET /api/groups", s.listGroups)
	mux.HandleFunc("POST /api/groups", s.createGroup)
	mux.HandleFunc("GET /api/audit", s.listAudit)
	mux.HandleFunc("POST /api/projects/{projectID}/cad-documents", s.createCADDocument)
	mux.HandleFunc("GET /api/projects/{projectID}/cad-documents", s.listCADDocuments)
	mux.HandleFunc("GET /api/cad-documents/{documentID}/file", s.getCADDocumentFile)
	return commonHeaders(mux)
}

func commonHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("encode response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}

func requestID(r *http.Request) *string {
	value := r.Header.Get("X-Request-ID")
	if value == "" {
		return nil
	}
	return &value
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.repo.Ping(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "database is not available")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"service":     "achilis",
		"api_version": "1",
		"time":        time.Now().UTC(),
	})
}

func (s *Server) listOrganizations(w http.ResponseWriter, r *http.Request) {
	items, err := s.repo.ListOrganizations(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list organizations")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) createOrganization(w http.ResponseWriter, r *http.Request) {
	var input domain.CreateOrganizationInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	row, err := s.repo.CreateOrganization(r.Context(), input, requestID(r))
	if err != nil {
		writeRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, row)
}

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request) {
	organizationID, err := strconv.ParseInt(r.URL.Query().Get("organization_id"), 10, 64)
	if err != nil || organizationID <= 0 {
		writeError(w, http.StatusBadRequest, "organization_required", "organization_id is required")
		return
	}
	items, err := s.repo.ListProjects(r.Context(), organizationID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list projects")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	var input domain.CreateProjectInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	row, err := s.repo.CreateProject(r.Context(), input, requestID(r))
	if err != nil {
		writeRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, row)
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request) {
	organizationID, err := strconv.ParseInt(r.URL.Query().Get("organization_id"), 10, 64)
	if err != nil || organizationID <= 0 {
		writeError(w, http.StatusBadRequest, "organization_required", "organization_id is required")
		return
	}
	var projectID *int64
	if value := r.URL.Query().Get("project_id"); value != "" {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_project", "project_id is invalid")
			return
		}
		projectID = &id
	}
	items, err := s.repo.ListGroups(r.Context(), organizationID, projectID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list groups")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) {
	var input domain.CreateGroupInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	row, err := s.repo.CreateGroup(r.Context(), input, requestID(r))
	if err != nil {
		writeRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, row)
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	organizationID, err := strconv.ParseInt(r.URL.Query().Get("organization_id"), 10, 64)
	if err != nil || organizationID <= 0 {
		writeError(w, http.StatusBadRequest, "organization_required", "organization_id is required")
		return
	}
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit is invalid")
			return
		}
	}
	items, err := s.repo.ListAudit(r.Context(), organizationID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list audit events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func writeRepositoryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrValidation):
		writeError(w, http.StatusBadRequest, "validation_failed", "request validation failed")
	case errors.Is(err, domain.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "the resource already exists")
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "the requested resource was not found")
	default:
		log.Printf("request failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

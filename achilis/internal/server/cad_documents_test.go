package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Erfuni/Achilis/achilis/internal/cadstore"
	"github.com/Erfuni/Achilis/achilis/internal/domain"
	"github.com/google/uuid"
)

type cadDocumentRepository struct {
	fakeRepository
	documents map[uuid.UUID]domain.CADDocument
}

func (r *cadDocumentRepository) CreateCADDocument(_ context.Context, input domain.CreateCADDocumentInput, _ *string) (domain.CADDocument, error) {
	if input.ProjectID != 1 {
		return domain.CADDocument{}, domain.ErrNotFound
	}
	status := "not_inspected"
	if input.Inspection != nil {
		status = "needs_review"
	}
	document := domain.CADDocument{
		ID:             uuid.New(),
		OrganizationID: 1,
		ProjectID:      input.ProjectID,
		DocumentNumber: input.DocumentNumber,
		Revision:       input.Revision,
		FileName:       input.FileName,
		FileSize:       input.FileSize,
		SHA256:         input.SHA256,
		DWGVersion:     input.DWGVersion,
		ReviewStatus:   status,
		Inspection:     input.Inspection,
		CreatedAt:      time.Now().UTC(),
	}
	if r.documents == nil {
		r.documents = make(map[uuid.UUID]domain.CADDocument)
	}
	r.documents[document.ID] = document
	return document, nil
}

func (r *cadDocumentRepository) ListCADDocuments(_ context.Context, projectID int64) ([]domain.CADDocument, error) {
	items := make([]domain.CADDocument, 0)
	for _, document := range r.documents {
		if document.ProjectID == projectID {
			items = append(items, document)
		}
	}
	return items, nil
}

func (r *cadDocumentRepository) GetCADDocument(_ context.Context, id uuid.UUID) (domain.CADDocument, error) {
	document, ok := r.documents[id]
	if !ok {
		return domain.CADDocument{}, domain.ErrNotFound
	}
	return document, nil
}

func TestCADDocumentUploadInspectionAndDownload(t *testing.T) {
	store, err := cadstore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo := &cadDocumentRepository{documents: make(map[uuid.UUID]domain.CADDocument)}
	handler := New(repo, store).Handler()
	dwg := []byte("AC1032sample drawing bytes")
	if drawingPath := os.Getenv("ACHILIS_TEST_DWG"); drawingPath != "" {
		dwg, err = os.ReadFile(drawingPath)
		if err != nil {
			t.Fatalf("read ACHILIS_TEST_DWG: %v", err)
		}
	}
	inspection := domain.CADInspection{
		Parser:           "bumkom.dwg-previewer",
		ParserVersion:    "1.4.1",
		DrawingNumber:    "438-E-E01-199EQL91-02",
		DrawingTitle:     "ELECTRICAL EQUIPMENT LAYOUT ON WALLS AND FLOOR",
		UnitsCode:        1,
		DeclaredUnits:    "mm",
		EntityCount:      91927,
		LayerCount:       193,
		DimensionCount:   113,
		BlockInsertCount: 305,
		EntityTypes: map[string]int64{
			"LINE": 67821, "POLYLINE": 16092, "ARC": 4906,
			"CIRCLE": 1157, "TEXT": 1026, "HATCH": 925,
		},
	}
	inspectionJSON, err := json.Marshal(inspection)
	if err != nil {
		t.Fatal(err)
	}
	body, contentType := cadUploadBody(t, `C:\drawings\438-E-E04-901 EQL 92-01 (Rev.01).dwg`, dwg, string(inspectionJSON))
	req := httptest.NewRequest(http.MethodPost, "/api/projects/1/cad-documents", body)
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	var document domain.CADDocument
	if err := json.Unmarshal(rec.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if document.FileName != "438-E-E04-901 EQL 92-01 (Rev.01).dwg" {
		t.Fatalf("unsafe or unexpected filename: %q", document.FileName)
	}
	if document.DWGVersion != "AC1032" || document.ReviewStatus != "needs_review" {
		t.Fatalf("unexpected DWG metadata: %+v", document)
	}
	sum := sha256.Sum256(dwg)
	if document.SHA256 != hex.EncodeToString(sum[:]) || document.FileSize != int64(len(dwg)) {
		t.Fatalf("file integrity metadata mismatch: %+v", document)
	}
	if document.Inspection == nil || len(document.Inspection.Warnings) != 2 {
		t.Fatalf("expected title-block and unit warnings, got %+v", document.Inspection)
	}

	downloadReq := httptest.NewRequest(http.MethodGet, "/api/cad-documents/"+document.ID.String()+"/file", nil)
	downloadRec := httptest.NewRecorder()
	handler.ServeHTTP(downloadRec, downloadReq)
	if downloadRec.Code != http.StatusOK {
		t.Fatalf("download status=%d body=%s", downloadRec.Code, downloadRec.Body.String())
	}
	if !bytes.Equal(downloadRec.Body.Bytes(), dwg) {
		t.Fatal("downloaded file does not match uploaded DWG bytes")
	}
	if downloadRec.Header().Get("Content-Type") != "application/acad" {
		t.Fatalf("unexpected download content type: %q", downloadRec.Header().Get("Content-Type"))
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/projects/1/cad-documents", nil)
	listRec := httptest.NewRecorder()
	handler.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), document.ID.String()) {
		t.Fatalf("list response status=%d body=%s", listRec.Code, listRec.Body.String())
	}
}

func TestCADDocumentUploadRejectsInvalidDWGHeader(t *testing.T) {
	store, err := cadstore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := New(&cadDocumentRepository{}, store).Handler()
	body, contentType := cadUploadBody(t, "invalid.dwg", []byte("not-a-dwg"), "")
	req := httptest.NewRequest(http.MethodPost, "/api/projects/1/cad-documents", body)
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_dwg") {
		t.Fatalf("invalid DWG status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func cadUploadBody(t *testing.T, fileName string, content []byte, inspection string) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("document_number", "438-E-E04-901 EQL 92-01"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("revision", "01"); err != nil {
		t.Fatal(err)
	}
	if inspection != "" {
		if err := writer.WriteField("inspection", inspection); err != nil {
			t.Fatal(err)
		}
	}
	part, err := writer.CreateFormFile("file", fileName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(part, bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return &body, writer.FormDataContentType()
}

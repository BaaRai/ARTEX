package server

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/Erfuni/Achilis/achilis/internal/cadstore"
	"github.com/Erfuni/Achilis/achilis/internal/domain"
	"github.com/google/uuid"
)

const (
	maxCADFileSize    = int64(100 * 1024 * 1024)
	maxCADRequestSize = maxCADFileSize + 1*1024*1024
	maxInspectionSize = 256 * 1024
)

func (s *Server) createCADDocument(w http.ResponseWriter, r *http.Request) {
	if s.cadFiles == nil {
		writeError(w, http.StatusServiceUnavailable, "file_store_unavailable", "CAD file storage is not configured")
		return
	}
	projectID, err := parseProjectID(r.PathValue("projectID"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_project", "project id is invalid")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCADRequestSize)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "upload_too_large", "CAD upload exceeds the 100 MiB limit")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_multipart", "request must be multipart form data")
		}
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}

	documentNumber := strings.TrimSpace(r.FormValue("document_number"))
	revision := strings.TrimSpace(r.FormValue("revision"))
	file, fileHeader, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "file_required", "a DWG file is required")
		return
	}
	defer file.Close()
	if fileHeader.Size < 1 || fileHeader.Size > maxCADFileSize {
		writeError(w, http.StatusRequestEntityTooLarge, "upload_too_large", "DWG file must be between 1 byte and 100 MiB")
		return
	}

	fileName, err := safeCADFileName(fileHeader)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_file_name", "file name is invalid")
		return
	}
	if !strings.EqualFold(filepath.Ext(fileName), ".dwg") {
		writeError(w, http.StatusBadRequest, "unsupported_file", "only DWG files are supported")
		return
	}
	if documentNumber == "" || len(documentNumber) > 128 || revision == "" || len(revision) > 64 {
		writeError(w, http.StatusBadRequest, "invalid_document", "document_number and revision are required and must be within their length limits")
		return
	}

	inspection, err := parseInspection(r.FormValue("inspection"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_inspection", err.Error())
		return
	}
	addInspectionWarnings(inspection, documentNumber)
	if inspection != nil {
		if err := inspection.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_inspection", "inspection data failed validation")
			return
		}
	}

	header := make([]byte, 6)
	if _, err := io.ReadFull(file, header); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_dwg", "file is too short to be a DWG")
		return
	}
	version := string(header)
	if !domain.IsSupportedDWGVersion(version) {
		writeError(w, http.StatusBadRequest, "invalid_dwg", "file header is not a supported DWG version")
		return
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_dwg", "DWG file could not be read")
		return
	}

	stored, err := s.cadFiles.Save(r.Context(), file, maxCADFileSize)
	if errors.Is(err, cadstore.ErrTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "upload_too_large", "DWG file exceeds the 100 MiB limit")
		return
	}
	if err != nil {
		log.Printf("store CAD upload: %v", err)
		writeError(w, http.StatusInternalServerError, "storage_failed", "failed to store CAD file")
		return
	}

	input := domain.CreateCADDocumentInput{
		ProjectID:      projectID,
		DocumentNumber: documentNumber,
		Revision:       revision,
		FileName:       fileName,
		FileSize:       stored.Size,
		SHA256:         stored.SHA256,
		DWGVersion:     version,
		Inspection:     inspection,
	}
	if err := input.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_document", "document metadata is invalid")
		return
	}
	document, err := s.repo.CreateCADDocument(r.Context(), input, requestID(r))
	if err != nil {
		writeRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, document)
}

func (s *Server) listCADDocuments(w http.ResponseWriter, r *http.Request) {
	projectID, err := parseProjectID(r.PathValue("projectID"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_project", "project id is invalid")
		return
	}
	items, err := s.repo.ListCADDocuments(r.Context(), projectID)
	if err != nil {
		writeRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) getCADDocumentFile(w http.ResponseWriter, r *http.Request) {
	if s.cadFiles == nil {
		writeError(w, http.StatusServiceUnavailable, "file_store_unavailable", "CAD file storage is not configured")
		return
	}
	id, err := uuid.Parse(r.PathValue("documentID"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_document", "document id is invalid")
		return
	}
	document, err := s.repo.GetCADDocument(r.Context(), id)
	if err != nil {
		writeRepositoryError(w, err)
		return
	}
	file, err := s.cadFiles.Open(document.SHA256)
	if err != nil {
		log.Printf("open stored CAD file %s: %v", document.ID, err)
		writeError(w, http.StatusInternalServerError, "storage_failed", "stored CAD file is unavailable")
		return
	}
	defer file.Close()

	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": document.FileName})
	if disposition == "" {
		writeError(w, http.StatusInternalServerError, "invalid_file_name", "stored file name is invalid")
		return
	}
	w.Header().Set("Content-Type", "application/acad")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Content-Length", strconv.FormatInt(document.FileSize, 10))
	if _, err := io.Copy(w, file); err != nil {
		log.Printf("write CAD file response %s: %v", document.ID, err)
	}
}

func parseProjectID(value string) (int64, error) {
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid project ID")
	}
	return id, nil
}

func safeCADFileName(fileHeader *multipart.FileHeader) (string, error) {
	name := strings.TrimSpace(strings.ReplaceAll(fileHeader.Filename, "\\", "/"))
	name = filepath.Base(name)
	if name == "" || name == "." || len(name) > 255 {
		return "", errors.New("invalid file name")
	}
	for _, char := range name {
		if unicode.IsControl(char) {
			return "", errors.New("file name contains control characters")
		}
	}
	return name, nil
}

func parseInspection(value string) (*domain.CADInspection, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	if len(value) > maxInspectionSize {
		return nil, errors.New("inspection data exceeds the size limit")
	}
	decoder := json.NewDecoder(strings.NewReader(value))
	decoder.DisallowUnknownFields()
	var inspection domain.CADInspection
	if err := decoder.Decode(&inspection); err != nil {
		return nil, errors.New("inspection data is invalid")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("inspection data must contain one JSON object")
	}
	if err := inspection.Validate(); err != nil {
		return nil, errors.New("inspection data failed validation")
	}
	return &inspection, nil
}

func addInspectionWarnings(inspection *domain.CADInspection, documentNumber string) {
	if inspection == nil {
		return
	}
	if inspection.DrawingNumber != "" && normalizeDrawingNumber(inspection.DrawingNumber) != normalizeDrawingNumber(documentNumber) {
		inspection.Warnings = append(inspection.Warnings, "title-block drawing number differs from registered document number")
	}
	headerUnits := unitName(inspection.UnitsCode)
	if headerUnits != "" && inspection.DeclaredUnits != "" &&
		normalizeUnits(headerUnits) != normalizeUnits(inspection.DeclaredUnits) {
		inspection.Warnings = append(inspection.Warnings, "DWG header units differ from declared title-block units")
	}
}

func normalizeDrawingNumber(value string) string {
	var normalized strings.Builder
	for _, char := range strings.ToUpper(value) {
		if unicode.IsLetter(char) || unicode.IsDigit(char) {
			normalized.WriteRune(char)
		}
	}
	return normalized.String()
}

func unitName(code int) string {
	switch code {
	case 1:
		return "inches"
	case 2:
		return "feet"
	case 4:
		return "millimeters"
	case 5:
		return "centimeters"
	case 6:
		return "meters"
	default:
		return ""
	}
}

func normalizeUnits(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "in", "inch", "inches":
		return "inches"
	case "mm", "millimeter", "millimeters":
		return "millimeters"
	case "cm", "centimeter", "centimeters":
		return "centimeters"
	case "m", "meter", "meters":
		return "meters"
	case "ft", "foot", "feet":
		return "feet"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

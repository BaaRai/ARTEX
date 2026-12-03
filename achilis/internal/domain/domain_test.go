package domain

import (
	"strings"
	"testing"
)

func TestCreateOrganizationInputValidation(t *testing.T) {
	if err := (CreateOrganizationInput{Name: "", Code: "A"}).Validate(); err == nil {
		t.Fatal("empty organization name must fail")
	}
	if err := (CreateOrganizationInput{Name: "ACME", Code: "AC"}).Validate(); err != nil {
		t.Fatalf("valid organization must pass: %v", err)
	}
}

func TestCreateProjectInputValidation(t *testing.T) {
	if err := (CreateProjectInput{OrganizationID: 0, Name: "Project", Code: "438"}).Validate(); err == nil {
		t.Fatal("organization_id is required")
	}
}

func TestCreateGroupInputValidation(t *testing.T) {
	valid := CreateGroupInput{
		OrganizationID: 1,
		Name:           "Electrical",
		Code:           "E",
		Kind:           "discipline",
		Visibility:     "project",
		ProjectID:      int64Ptr(12),
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid discipline group must pass: %v", err)
	}

	invalid := valid
	invalid.Kind = "unknown"
	if err := invalid.Validate(); err == nil {
		t.Fatal("unknown group kind must fail")
	}
}

func TestCADDocumentValidation(t *testing.T) {
	valid := CreateCADDocumentInput{
		ProjectID:      1,
		DocumentNumber: "438-E-E04-901 EQL 92-01",
		Revision:       "01",
		FileName:       "drawing.dwg",
		FileSize:       100,
		SHA256:         strings.Repeat("a", 64),
		DWGVersion:     "AC1032",
		Inspection: &CADInspection{
			Parser:           "bumkom.dwg-previewer",
			ParserVersion:    "1.4.1",
			UnitsCode:        1,
			DeclaredUnits:    "mm",
			EntityCount:      10,
			LayerCount:       2,
			DimensionCount:   1,
			BlockInsertCount: 2,
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid CAD document must pass: %v", err)
	}

	invalid := valid
	invalid.DWGVersion = "AC9999"
	if err := invalid.Validate(); err == nil {
		t.Fatal("unsupported DWG version must fail")
	}

	invalid = valid
	invalid.Inspection.EntityCount = 0
	if err := invalid.Validate(); err == nil {
		t.Fatal("inspection without entities must fail")
	}
}

func int64Ptr(value int64) *int64 {
	return &value
}

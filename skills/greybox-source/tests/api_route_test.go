package tests

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestFastAPIAPIRouteExtraction(t *testing.T) {
	tmp := t.TempDir()

	source := `
from fastapi import FastAPI

app = FastAPI()

@app.api_route(
    "/admin/export/{record_id}",
    methods=["GET", "POST"]
)
async def export_record(record_id: int):
    return {"record_id": record_id}
`

	err := os.WriteFile(
		filepath.Join(tmp, "routes.py"),
		[]byte(source),
		0644,
	)
	if err != nil {
		t.Fatal(err)
	}

	script := filepath.Join(
		"..",
		"scripts",
		"extract_source_surface.py",
	)

	cmd := exec.Command("python3", script, tmp)

	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("extractor failed: %v", err)
	}

	var result struct {
		Routes []struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"routes"`
	}

	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("invalid extractor JSON: %v", err)
	}

	expected := map[string]bool{
		"GET /admin/export/{record_id}":  false,
		"POST /admin/export/{record_id}": false,
	}

	for _, route := range result.Routes {
		key := route.Method + " " + route.Path
		if _, ok := expected[key]; ok {
			expected[key] = true
		}
	}

	for route, found := range expected {
		if !found {
			t.Errorf("ARTEX failed to detect route: %s", route)
		}
	}
}

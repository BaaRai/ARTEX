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
from fastapi import FastAPI, Depends

app = FastAPI()

@app.get("/health")
async def health():
    return {"ok": True}

@app.api_route(
    "/admin/export/{record_id}",
    methods=["GET", "POST"]
)
async def export_record(record_id: int):
    return {"record_id": record_id}

@app.api_route(path="/keyword", methods=["POST"])
async def keyword():
    pass

@app.api_route(
    "/dependency",
    dependencies=[Depends(get_user(role))],
    methods=["POST", "DELETE"],
)
async def dependency():
    pass

@app.api_route("/tuple", methods=("POST",))
async def tuple_route():
    pass

@app.api_route("/set", methods={"POST"})
async def set_route():
    pass
`

	if err := os.WriteFile(
		filepath.Join(tmp, "app.py"),
		[]byte(source),
		0644,
	); err != nil {
		t.Fatalf("failed to write Python fixture: %v", err)
	}

	cmd := exec.Command(
		"python3",
		"../scripts/extract_source_surface.py",
		"--root",
		tmp,
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf(
			"extract_source_surface.py failed: %v\nOutput:\n%s",
			err,
			string(output),
		)
	}

	var result struct {
		Routes []struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"routes"`
	}

	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf(
			"failed to parse extractor JSON: %v\nOutput:\n%s",
			err,
			string(output),
		)
	}

	expected := map[string]bool{
		"GET /admin/export/{record_id}":  false,
		"POST /admin/export/{record_id}": false,
		"POST /keyword":                  false,
		"POST /dependency":               false,
		"DELETE /dependency":             false,
		"POST /tuple":                    false,
		"POST /set":                      false,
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

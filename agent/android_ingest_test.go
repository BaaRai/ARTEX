package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/android"
	"github.com/Autumn-27/artex/db"
)

func TestAndroidSurfaceCellsVectorsAndDeviceFlag(t *testing.T) {
	yes := true
	surf := &android.Surface{
		App: android.AppInfo{Package: "com.example.lab", Debuggable: &yes},
		Components: []android.Component{
			{
				Type: "activity", Name: "com.example.lab.MainActivity", ExportedEffective: true,
				IntentFilters: []android.IntentFilter{{Data: []android.DataSpec{{Scheme: "lab", Host: "open"}}}},
			},
			{Type: "service", Name: "com.example.lab.InternalService", ExportedEffective: false},
			{Type: "provider", Name: "com.example.lab.DataProvider", ExportedEffective: true, Authorities: []string{"com.example.lab.data"}},
		},
		Secrets: []android.SecretRef{
			{Kind: "google_api_key"},
			{Kind: "google_api_key"},
			{Kind: "jwt"},
		},
	}
	cells := androidSurfaceCells(surf, "com.example.lab", 42, "")
	type key struct{ surface, vector, risk, actor string }
	got := map[key]db.AndroidFrontierCell{}
	for _, c := range cells {
		k := key{c.Surface, c.Vector, c.RiskArea, c.Actor}
		if _, dup := got[k]; dup {
			t.Fatalf("duplicate cell %+v", c)
		}
		got[k] = c
	}
	want := []db.AndroidFrontierCell{
		{Surface: "android:com.example.lab/.MainActivity", Vector: "activity", RiskArea: db.AndroidRiskExportedComponent, Actor: "app:external", AssetID: 42},
		{Surface: "android:com.example.lab/.MainActivity", Vector: "deeplink", RiskArea: db.AndroidRiskDeeplink, Actor: "app:external", RequiresDevice: true, AssetID: 42},
		{Surface: "android:com.example.lab/.DataProvider", Vector: "provider", RiskArea: db.AndroidRiskExportedComponent, Actor: "app:external", AssetID: 42},
		{Surface: "content://com.example.lab.data", Vector: "provider", RiskArea: db.AndroidRiskProviderAccess, Actor: "app:external", RequiresDevice: true, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "manifest", RiskArea: db.AndroidRiskInsecureConfig, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "secret:google_api_key", RiskArea: db.AndroidRiskHardcodedSecret, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "secret:jwt", RiskArea: db.AndroidRiskHardcodedSecret, AssetID: 42},
	}
	if len(got) != len(want) {
		t.Fatalf("cells = %d, want %d: %+v", len(got), len(want), cells)
	}
	for _, w := range want {
		k := key{w.Surface, w.Vector, w.RiskArea, w.Actor}
		c, ok := got[k]
		if !ok {
			t.Fatalf("missing cell %+v in %+v", w, cells)
		}
		if c.RequiresDevice != w.RequiresDevice || c.AssetID != w.AssetID {
			t.Fatalf("cell %+v = %+v, want %+v", k, c, w)
		}
	}

	// No risky flags and no secrets -> no config/secret cells.
	clean := androidSurfaceCells(&android.Surface{App: android.AppInfo{Package: "com.example.lab"}}, "com.example.lab", 1, "shell")
	if len(clean) != 0 {
		t.Fatalf("clean app produced cells: %+v", clean)
	}
}

func TestAndroidValidSHA256(t *testing.T) {
	valid := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if !androidValidSHA256(valid) || !androidValidSHA256(strings.ToUpper(valid)) {
		t.Fatal("valid SHA-256 rejected")
	}
	for _, bad := range []string{"", "abc", strings.Repeat("z", 64), strings.Repeat("a", 63), strings.Repeat("a", 65)} {
		if androidValidSHA256(bad) {
			t.Errorf("invalid SHA-256 accepted: %q", bad)
		}
	}
}

func TestAndroidSurfaceCellsClampAndCap(t *testing.T) {
	pkg := "com." + strings.Repeat("a", 190) + ".app"
	if len(pkg) > 200 {
		t.Fatalf("test package too long: %d", len(pkg))
	}
	longName := pkg + "." + strings.Repeat("Component", 60)
	surf := &android.Surface{
		App: android.AppInfo{Package: pkg},
		Components: []android.Component{
			{Type: "activity", Name: longName, ExportedEffective: true},
			{Type: "provider", Name: pkg + ".P", ExportedEffective: true, Authorities: []string{strings.Repeat("authority", 60)}},
		},
	}
	cells := androidSurfaceCells(surf, pkg, 1, "app:"+strings.Repeat("x", 400))
	if len(cells) < 3 {
		t.Fatalf("cells = %d, want at least 3", len(cells))
	}
	for _, c := range cells {
		if n := len([]rune(c.Surface)); n > db.MaxCoverageSurface {
			t.Fatalf("surface length %d > %d: %q", n, db.MaxCoverageSurface, c.Surface)
		}
		if n := len([]rune(c.Vector)); n > db.MaxCoverageVector {
			t.Fatalf("vector length %d > %d: %q", n, db.MaxCoverageVector, c.Vector)
		}
		if n := len([]rune(c.Actor)); n > db.MaxCoverageActor {
			t.Fatalf("actor length %d > %d", n, db.MaxCoverageActor)
		}
	}

	many := &android.Surface{App: android.AppInfo{Package: "com.example.many"}}
	for i := 0; i < db.MaxFrontierCellsPerTask+500; i++ {
		many.Components = append(many.Components, android.Component{
			Type: "activity", Name: fmt.Sprintf("com.example.many.C%d", i), ExportedEffective: true,
		})
	}
	capped := androidSurfaceCells(many, "com.example.many", 1, "")
	if len(capped) != db.MaxFrontierCellsPerTask {
		t.Fatalf("cell cap = %d, want %d", len(capped), db.MaxFrontierCellsPerTask)
	}
}

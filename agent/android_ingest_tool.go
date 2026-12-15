package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/android"
	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	androidIngestMaxFileBytes   = 16 << 20
	androidIngestMaxHosts       = 500
	androidIngestMaxHostSources = 20
	androidIngestMaxSourceLen   = 200
	androidExternalActor        = "app:external"
)

func androidValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}

// androidComponentSurface renders the stable surface label of one component:
// android:<package>/<relative component name>.
func androidComponentSurface(pkg, component string) string {
	name := strings.TrimSpace(component)
	rel := name
	if strings.HasPrefix(name, pkg+".") {
		rel = "." + strings.TrimPrefix(name, pkg+".")
	}
	if rel == "" {
		rel = name
	}
	return "android:" + pkg + "/" + rel
}

func androidIntentFilterHasData(f android.IntentFilter) bool {
	for _, d := range f.Data {
		if d.Scheme != "" || d.Host != "" || d.Port != "" || d.Path != "" || d.PathPrefix != "" || d.PathPattern != "" || d.MIMEType != "" {
			return true
		}
	}
	return false
}

func androidNetworkConfigRisky(configs []android.NetworkSecurityConfig) bool {
	for _, c := range configs {
		if c.BaseCleartext != nil && *c.BaseCleartext {
			return true
		}
		for _, d := range c.Domains {
			if d.Cleartext != nil && *d.Cleartext {
				return true
			}
		}
	}
	return false
}

// androidSurfaceCells derives deterministic frontier candidates from a parsed
// APK surface. Exported components are static-closable manifest cells; deep
// links and provider authorities require a device and stay out of the static
// phase stop. App config and hardcoded-secret cells are static as well.
func androidSurfaceCells(s *android.Surface, pkg string, appAssetID int64, caller string) []db.AndroidFrontierCell {
	if caller == "" {
		caller = androidExternalActor
	}
	var cells []db.AndroidFrontierCell
	full := func() bool { return len(cells) >= db.MaxFrontierCellsPerTask }
	add := func(c db.AndroidFrontierCell) {
		c.Surface = db.ClampCoverageField(db.NormalizeCoverageField(c.Surface), db.MaxCoverageSurface)
		c.Vector = db.ClampCoverageField(db.NormalizeCoverageField(strings.ToLower(strings.TrimSpace(c.Vector))), db.MaxCoverageVector)
		c.Actor = db.ClampCoverageField(db.NormalizeCoverageField(c.Actor), db.MaxCoverageActor)
		cells = append(cells, c)
	}
	for _, c := range s.Components {
		if full() {
			break
		}
		if !c.ExportedEffective {
			continue
		}
		surface := androidComponentSurface(pkg, c.Name)
		add(db.AndroidFrontierCell{
			Surface:        surface,
			Vector:         c.Type,
			RiskArea:       db.AndroidRiskExportedComponent,
			Actor:          caller,
			RequiresDevice: false,
			AssetID:        appAssetID,
		})
		hasData := false
		for _, f := range c.IntentFilters {
			if androidIntentFilterHasData(f) {
				hasData = true
				break
			}
		}
		if hasData && !full() {
			add(db.AndroidFrontierCell{
				Surface:        surface,
				Vector:         "deeplink",
				RiskArea:       db.AndroidRiskDeeplink,
				Actor:          caller,
				RequiresDevice: true,
				AssetID:        appAssetID,
			})
		}
		if strings.EqualFold(c.Type, "provider") && !full() {
			for _, authority := range c.Authorities {
				if full() {
					break
				}
				authority = strings.TrimSpace(authority)
				if authority == "" {
					continue
				}
				add(db.AndroidFrontierCell{
					Surface:        "content://" + authority,
					Vector:         "provider",
					RiskArea:       db.AndroidRiskProviderAccess,
					Actor:          caller,
					RequiresDevice: true,
					AssetID:        appAssetID,
				})
			}
		}
	}

	riskyConfig := (s.App.Debuggable != nil && *s.App.Debuggable) ||
		(s.App.AllowBackup != nil && *s.App.AllowBackup) ||
		(s.App.UsesCleartext != nil && *s.App.UsesCleartext) ||
		androidNetworkConfigRisky(s.NetworkSecurity)
	if riskyConfig && !full() {
		add(db.AndroidFrontierCell{
			Surface:        "android:" + pkg,
			Vector:         "manifest",
			RiskArea:       db.AndroidRiskInsecureConfig,
			RequiresDevice: false,
			AssetID:        appAssetID,
		})
	}
	seenSecretKinds := map[string]bool{}
	for _, sec := range s.Secrets {
		if full() {
			break
		}
		kind := strings.ToLower(strings.TrimSpace(sec.Kind))
		if kind == "" {
			kind = "secret"
		}
		if seenSecretKinds[kind] {
			continue
		}
		seenSecretKinds[kind] = true
		add(db.AndroidFrontierCell{
			Surface:        "android:" + pkg,
			Vector:         "secret:" + kind,
			RiskArea:       db.AndroidRiskHardcodedSecret,
			RequiresDevice: false,
			AssetID:        appAssetID,
		})
	}
	sort.SliceStable(cells, func(i, j int) bool {
		a, b := cells[i], cells[j]
		if a.Surface != b.Surface {
			return a.Surface < b.Surface
		}
		if a.Vector != b.Vector {
			return a.Vector < b.Vector
		}
		if a.RiskArea != b.RiskArea {
			return a.RiskArea < b.RiskArea
		}
		return a.Actor < b.Actor
	})
	return cells
}

func androidQuotedJSON(v any) string {
	b, _ := json.Marshal(v)
	return strconv.Quote(string(b))
}

// ingestAndroidSurface reads the JSON document produced by
// artex-android-surface; it registers the app asset and declared-scope hosts,
// records SDK/out-of-scope hosts only as third_party_intel facts, and seeds
// vector/device-required frontier candidates only when the app package is a
// declared task scope root. It never adds task_scope rows or network scope.
func (t *ToolSet) ingestAndroidSurface() actool.CoreTool {
	const name = "ingest_android_surface"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Ingest the JSON output of artex-android-surface (-o android_surface.json) by path.\n" +
			"path is relative to your working directory; a path outside it, a symlink or a non-regular file is refused.\n" +
			"Registers the app asset, registers embedded hosts only when they are not third_party and fall inside a declared domain/IP root through insert_assets, and records every SDK/third-party or out-of-scope host as a third_party_intel fact (never an asset and never task_scope). " +
			"Seeds frontier candidates with their entry vector and requires_device flag (exported components, deep links, provider authorities, risky app config, hardcoded-secret kinds) only when the app package is a declared app scope root and the task is in coverage mode; otherwise it returns frontier_skipped and adds no blocking cell. " +
			"Use the android_apk coverage profile for the matching risk areas (exported_component, deeplink, provider_access, insecure_config, hardcoded_secret). " +
			"Never paste secret values into notes: the surface document only carries redacted previews/hashes.\n" +
			"Returns: {package, app_asset_id, exported_components, frontier_candidates, frontier_cells_added, ledger_entries_added, frontier_capped, frontier_skipped, app_in_declared_scope, coverage_mode, assets_written, asset_errors, hosts_in_scope, hosts_third_party_intel, hosts_out_of_scope_intel, intel_facts_written, intel_facts_existing, fact_errors}",
		Schema: obj(map[string]any{
			"path": str("path of the artex-android-surface JSON file, relative to your working directory"),
			"actor": map[string]any{
				"type":        "string",
				"maxLength":   db.MaxCoverageActor,
				"description": "optional caller identity for exported component/deep link/provider cells (default app:external)",
			},
		}, "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runIngestAndroidSurface(ctx, in, tc)
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runIngestAndroidSurface(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.as == nil {
		return actool.Errorf("ingest_android_surface is not enabled: AssetStore is not initialized"), nil
	}
	if t.taskID <= 0 {
		return actool.Errorf("ingest_android_surface requires a task context"), nil
	}
	var a struct {
		Path  string `json:"path"`
		Actor string `json:"actor"`
	}
	if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Path) == "" {
		return actool.Errorf("path is required"), nil
	}
	root := ""
	if tc != nil {
		root = tc.WorkingDir
	}
	f, err := openScanOutputInBase(t.workBase, root, a.Path)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, androidIngestMaxFileBytes+1))
	if err != nil {
		return actool.Errorf("read: the file could not be read"), nil
	}
	if len(raw) > androidIngestMaxFileBytes {
		return actool.Errorf(fmt.Sprintf("the surface file is over the %d byte cap", androidIngestMaxFileBytes)), nil
	}
	var surf android.Surface
	if err := json.Unmarshal(raw, &surf); err != nil {
		return actool.Errorf("the file could not be read as an artex.android_surface.v1 document"), nil
	}
	if surf.Schema != android.SchemaVersion {
		return actool.Errorf(fmt.Sprintf("unsupported surface schema %q (want %s)", surf.Schema, android.SchemaVersion)), nil
	}
	pkg, err := db.NormalizeAndroidPackage(surf.App.Package)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	actor := db.NormalizeCoverageField(strings.TrimSpace(a.Actor))
	if actor == "" {
		actor = androidExternalActor
	}
	if utf8.RuneCountInString(actor) > db.MaxCoverageActor {
		return actool.Errorf(fmt.Sprintf("actor is too long (max %d)", db.MaxCoverageActor)), nil
	}
	apkSHA := strings.ToLower(strings.TrimSpace(surf.APK.SHA256))
	if !androidValidSHA256(apkSHA) {
		apkSHA = "unknown"
	}

	appName := strings.TrimSpace(surf.App.Label)
	if appName == "" {
		appName = pkg
	}
	if utf8.RuneCountInString(appName) > 200 {
		appName = string([]rune(appName)[:200])
	}
	appAssetID, err := t.as.UpsertApp(db.UpsertAppReq{
		Name:        appName,
		BundleID:    pkg,
		Description: "Android package " + pkg + " (APK sha256 " + apkSHA + ")",
		TaskID:      t.taskID,
	})
	if err != nil {
		return actool.Errorf("register app asset: " + err.Error()), nil
	}
	var sourceNodeID *int64
	if t.ownerNode > 0 {
		id := t.ownerNode
		sourceNodeID = &id
	}
	_ = t.as.SetTaskAssetSource(t.taskID, appAssetID, "agent",
		"registered via ingest_android_surface (APK sha256 "+apkSHA+")", sourceNodeID)
	t.writes.Assets++
	t.anchorOwner(appAssetID)
	if t.notify != nil {
		t.notify()
	}

	// Hosts: deduplicate by normalized host, classify by third_party and declared scope.
	type hostInfo struct {
		host       string
		thirdParty bool
		sources    []string
		sourceSet  map[string]bool
	}
	hostMap := map[string]*hostInfo{}
	for _, h := range surf.Hosts {
		norm := scanHost(h.Host)
		if norm == "" {
			continue
		}
		info := hostMap[norm]
		if info == nil {
			info = &hostInfo{host: norm, sourceSet: map[string]bool{}}
			hostMap[norm] = info
		}
		info.thirdParty = info.thirdParty || h.ThirdParty
		for _, raw := range h.Sources {
			if len(info.sources) >= androidIngestMaxHostSources {
				break
			}
			src := db.ClampCoverageField(db.NormalizeCoverageField(raw), androidIngestMaxSourceLen)
			if src == "" || info.sourceSet[src] {
				continue
			}
			info.sourceSet[src] = true
			info.sources = append(info.sources, src)
		}
	}
	hosts := make([]*hostInfo, 0, len(hostMap))
	for _, h := range hostMap {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].host < hosts[j].host })
	if len(hosts) > androidIngestMaxHosts {
		hosts = hosts[:androidIngestMaxHosts]
	}

	var assets []assetInputItem
	var facts []factItem
	inScopeHosts, thirdPartyHosts, outOfScopeHosts := 0, 0, 0
	for _, h := range hosts {
		detail := androidQuotedJSON(map[string]any{
			"package": pkg, "host": h.host, "third_party": h.thirdParty, "sources": h.sources,
		})
		if h.thirdParty {
			thirdPartyHosts++
			facts = append(facts, factItem{
				Summary: "android surface third-party SDK host: " + h.host + ", intel only, not in scope",
				Detail:  detail,
				Source:  factSourceThirdPartyIntel,
			})
			continue
		}
		inScope, err := t.as.HostInDeclaredScope(t.taskID, h.host)
		if err != nil {
			return actool.Errorf("host scope check: " + err.Error()), nil
		}
		if !inScope {
			outOfScopeHosts++
			facts = append(facts, factItem{
				Summary: "android surface external host: " + h.host + ", outside declared scope, intel only",
				Detail:  detail,
				Source:  factSourceThirdPartyIntel,
			})
			continue
		}
		inScopeHosts++
		if ip := net.ParseIP(h.host); ip != nil {
			assets = append(assets, assetInputItem{Type: "ip", IP: h.host})
		} else {
			assets = append(assets, assetInputItem{Type: "subdomain", Domain: h.host})
		}
	}

	cells := androidSurfaceCells(&surf, pkg, appAssetID, actor)
	exportedComponents := 0
	for _, c := range surf.Components {
		if c.ExportedEffective {
			exportedComponents++
		}
	}

	declared, err := t.as.AppInDeclaredScope(t.taskID, pkg)
	if err != nil {
		return actool.Errorf("app scope check: " + err.Error()), nil
	}
	mode, _, _, err := t.as.TaskCoverageConfig(t.taskID)
	if err != nil {
		return actool.Errorf("coverage config: " + err.Error()), nil
	}
	coverageMode := mode == db.TaskModeCoverage
	out := map[string]any{
		"package":                  pkg,
		"app_asset_id":             appAssetID,
		"exported_components":      exportedComponents,
		"frontier_candidates":      len(cells),
		"app_in_declared_scope":    declared,
		"coverage_mode":            coverageMode,
		"hosts_in_scope":           inScopeHosts,
		"hosts_third_party_intel":  thirdPartyHosts,
		"hosts_out_of_scope_intel": outOfScopeHosts,
	}
	frontierAdded, ledgerAdded, frontierCapped := 0, 0, false
	switch {
	case len(cells) == 0:
		// nothing to seed (no exported surface or risky config observed)
	case !coverageMode:
		out["frontier_skipped"] = "task is not in coverage mode"
	case !declared:
		out["frontier_skipped"] = "app package is not in the task's declared scope; add an app scope entry for " + pkg
	default:
		evidence := "android_surface.json sha256=" + apkSHA
		frontierAdded, ledgerAdded, frontierCapped, err = t.as.IngestAndroidSurfaceCells(t.taskID, pkg, cells, evidence)
		if errors.Is(err, db.ErrAndroidAppNotInDeclaredScope) {
			declared = false
			out["app_in_declared_scope"] = false
			out["frontier_skipped"] = "app package is not in the task's declared scope; add an app scope entry for " + pkg
		} else if err != nil {
			return actool.Errorf("ingest android frontier: " + err.Error()), nil
		}
	}
	out["frontier_cells_added"] = frontierAdded
	out["ledger_entries_added"] = ledgerAdded
	out["frontier_capped"] = frontierCapped

	if len(assets) > 0 {
		rawAssets, _ := json.Marshal(map[string]any{"assets": assets})
		r, err := t.insertAssets().Call(ctx, rawAssets, nil)
		if err != nil || r.IsError {
			return r, err
		}
		var res struct {
			Results []json.RawMessage `json:"results"`
			Errors  []struct {
				Error string `json:"error"`
			} `json:"errors"`
		}
		_ = json.Unmarshal([]byte(r.Flatten()), &res)
		out["assets_written"] = len(res.Results)
		if len(res.Errors) > 0 {
			var errs []string
			for _, e := range res.Errors[:min(len(res.Errors), scanNotableMax)] {
				errs = append(errs, e.Error)
			}
			out["asset_errors"] = map[string]any{"count": len(res.Errors), "first": errs}
		}
	}
	facts = append(facts, factItem{
		Summary: fmt.Sprintf("android surface ingested: %d exported components, %d frontier candidates, %d hosts classified",
			exportedComponents, len(cells), len(hosts)),
		Detail: androidQuotedJSON(map[string]any{
			"package": pkg, "apk_sha256": apkSHA, "exported_components": exportedComponents,
			"frontier_candidates": len(cells),
			"hosts_in_scope":      inScopeHosts, "hosts_third_party_intel": thirdPartyHosts,
			"hosts_out_of_scope_intel": outOfScopeHosts,
		}),
		Source: factSourceToolOutput,
	})
	written, existing, factErrs, err := t.recordScanFacts(facts)
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	out["intel_facts_written"], out["intel_facts_existing"] = written, existing
	if len(factErrs) > 0 {
		out["fact_errors"] = factErrs
	}
	return jsonResult(out)
}

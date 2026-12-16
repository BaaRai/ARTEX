package android

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Bounds of the additional static facts. Every list is capped so a hostile or
// very large package cannot grow the document without limit.
const (
	maxCustomPermissions  = 500
	maxMetaDataListed     = 100
	maxMetaDataValueLen   = 256
	maxComponentPathSpecs = 50
	maxProviderPathFiles  = 50
	maxProviderPathItems  = 200
	maxBackupRuleFiles    = 50
	maxBackupRuleItems    = 200
	maxFrameworkEvidence  = 5
)

// CustomPermission is one <permission> the package declares. ProtectionLevel is
// the base level followed by its flags, for example "signature|privileged";
// a declaration without the attribute is "normal", as on the platform.
type CustomPermission struct {
	Name            string `json:"name"`
	ProtectionLevel string `json:"protection_level"`
	Group           string `json:"permission_group,omitempty"`
}

// PathSpec is the path, path prefix or path pattern of a <grant-uri-permission>.
type PathSpec struct {
	Path        string `json:"path,omitempty"`
	PathPrefix  string `json:"path_prefix,omitempty"`
	PathPattern string `json:"path_pattern,omitempty"`
}

// PathPermission is one <path-permission> of a provider.
type PathPermission struct {
	Path            string `json:"path,omitempty"`
	PathPrefix      string `json:"path_prefix,omitempty"`
	PathPattern     string `json:"path_pattern,omitempty"`
	Permission      string `json:"permission,omitempty"`
	ReadPermission  string `json:"read_permission,omitempty"`
	WritePermission string `json:"write_permission,omitempty"`
}

// MetaData is one relevant <meta-data> entry. Value holds the literal value, or
// a raw resource reference ("@0x7f...") when the manifest points at a resource.
// A value that looks like a credential is never emitted: Value then holds a
// redacted preview, Redacted is true and ValueSHA256 identifies the value.
type MetaData struct {
	Name        string `json:"name"`
	Value       string `json:"value,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Redacted    bool   `json:"redacted,omitempty"`
	ValueSHA256 string `json:"value_sha256,omitempty"`
}

// ProviderPath is one entry of a FileProvider paths file. Broad marks an entry
// that shares a whole root: a root-path, or a path that is empty, "." or "/".
type ProviderPath struct {
	Type  string `json:"type"`
	Name  string `json:"name,omitempty"`
	Path  string `json:"path,omitempty"`
	Broad bool   `json:"broad,omitempty"`
}

// ProviderPathsFile is one res/xml file whose root element is <paths>.
type ProviderPathsFile struct {
	File           string         `json:"file"`
	Paths          []ProviderPath `json:"paths"`
	PathsTruncated bool           `json:"paths_truncated,omitempty"`
}

// BackupRule is one include or exclude of a backup rules file. Section is
// "cloud-backup" or "device-transfer" in a data extraction rules file and empty
// in a full backup content file.
type BackupRule struct {
	Section      string `json:"section,omitempty"`
	Action       string `json:"action"`
	Domain       string `json:"domain,omitempty"`
	Path         string `json:"path,omitempty"`
	RequireFlags string `json:"require_flags,omitempty"`
}

// BackupRulesFile is one res/xml file whose root element is
// <full-backup-content> or <data-extraction-rules>.
type BackupRulesFile struct {
	File                       string       `json:"file"`
	Kind                       string       `json:"kind"`
	CloudBackupNeedsEncryption *bool        `json:"cloud_backup_requires_encryption,omitempty"`
	Rules                      []BackupRule `json:"rules"`
	RulesTruncated             bool         `json:"rules_truncated,omitempty"`
}

// Framework is one application framework recognized from bundled files.
// HermesBytecode is set for React Native when the JavaScript bundle is present:
// true when it is compiled Hermes bytecode, false when it is JavaScript text.
type Framework struct {
	Name           string   `json:"name"`
	Evidence       []string `json:"evidence"`
	HermesBytecode *bool    `json:"hermes_bytecode,omitempty"`
}

// applyManifestFacts reads the <manifest> attributes and the <permission>
// declarations that the base extraction leaves out.
func (s *Surface) applyManifestFacts(root *xmlNode) {
	s.App.SharedUserID = attrString(root, "sharedUserId")
	split := attrString(root, "split")
	feature := attrBool(root, "isFeatureSplit")
	required := attrBool(root, "isSplitRequired")
	if split != "" || feature != nil || required != nil {
		s.Splits = &SplitSet{Split: split, FeatureSplit: feature, SplitRequired: required}
	}
	seen := map[string]struct{}{}
	for _, kid := range root.Kids {
		if !strings.EqualFold(kid.Tag, "permission") {
			continue
		}
		name := attrString(kid, "name")
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		if len(s.CustomPerms) >= maxCustomPermissions {
			s.noteTruncated("custom_permissions")
			break
		}
		seen[name] = struct{}{}
		s.CustomPerms = append(s.CustomPerms, CustomPermission{
			Name:            name,
			ProtectionLevel: protectionLevelName(kid.Attrs["protectionLevel"]),
			Group:           attrString(kid, "permissionGroup"),
		})
	}
}

// applyApplicationFacts reads the <application> attributes and meta-data that
// the base extraction leaves out.
func (s *Surface) applyApplicationFacts(appNode *xmlNode) {
	app := &s.App
	app.TaskAffinity = attrPresent(appNode, "taskAffinity")
	app.FullBackupContent = attrString(appNode, "fullBackupContent")
	app.DataExtractionRules = attrString(appNode, "dataExtractionRules")
	app.FullBackupOnly = attrBool(appNode, "fullBackupOnly")
	app.BackupAgent = attrString(appNode, "backupAgent")
	var cut bool
	if s.MetaData, cut = collectMetaData(appNode); cut {
		s.noteTruncated("meta_data")
	}
}

// noteTruncated records, once, the name of a top-level list that reached its
// cap, so a reader never takes a cut list for the whole list.
func (s *Surface) noteTruncated(list string) {
	for _, have := range s.Truncated {
		if have == list {
			return
		}
	}
	s.Truncated = append(s.Truncated, list)
}

// applyComponentFacts adds the task, launch mode, URI grant and meta-data facts
// of one component. FactsTruncated is set when one of its lists reached its cap.
func applyComponentFacts(c *Component, kind string, node *xmlNode) {
	c.TaskAffinity = attrPresent(node, "taskAffinity")
	c.LaunchMode = launchModeName(attrString(node, "launchMode"))
	if kind == "provider" {
		c.GrantURIPermissions = attrBool(node, "grantUriPermissions")
		for _, kid := range node.Kids {
			switch strings.ToLower(kid.Tag) {
			case "grant-uri-permission":
				spec := PathSpec{
					Path:        attrString(kid, "path"),
					PathPrefix:  attrString(kid, "pathPrefix"),
					PathPattern: attrString(kid, "pathPattern"),
				}
				switch {
				case spec == (PathSpec{}):
				case len(c.URIGrantPaths) >= maxComponentPathSpecs:
					c.FactsTruncated = true
				default:
					c.URIGrantPaths = append(c.URIGrantPaths, spec)
				}
			case "path-permission":
				pp := PathPermission{
					Path:            attrString(kid, "path"),
					PathPrefix:      attrString(kid, "pathPrefix"),
					PathPattern:     attrString(kid, "pathPattern"),
					Permission:      attrString(kid, "permission"),
					ReadPermission:  attrString(kid, "readPermission"),
					WritePermission: attrString(kid, "writePermission"),
				}
				switch {
				case pp == (PathPermission{}):
				case len(c.PathPermissions) >= maxComponentPathSpecs:
					c.FactsTruncated = true
				default:
					c.PathPermissions = append(c.PathPermissions, pp)
				}
			}
		}
	}
	var cut bool
	if c.MetaData, cut = collectMetaData(node); cut {
		c.FactsTruncated = true
	}
}

// applyIntentFilterFacts records the App Link verification request of a filter.
func applyIntentFilterFacts(f *IntentFilter, node *xmlNode) {
	f.AutoVerify = attrBool(node, "autoVerify")
	f.WebLink = isWebLinkFilter(*f)
}

// isWebLinkFilter reports whether a filter handles http or https links opened
// from a browser: a VIEW action, the BROWSABLE category and a web scheme. Such
// a filter is an Android App Link only when it also asks for verification.
func isWebLinkFilter(f IntentFilter) bool {
	view, browsable, web := false, false, false
	for _, a := range f.Actions {
		if a == "android.intent.action.VIEW" {
			view = true
		}
	}
	for _, c := range f.Categories {
		if c == "android.intent.category.BROWSABLE" {
			browsable = true
		}
	}
	for _, d := range f.Data {
		switch strings.ToLower(d.Scheme) {
		case "http", "https":
			web = true
		}
	}
	return view && browsable && web
}

// attrPresent returns the attribute value, keeping an explicitly empty value
// apart from an absent attribute.
func attrPresent(n *xmlNode, name string) *string {
	if n == nil {
		return nil
	}
	raw, ok := n.Attrs[name]
	if !ok {
		return nil
	}
	v := strings.TrimSpace(raw)
	return &v
}

var protectionBaseNames = []string{"normal", "dangerous", "signature", "signatureOrSystem", "internal"}

var protectionFlagNames = []struct {
	bit  uint64
	name string
}{
	{0x10, "privileged"},
	{0x20, "development"},
	{0x40, "appop"},
	{0x80, "pre23"},
	{0x100, "installer"},
	{0x200, "verifier"},
	{0x400, "preinstalled"},
	{0x800, "setup"},
	{0x1000, "instant"},
	{0x2000, "runtime"},
	{0x4000, "oem"},
	{0x8000, "vendorPrivileged"},
}

// protectionLevelName renders a protectionLevel attribute, numeric in a compiled
// manifest and symbolic in a plain one, as the base level followed by its flags
// in a fixed order. Bits and words it does not know are kept verbatim.
func protectionLevelName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return protectionBaseNames[0]
	}
	if v, ok := parseManifestInt(raw); ok {
		return renderProtectionLevel(v, nil)
	}
	var value uint64
	var unknown []string
	baseSet := false
	for _, tok := range strings.Split(raw, "|") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		matched := false
		for i, name := range protectionBaseNames {
			if strings.EqualFold(tok, name) {
				if !baseSet {
					value |= uint64(i)
					baseSet = true
				}
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		if strings.EqualFold(tok, "system") {
			tok = "privileged"
		}
		for _, f := range protectionFlagNames {
			if strings.EqualFold(tok, f.name) {
				value |= f.bit
				matched = true
				break
			}
		}
		if !matched {
			unknown = append(unknown, tok)
		}
	}
	return renderProtectionLevel(value, unknown)
}

func renderProtectionLevel(value uint64, unknown []string) string {
	base := value & 0xf
	parts := make([]string, 0, 4)
	if int(base) < len(protectionBaseNames) {
		parts = append(parts, protectionBaseNames[base])
	} else {
		parts = append(parts, "0x"+strconv.FormatUint(base, 16))
	}
	rest := value &^ 0xf
	for _, f := range protectionFlagNames {
		if rest&f.bit != 0 {
			parts = append(parts, f.name)
			rest &^= f.bit
		}
	}
	if rest != 0 {
		parts = append(parts, "0x"+strconv.FormatUint(rest, 16))
	}
	parts = append(parts, unknown...)
	return strings.Join(parts, "|")
}

// parseManifestInt accepts the two integer forms a compiled manifest attribute
// takes in this package: decimal and "0x" hexadecimal.
func parseManifestInt(raw string) (uint64, bool) {
	if len(raw) > 2 && (raw[:2] == "0x" || raw[:2] == "0X") {
		v, err := strconv.ParseUint(raw[2:], 16, 32)
		return v, err == nil
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	return v, err == nil
}

var launchModeNames = []string{"standard", "singleTop", "singleTask", "singleInstance", "singleInstancePerTask"}

// launchModeName renders a launchMode attribute, an enum number in a compiled
// manifest, as its name. A value it does not know is kept verbatim.
func launchModeName(raw string) string {
	if raw == "" {
		return ""
	}
	if v, ok := parseManifestInt(raw); ok && int(v) < len(launchModeNames) {
		return launchModeNames[v]
	}
	for _, name := range launchModeNames {
		if strings.EqualFold(raw, name) {
			return name
		}
	}
	return raw
}

// metaDataNameHints selects the meta-data entries worth reporting: keys and
// identifiers of third-party services, endpoints, and switches that change the
// security posture. Everything else (themes, fonts, feature toggles) is noise.
var metaDataNameHints = []string{
	"key", "token", "secret", "passw", "client_id", "clientid", "app_id", "appid",
	"application_id", "applicationid", "url", "uri", "endpoint", "host", "domain",
	"server", "provider_paths", "safebrowsing", "safe_browsing", "debug",
	"environment", "cleartext", "backup",
}

var metaDataSecretHints = []string{"key", "token", "secret", "passw"}

func metaDataRelevant(name string) bool {
	low := strings.ToLower(name)
	for _, hint := range metaDataNameHints {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}

// metaDataSecret reports whether a literal meta-data value must be redacted:
// the name says it is a credential, or the value matches a credential pattern.
// Resource references, booleans, numbers and short values are not credentials.
func metaDataSecret(name, value string) bool {
	if len(value) < 8 || strings.HasPrefix(value, "@") {
		return false
	}
	if _, err := strconv.ParseFloat(value, 64); err == nil {
		return false
	}
	for _, pat := range secretPatterns {
		if pat.re.MatchString(value) {
			return true
		}
	}
	low := strings.ToLower(name)
	for _, hint := range metaDataSecretHints {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}

// collectMetaData returns the relevant <meta-data> children of node, sorted and
// capped, and whether the cap cut the list.
func collectMetaData(node *xmlNode) ([]MetaData, bool) {
	var out []MetaData
	for _, kid := range node.Kids {
		if !strings.EqualFold(kid.Tag, "meta-data") {
			continue
		}
		name := attrString(kid, "name")
		if name == "" || !metaDataRelevant(name) {
			continue
		}
		md := MetaData{Name: name, Resource: attrString(kid, "resource")}
		if value := attrString(kid, "value"); value != "" {
			if metaDataSecret(name, value) {
				sum := sha256.Sum256([]byte(value))
				md.Value = redactSecret("meta_data", value)
				md.Redacted = true
				md.ValueSHA256 = hex.EncodeToString(sum[:])
			} else {
				if len(value) > maxMetaDataValueLen {
					value = value[:maxMetaDataValueLen]
				}
				md.Value = value
			}
		}
		out = append(out, md)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		return out[i].Resource < out[j].Resource
	})
	if len(out) > maxMetaDataListed {
		return out[:maxMetaDataListed], true
	}
	return out, false
}

// applyResourceXML classifies one res/xml document that is not a network
// security config: a FileProvider paths file or a backup rules file. A compiled
// manifest refers to these files by resource id, which this package does not
// resolve, so they are recognized by their root element.
func (s *Surface) applyResourceXML(name string, data []byte) {
	root, err := parseXMLDocument(data)
	if err != nil {
		return
	}
	switch strings.ToLower(root.Tag) {
	case "paths":
		if len(s.ProviderPaths) >= maxProviderPathFiles {
			s.noteTruncated("provider_paths")
			return
		}
		file := ProviderPathsFile{File: name, Paths: []ProviderPath{}}
		for _, kid := range root.Kids {
			tag := strings.ToLower(kid.Tag)
			if !strings.HasSuffix(tag, "-path") {
				continue
			}
			if len(file.Paths) >= maxProviderPathItems {
				file.PathsTruncated = true
				break
			}
			p := attrString(kid, "path")
			file.Paths = append(file.Paths, ProviderPath{
				Type:  tag,
				Name:  attrString(kid, "name"),
				Path:  p,
				Broad: tag == "root-path" || p == "" || p == "." || p == "/" || p == "./",
			})
		}
		s.ProviderPaths = append(s.ProviderPaths, file)
	case "full-backup-content":
		if len(s.BackupRules) >= maxBackupRuleFiles {
			s.noteTruncated("backup_rules")
			return
		}
		file := BackupRulesFile{File: name, Kind: "full-backup-content", Rules: []BackupRule{}}
		file.addRules("", root)
		s.BackupRules = append(s.BackupRules, file)
	case "data-extraction-rules":
		if len(s.BackupRules) >= maxBackupRuleFiles {
			s.noteTruncated("backup_rules")
			return
		}
		file := BackupRulesFile{File: name, Kind: "data-extraction-rules", Rules: []BackupRule{}}
		for _, section := range root.Kids {
			tag := strings.ToLower(section.Tag)
			if tag != "cloud-backup" && tag != "device-transfer" {
				continue
			}
			if tag == "cloud-backup" && file.CloudBackupNeedsEncryption == nil {
				file.CloudBackupNeedsEncryption = attrBool(section, "disableIfNoEncryptionCapabilities")
			}
			file.addRules(tag, section)
		}
		s.BackupRules = append(s.BackupRules, file)
	}
}

func (f *BackupRulesFile) addRules(section string, parent *xmlNode) {
	for _, kid := range parent.Kids {
		action := strings.ToLower(kid.Tag)
		if action != "include" && action != "exclude" {
			continue
		}
		if len(f.Rules) >= maxBackupRuleItems {
			f.RulesTruncated = true
			return
		}
		f.Rules = append(f.Rules, BackupRule{
			Section:      section,
			Action:       action,
			Domain:       attrString(kid, "domain"),
			Path:         attrString(kid, "path"),
			RequireFlags: attrString(kid, "requireFlags"),
		})
	}
}

// frameworkMarkers maps a bundled file to the framework it proves. A name
// ending in "/" is a directory prefix; a name without a slash is a native
// library file name under lib/<abi>/.
var frameworkMarkers = []struct {
	framework string
	marker    string
}{
	{"capacitor", "assets/capacitor.config.json"},
	{"capacitor", "assets/capacitor.plugins.json"},
	{"cordova", "assets/www/cordova.js"},
	{"cordova", "assets/www/cordova_plugins.js"},
	{"flutter", "assets/flutter_assets/"},
	{"flutter", "libflutter.so"},
	{"react_native", "assets/index.android.bundle"},
	{"react_native", "libhermes.so"},
	{"react_native", "libjscexecutor.so"},
	{"react_native", "libreactnative.so"},
	{"react_native", "libreactnativejni.so"},
	{"unity", "assets/bin/Data/"},
	{"unity", "libil2cpp.so"},
	{"unity", "libunity.so"},
	{"xamarin", "assemblies/assemblies.blob"},
	{"xamarin", "libmonodroid.so"},
	{"xamarin", "libmonosgen-2.0.so"},
	{"xamarin", "libxamarin-app.so"},
}

const reactNativeBundle = "assets/index.android.bundle"

// hermesMagic is the first eight bytes of a compiled Hermes bytecode file.
var hermesMagic = []byte{0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f}

// detectFrameworks recognizes application frameworks from the names of the
// bundled files. fileNames must be sorted, which keeps the evidence stable.
func detectFrameworks(files map[string]*zip.File, fileNames []string) []Framework {
	evidence := map[string][]string{}
	prefixSeen := map[string]bool{}
	for _, name := range fileNames {
		for _, m := range frameworkMarkers {
			switch {
			case strings.HasSuffix(m.marker, "/"):
				if !strings.HasPrefix(name, m.marker) || prefixSeen[m.marker] {
					continue
				}
				prefixSeen[m.marker] = true
			case strings.Contains(m.marker, "/"):
				if name != m.marker {
					continue
				}
			default:
				if !strings.HasPrefix(name, "lib/") || path.Base(name) != m.marker {
					continue
				}
			}
			if len(evidence[m.framework]) < maxFrameworkEvidence {
				evidence[m.framework] = append(evidence[m.framework], name)
			}
		}
	}
	names := make([]string, 0, len(evidence))
	for name := range evidence {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Framework, 0, len(names))
	for _, name := range names {
		fw := Framework{Name: name, Evidence: evidence[name]}
		if name == "react_native" {
			if zf, ok := files[reactNativeBundle]; ok {
				head, err := readZipFile(zf, int64(len(hermesMagic)))
				if err == nil {
					hermes := bytes.Equal(head, hermesMagic)
					fw.HermesBytecode = &hermes
				}
			}
		}
		out = append(out, fw)
	}
	return out
}

// sortStaticFacts puts the lists of the additional facts in a stable order.
func (s *Surface) sortStaticFacts() {
	sort.Slice(s.CustomPerms, func(i, j int) bool { return s.CustomPerms[i].Name < s.CustomPerms[j].Name })
	sort.Slice(s.ProviderPaths, func(i, j int) bool { return s.ProviderPaths[i].File < s.ProviderPaths[j].File })
	sort.Slice(s.BackupRules, func(i, j int) bool { return s.BackupRules[i].File < s.BackupRules[j].File })
	sort.Strings(s.Truncated)
}

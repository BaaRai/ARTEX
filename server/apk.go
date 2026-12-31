package server

// APK Pentest support. An APK reaches a task in one of two ways: the operator
// uploads it (chat upload, scope=staging), or names its Google Play package and
// the server fetches it from a public mirror (Google Play itself serves no file
// without a signed-in device). Either way the server reads it in-process with
// the offline android package, which never runs package code and makes no
// network calls, so the operator sees the package, version and signer before a
// task starts. The task then gets the file moved into its own workspace
// (createTaskReq.StagedUploads), where the sandboxed workers can read it.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/Autumn-27/artex/android"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

const (
	// apkMaxDownload caps a mirror download at the chat upload limit.
	apkMaxDownload = maxChatUpload
	// apkDownloadEnv turns the Google Play download off when set to off/false/0,
	// for deployments that must not fetch from a third-party mirror.
	apkDownloadEnv = "ARTEX_APK_DOWNLOAD"
	// apkFetchTimeout bounds one fetch, metadata and file together.
	apkFetchTimeout = 15 * time.Minute
	// apkMetaLimit caps the mirror's version metadata response.
	apkMetaLimit = 4 << 20
	// apkMaxSuggestedDomains caps the backend domain suggestions of a summary.
	apkMaxSuggestedDomains = 20

	apkPureVersionsURL = "https://api.pureapk.com/m/v3/cms/app_version?hl=en-US&package_name="
	apkPureDirectURL   = "https://d.apkpure.com/b/%s/%s?version=latest"
)

var (
	// apkPackageRE is an Android application id: two or more dot-separated
	// segments that each start with a letter. Case is kept for the mirror lookup.
	apkPackageRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	// apkMirrorLinkRE finds the download links in the mirror's binary version
	// metadata: a type marker (APKJ or XAPKJ), two framing bytes, then the URL.
	apkMirrorLinkRE = regexp.MustCompile(`(?s)(X?APKJ)..(https?://(?:[a-zA-Z0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+)`)
	// apkMirrorHosts are the only hosts a fetch may contact, redirects included.
	apkMirrorHosts = []string{"apkpure.com", "apkpure.net", "pureapk.com", "winudf.com"}
	// apkZipMagic opens every APK and split archive (a local file header).
	apkZipMagic = []byte("PK\x03\x04")
)

// apkDownloadEnabled reports whether the Google Play download is allowed.
func apkDownloadEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(apkDownloadEnv))) {
	case "off", "false", "0", "no", "disabled":
		return false
	}
	return true
}

// parsePlaySource returns the application id named by a Google Play link
// (https://play.google.com/store/apps/details?id=...), a market:// link, or a
// bare application id.
func parsePlaySource(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("paste a Google Play link or an application id")
	}
	if len(v) > 2048 {
		return "", errors.New("the link is too long")
	}
	pkg := v
	if strings.Contains(v, ":") || strings.Contains(v, "/") {
		u, err := url.Parse(v)
		if err != nil {
			return "", errors.New("not a valid link")
		}
		switch strings.ToLower(u.Scheme) {
		case "market":
			pkg = u.Query().Get("id")
		case "https", "http":
			host := strings.ToLower(u.Hostname())
			if host != "play.google.com" && host != "market.android.com" {
				return "", errors.New("only play.google.com links are accepted; upload the APK for other sources")
			}
			if !strings.HasPrefix(u.Path, "/store/apps/details") {
				return "", errors.New("the link is not a Google Play app page (…/store/apps/details?id=…)")
			}
			pkg = u.Query().Get("id")
		default:
			return "", errors.New("only play.google.com links are accepted; upload the APK for other sources")
		}
	}
	pkg = strings.TrimSpace(pkg)
	if len(pkg) > 255 || !apkPackageRE.MatchString(pkg) {
		return "", errors.New("the link carries no valid application id (for example com.example.app)")
	}
	return pkg, nil
}

// apkMirrorHostAllowed reports whether host is one of the mirror's hosts.
func apkMirrorHostAllowed(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, sfx := range apkMirrorHosts {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return true
		}
	}
	return false
}

// apkCandidate is one download link for a package, tried in order.
type apkCandidate struct {
	kind string // "apk" or "xapk" as the mirror labels it
	url  string
}

// apkMirror fetches a package from APKPure. allow guards every URL it contacts,
// redirects included, so a link in the metadata cannot point it elsewhere.
type apkMirror struct {
	client      *http.Client
	versionsURL string
	directURL   string
	allow       func(*url.URL) bool
}

func apkMirrorURLAllowed(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.User == nil && apkMirrorHostAllowed(u.Hostname())
}

func newAPKMirror(proxy func(*http.Request) (*url.URL, error)) *apkMirror {
	m := &apkMirror{versionsURL: apkPureVersionsURL, directURL: apkPureDirectURL, allow: apkMirrorURLAllowed}
	tr := &http.Transport{
		Proxy:                 proxy,
		TLSHandshakeTimeout:   20 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	m.client = &http.Client{Transport: tr, CheckRedirect: m.checkRedirect}
	return m
}

func (m *apkMirror) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	if !m.allow(req.URL) {
		return fmt.Errorf("redirect to %s is outside the mirror", req.URL.Hostname())
	}
	return nil
}

func apkMirrorHeaders(req *http.Request) {
	// The headers the APKPure app sends; without them the API answers nothing useful.
	req.Header.Set("x-cv", "3172501")
	req.Header.Set("x-sv", "29")
	req.Header.Set("x-abis", "arm64-v8a,armeabi-v7a,armeabi,x86,x86_64")
	req.Header.Set("x-gp", "1")
}

// candidates lists the download links for pkg: the ones in the mirror's version
// metadata first (latest version first), then the mirror's direct links.
func (m *apkMirror) candidates(ctx context.Context, pkg string) []apkCandidate {
	var out []apkCandidate
	seen := map[string]bool{}
	add := func(kind, raw string) {
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		if u.Scheme == "http" && apkMirrorHostAllowed(u.Hostname()) {
			u.Scheme = "https"
		}
		if !m.allow(u) || seen[u.String()] {
			return
		}
		seen[u.String()] = true
		out = append(out, apkCandidate{kind: kind, url: u.String()})
	}
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.versionsURL+url.QueryEscape(pkg), nil); err == nil {
		apkMirrorHeaders(req)
		if resp, err := m.client.Do(req); err != nil {
			log.Printf("[apk] mirror metadata for %s: %v", pkg, err)
		} else {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, apkMetaLimit))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				for _, mt := range apkMirrorLinkRE.FindAllSubmatch(body, 20) {
					kind := "apk"
					if bytes.HasPrefix(mt[1], []byte("X")) {
						kind = "xapk"
					}
					add(kind, string(mt[2]))
				}
			} else {
				log.Printf("[apk] mirror metadata for %s: HTTP %d", pkg, resp.StatusCode)
			}
		}
	}
	add("apk", fmt.Sprintf(m.directURL, "APK", url.PathEscape(pkg)))
	add("xapk", fmt.Sprintf(m.directURL, "XAPK", url.PathEscape(pkg)))
	return out
}

// errAPKTooLarge is a download over apkMaxDownload.
var errAPKTooLarge = fmt.Errorf("the file is larger than the %d MiB limit", apkMaxDownload>>20)

// download writes one candidate to relPath inside root. The file must start
// with a zip header; anything else (an HTML challenge page) is refused.
func (m *apkMirror) download(ctx context.Context, c apkCandidate, root *os.Root, relPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return err
	}
	apkMirrorHeaders(req)
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the mirror answered HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > apkMaxDownload {
		return errAPKTooLarge
	}
	head := make([]byte, len(apkZipMagic))
	if _, err := io.ReadFull(resp.Body, head); err != nil || !bytes.Equal(head, apkZipMagic) {
		return errors.New("the mirror did not send an APK file")
	}
	out, err := root.OpenFile(relPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.MultiReader(bytes.NewReader(head), io.LimitReader(resp.Body, apkMaxDownload-int64(len(head))+1)))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > apkMaxDownload {
		err = errAPKTooLarge
	}
	if err != nil {
		_ = root.Remove(relPath)
		return err
	}
	return nil
}

// fetch downloads pkg into a temporary file in relDir and returns its relative
// path. The caller verifies the package and renames the file.
func (m *apkMirror) fetch(ctx context.Context, pkg string, root *os.Root, relDir string) (string, error) {
	cands := m.candidates(ctx, pkg)
	if len(cands) == 0 {
		return "", errors.New("the mirror has no download link for this package")
	}
	var lastErr error
	for _, c := range cands {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		tmp := filepath.Join(relDir, "."+pkg+"-"+randomHex(6)+".part")
		if err := m.download(ctx, c, root, tmp); err != nil {
			log.Printf("[apk] mirror download %s (%s): %v", pkg, c.kind, err)
			lastErr = err
			continue
		}
		return tmp, nil
	}
	return "", lastErr
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// apkFetchError turns a fetch error into a message for the operator that names
// no proxy address: only the categories the operator can act on.
func apkFetchError(err error) string {
	switch {
	case errors.Is(err, errAPKTooLarge):
		return err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "the download did not finish in time"
	case err == nil:
		return "the mirror has no download link for this package"
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "the mirror ") {
		return msg
	}
	return "the mirror could not be reached from the server"
}

// apkProxy returns the proxy function for mirror requests: the global egress
// proxy when one is configured, the process environment otherwise.
func (s *Server) apkProxy() func(*http.Request) (*url.URL, error) {
	if s != nil && s.m != nil {
		if raw := strings.TrimSpace(s.m.GlobalProxy()); raw != "" {
			if pu, err := traffic.ValidateProxyURL(raw); err == nil {
				return http.ProxyURL(pu)
			}
		}
	}
	return http.ProxyFromEnvironment
}

// apkSummary is what the APK Pentest page shows before a task starts.
type apkSummary struct {
	Attachment       chatAttachment `json:"attachment"`
	Source           string         `json:"source"` // upload or mirror
	Package          string         `json:"package"`
	Label            string         `json:"label,omitempty"`
	VersionName      string         `json:"version_name,omitempty"`
	VersionCode      string         `json:"version_code,omitempty"`
	MinSDK           string         `json:"min_sdk,omitempty"`
	TargetSDK        string         `json:"target_sdk,omitempty"`
	SHA256           string         `json:"sha256"`
	Size             int64          `json:"size"`
	Debuggable       *bool          `json:"debuggable,omitempty"`
	AllowBackup      *bool          `json:"allow_backup,omitempty"`
	UsesCleartext    *bool          `json:"uses_cleartext_traffic,omitempty"`
	Components       int            `json:"components"`
	Exported         int            `json:"exported"`
	Permissions      int            `json:"permissions"`
	Frameworks       []string       `json:"frameworks"`
	Secrets          int            `json:"secrets"`
	NativeLibs       int            `json:"native_libs"`
	SplitArchive     bool           `json:"split_archive"`
	SigningSchemes   []string       `json:"signing_schemes"`
	SignerSHA256     []string       `json:"signer_sha256"`
	DebugCertificate bool           `json:"debug_certificate"`
	TrustUserCerts   bool           `json:"trust_user_certs"`
	CertificatePins  bool           `json:"certificate_pins"`
	SuggestedDomains []string       `json:"suggested_domains"`
	DeviceConfigured bool           `json:"device_configured"`
}

func apkIsSplitArchive(s *android.Surface) bool {
	return s != nil && s.Splits != nil && len(s.Splits.Members) > 0
}

// summarizeAPK condenses a surface for the page. SuggestedDomains are the
// registrable domains of the first-party hosts the package mentions: a hint
// for the backend scope, never added without the operator.
func summarizeAPK(s *android.Surface, att chatAttachment, source string) apkSummary {
	out := apkSummary{
		Attachment: att, Source: source,
		Package: s.App.Package, Label: s.App.Label,
		VersionName: s.App.VersionName, VersionCode: s.App.VersionCode,
		MinSDK: s.App.MinSDK, TargetSDK: s.App.TargetSDK,
		SHA256: s.APK.SHA256, Size: s.APK.Size,
		Debuggable: s.App.Debuggable, AllowBackup: s.App.AllowBackup, UsesCleartext: s.App.UsesCleartext,
		Components: len(s.Components), Permissions: len(s.Permissions),
		Secrets: len(s.Secrets), NativeLibs: len(s.NativeLibs),
		SplitArchive:     apkIsSplitArchive(s),
		Frameworks:       []string{},
		SigningSchemes:   []string{},
		SignerSHA256:     []string{},
		SuggestedDomains: []string{},
		DeviceConfigured: sandbox.ADBDeviceConfigured(),
	}
	if strings.HasPrefix(out.Label, "@") {
		out.Label = "" // an unresolved resource reference (@0x7f...) is no name
	}
	for _, c := range s.Components {
		if c.ExportedEffective {
			out.Exported++
		}
	}
	for _, f := range s.Frameworks {
		out.Frameworks = append(out.Frameworks, f.Name)
	}
	if s.Signing != nil {
		out.SigningSchemes = append(out.SigningSchemes, s.Signing.Schemes...)
		out.DebugCertificate = s.Signing.DebugCertificate
		for _, c := range s.Signing.Certificates {
			out.SignerSHA256 = append(out.SignerSHA256, c.SHA256)
		}
	}
	for _, n := range s.NetworkSecurity {
		if n.TrustUserCerts || (n.DebugTrustUserCerts && s.App.Debuggable != nil && *s.App.Debuggable) {
			out.TrustUserCerts = true
		}
		if len(n.Pins) > 0 {
			out.CertificatePins = true
		}
	}
	seen := map[string]bool{}
	for _, h := range s.Hosts {
		if h.ThirdParty {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(h.Host, "."))
		if host == "" || strings.Trim(host, "0123456789.:[]") == "" {
			continue // an IP literal is not a domain suggestion
		}
		d, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil || seen[d] || android.IsThirdPartySDKHost(d) {
			continue
		}
		seen[d] = true
		out.SuggestedDomains = append(out.SuggestedDomains, d)
	}
	sort.Strings(out.SuggestedDomains)
	if len(out.SuggestedDomains) > apkMaxSuggestedDomains {
		out.SuggestedDomains = out.SuggestedDomains[:apkMaxSuggestedDomains]
	}
	return out
}

// apkDraftRoot opens the workspace root and makes drafts/<draft>/uploads.
func (s *Server) apkDraftRoot(draft string) (*os.Root, string, error) {
	if !safeChatID.MatchString(draft) {
		return nil, "", errors.New("invalid draft id")
	}
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return nil, "", fmt.Errorf("failed to open workspace root: %w", err)
	}
	relDir := filepath.Join("drafts", draft, "uploads")
	if err := ensureRootRealDir(root, relDir, 0o755); err != nil {
		root.Close()
		return nil, "", fmt.Errorf("failed to create directory: %w", err)
	}
	return root, relDir, nil
}

// validUploadName reports whether name is a bare file name.
func validUploadName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `/\`) && filepath.Base(name) == name && !strings.HasPrefix(name, ".")
}

// apkConfig: GET /api/apk/config tells the page whether a device is configured
// for dynamic analysis and whether the Google Play download is on.
func (s *Server) apkConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"device_configured": sandbox.ADBDeviceConfigured(),
		"download_enabled":  apkDownloadEnabled(),
	})
}

// apkInspect: POST /api/apk/inspect {draft_id, name} reads an APK uploaded with
// scope=staging and returns its summary.
func (s *Server) apkInspect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DraftID string `json:"draft_id"`
		Name    string `json:"name"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if !validUploadName(body.Name) {
		writeErr(w, 400, "invalid file name")
		return
	}
	root, relDir, err := s.apkDraftRoot(body.DraftID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	defer root.Close()
	rel := filepath.Join(relDir, body.Name)
	fi, err := root.Lstat(rel)
	if err != nil || !fi.Mode().IsRegular() {
		writeErr(w, 404, "uploaded file not found")
		return
	}
	abs := filepath.Join(s.m.dir, rel)
	surf, err := android.ParseAPK(abs)
	if err != nil {
		writeErr(w, 422, "not a readable APK: "+err.Error())
		return
	}
	att := chatAttachment{Name: body.Name, Path: "uploads/" + body.Name, Size: fi.Size(), Abs: abs}
	writeJSON(w, 200, summarizeAPK(surf, att, "upload"))
}

// apkFetch: POST /api/apk/fetch {draft_id, source} downloads the package a
// Google Play link names into drafts/<draft>/uploads and returns its summary.
func (s *Server) apkFetch(w http.ResponseWriter, r *http.Request) {
	if !apkDownloadEnabled() {
		writeErr(w, 403, "downloading from Google Play is turned off on this server ("+apkDownloadEnv+"=off); upload the APK instead")
		return
	}
	var body struct {
		DraftID string `json:"draft_id"`
		Source  string `json:"source"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	pkg, err := parsePlaySource(body.Source)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	root, relDir, err := s.apkDraftRoot(body.DraftID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	defer root.Close()
	ctx, cancel := context.WithTimeout(r.Context(), apkFetchTimeout)
	defer cancel()
	mirror := s.apkMirrorFactory()
	tmp, err := mirror.fetch(ctx, pkg, root, relDir)
	if err != nil || tmp == "" {
		writeErr(w, 502, fmt.Sprintf("could not download %s: %s. Upload the APK file instead.", pkg, apkFetchError(err)))
		return
	}
	finished := false
	defer func() {
		if !finished {
			_ = root.Remove(tmp)
		}
	}()
	surf, err := android.ParseAPK(filepath.Join(s.m.dir, tmp))
	if err != nil {
		writeErr(w, 422, "the downloaded file is not a readable APK: "+err.Error())
		return
	}
	if !strings.EqualFold(surf.App.Package, pkg) {
		writeErr(w, 422, fmt.Sprintf("the mirror sent package %q instead of %q; upload the APK instead", surf.App.Package, pkg))
		return
	}
	ext := ".apk"
	if apkIsSplitArchive(surf) {
		ext = ".xapk"
	}
	relFinal, finalName, err := uniqueRootUploadPath(root, relDir, pkg+ext)
	if err != nil {
		writeErr(w, 500, "save failed: "+err.Error())
		return
	}
	if err := root.Rename(tmp, relFinal); err != nil {
		writeErr(w, 500, "save failed: "+err.Error())
		return
	}
	finished = true
	abs := filepath.Join(s.m.dir, relFinal)
	att := chatAttachment{Name: finalName, Path: "uploads/" + finalName, Size: surf.APK.Size, Abs: abs}
	log.Printf("[apk] fetched %s %s (%d bytes, sha256=%s) from the mirror", pkg, surf.App.VersionName, surf.APK.Size, surf.APK.SHA256)
	writeJSON(w, 200, summarizeAPK(surf, att, "mirror"))
}

// apkMirrorFactory builds the mirror client; tests replace newAPKMirrorFunc.
func (s *Server) apkMirrorFactory() *apkMirror {
	if newAPKMirrorFunc != nil {
		return newAPKMirrorFunc()
	}
	return newAPKMirror(s.apkProxy())
}

var newAPKMirrorFunc func() *apkMirror

// stagedUploadReq names one file uploaded with scope=staging that a new task
// takes into its own workspace.
type stagedUploadReq struct {
	DraftID string `json:"draft_id"`
	Name    string `json:"name"`
}

// maxStagedUploads caps the staged files one task creation may move.
const maxStagedUploads = 32

// validateStagedUploads checks that each staged file exists as a regular file
// before the task is created, so a bad request creates nothing.
func (s *Server) validateStagedUploads(list []stagedUploadReq) error {
	if len(list) > maxStagedUploads {
		return fmt.Errorf("at most %d staged files may be attached", maxStagedUploads)
	}
	if len(list) == 0 {
		return nil
	}
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return fmt.Errorf("failed to open workspace root: %w", err)
	}
	defer root.Close()
	names := map[string]bool{}
	for _, f := range list {
		if !safeChatID.MatchString(f.DraftID) || !validUploadName(f.Name) {
			return fmt.Errorf("invalid staged file %q", f.Name)
		}
		if names[f.Name] {
			return fmt.Errorf("staged file %q is listed twice", f.Name)
		}
		names[f.Name] = true
		fi, err := root.Lstat(filepath.Join("drafts", f.DraftID, "uploads", f.Name))
		if err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("staged file %q not found", f.Name)
		}
	}
	return nil
}

// moveStagedUploads moves validated staged files into the main run directory's
// uploads/ of the task (tasks/<id>/main/uploads), keeping their names, so every
// worker reads them at ../main/uploads/<name>. A file that already exists there
// is not overwritten.
func (s *Server) moveStagedUploads(mainDir string, list []stagedUploadReq) []string {
	if len(list) == 0 {
		return nil
	}
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return []string{"failed to open workspace root"}
	}
	defer root.Close()
	relBase, err := filepath.Rel(s.m.dir, mainDir)
	if err != nil || relBase == "." || strings.HasPrefix(relBase, "..") || filepath.IsAbs(relBase) {
		return []string{"invalid task directory"}
	}
	relDir := filepath.Join(relBase, "uploads")
	if err := ensureRootRealDir(root, relDir, 0o755); err != nil {
		return []string{"failed to create the task uploads directory: " + err.Error()}
	}
	var errs []string
	for _, f := range list {
		src := filepath.Join("drafts", f.DraftID, "uploads", f.Name)
		dst := filepath.Join(relDir, f.Name)
		if free, err := rootUploadPathFree(root, dst); err != nil || !free {
			errs = append(errs, fmt.Sprintf("%s: already exists in the task", f.Name))
			continue
		}
		if fi, err := root.Lstat(src); err != nil || !fi.Mode().IsRegular() {
			errs = append(errs, fmt.Sprintf("%s: staged file not found", f.Name))
			continue
		}
		if err := root.Rename(src, dst); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", f.Name, err))
		}
	}
	return errs
}

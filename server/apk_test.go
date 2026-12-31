package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const apkTestManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.shop" android:versionCode="7" android:versionName="2.1.0">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:label="Shop" android:debuggable="true" android:allowBackup="true">
    <activity android:name=".MainActivity" android:exported="true"/>
    <activity android:name=".InternalActivity" android:exported="false"/>
    <receiver android:name=".PushReceiver">
      <intent-filter><action android:name="com.example.shop.PUSH"/></intent-filter>
    </receiver>
  </application>
</manifest>`

// apkTestBytes builds a minimal APK (zip with a plain-XML manifest).
func apkTestBytes(t *testing.T, manifest string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{
		"AndroidManifest.xml": manifest,
		"assets/config.json":  `{"api":"https://api.shop-example.com/v1/","cdn":"https://static.shop-example.com/a.png"}`,
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParsePlaySource(t *testing.T) {
	ok := map[string]string{
		"com.example.shop":       "com.example.shop",
		"  com.Example.Shop_2  ": "com.Example.Shop_2",
		"https://play.google.com/store/apps/details?id=com.example.shop":             "com.example.shop",
		"https://play.google.com/store/apps/details?id=com.example.shop&hl=id&gl=ID": "com.example.shop",
		"market://details?id=com.example.shop":                                       "com.example.shop",
	}
	for in, want := range ok {
		got, err := parsePlaySource(in)
		if err != nil || got != want {
			t.Errorf("parsePlaySource(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"",
		"shop",
		"com..example",
		"1com.example",
		"https://evil.example/store/apps/details?id=com.example.shop",
		"https://play.google.com/store/search?q=shop",
		"https://play.google.com/store/apps/details?id=../../etc",
		"file:///etc/passwd",
		"https://apkpure.com/x/com.example.shop",
	} {
		if got, err := parsePlaySource(in); err == nil {
			t.Errorf("parsePlaySource(%q) = %q, want an error", in, got)
		}
	}
}

func TestAPKMirrorURLAllowed(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://d.apkpure.com/b/APK/x":       true,
		"https://download.pureapk.com/b/x":    true,
		"https://d-11.winudf.com/b/APK/x":     true,
		"http://d.apkpure.com/b/APK/x":        false, // only https
		"https://apkpure.com.evil.example/x":  false,
		"https://evilapkpure.com/x":           false,
		"https://user:pw@d.apkpure.com/b/x":   false,
		"https://169.254.169.254/latest/meta": false,
	} {
		u, _ := url.Parse(raw)
		if got := apkMirrorURLAllowed(u); got != want {
			t.Errorf("apkMirrorURLAllowed(%q) = %v, want %v", raw, got, want)
		}
	}
}

// testMirror points an apkMirror at srv and allows only srv's host.
func testMirror(srv *httptest.Server) *apkMirror {
	host := strings.TrimPrefix(srv.URL, "http://")
	m := newAPKMirror(nil)
	m.versionsURL = srv.URL + "/meta?package_name="
	m.directURL = srv.URL + "/direct/%s/%s"
	m.allow = func(u *url.URL) bool { return u != nil && u.Host == host }
	return m
}

func testRoot(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if err := ensureRootRealDir(root, "up", 0o755); err != nil {
		t.Fatal(err)
	}
	return root, dir
}

func TestAPKMirrorFetchFromMetadata(t *testing.T) {
	apk := apkTestBytes(t, apkTestManifest)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/meta":
			if r.Header.Get("x-cv") == "" || r.URL.Query().Get("package_name") != "com.example.shop" {
				http.Error(w, "bad", 400)
				return
			}
			// Binary framing around the link, as in the real metadata.
			_, _ = w.Write([]byte("\x0a\x05junk\x12APKJ\x01\x8a" + srv.URL + "/dl/latest.apk\x12\x00"))
		case "/dl/latest.apk":
			_, _ = w.Write(apk)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	root, dir := testRoot(t)
	tmp, err := testMirror(srv).fetch(context.Background(), "com.example.shop", root, "up")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, tmp))
	if err != nil || !bytes.Equal(got, apk) {
		t.Fatalf("downloaded file differs (err=%v, %d bytes)", err, len(got))
	}
}

func TestAPKMirrorRefusesNonZipAndFallsBack(t *testing.T) {
	apk := apkTestBytes(t, apkTestManifest)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/meta":
			_, _ = w.Write([]byte("XAPKJ\x00\x00" + srv.URL + "/challenge\x12"))
		case "/challenge":
			_, _ = w.Write([]byte("<html>checking your browser</html>"))
		case "/direct/APK/com.example.shop":
			_, _ = w.Write(apk)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	root, dir := testRoot(t)
	tmp, err := testMirror(srv).fetch(context.Background(), "com.example.shop", root, "up")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, tmp)); !bytes.Equal(got, apk) {
		t.Fatal("fallback did not download the direct link")
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "up"))
	if len(entries) != 1 {
		t.Fatalf("refused download left files behind: %v", entries)
	}
}

func TestAPKMirrorRefusesRedirectOutside(t *testing.T) {
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the mirror followed a redirect outside: %s", r.URL)
	}))
	defer outside.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/meta" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, outside.URL+"/internal", http.StatusFound)
	}))
	defer srv.Close()
	root, _ := testRoot(t)
	if _, err := testMirror(srv).fetch(context.Background(), "com.example.shop", root, "up"); err == nil {
		t.Fatal("fetch succeeded through a redirect outside the mirror")
	} else if msg := apkFetchError(err); strings.Contains(msg, outside.URL) {
		t.Fatalf("operator message leaks the address: %q", msg)
	}
}

func apkTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	return &Server{m: &Manager{dir: dir}}, dir
}

func TestAPKFetchHandlerVerifiesPackage(t *testing.T) {
	apk := apkTestBytes(t, apkTestManifest)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/direct/APK/") {
			_, _ = w.Write(apk)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	newAPKMirrorFunc = func() *apkMirror { return testMirror(srv) }
	t.Cleanup(func() { newAPKMirrorFunc = nil })
	t.Setenv(apkDownloadEnv, "")

	s, dir := apkTestServer(t)
	post := func(source string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"draft_id": "d1", "source": source})
		rec := httptest.NewRecorder()
		s.apkFetch(rec, httptest.NewRequest(http.MethodPost, "/api/apk/fetch", bytes.NewReader(body)))
		return rec
	}

	rec := post("https://play.google.com/store/apps/details?id=com.example.shop")
	if rec.Code != 200 {
		t.Fatalf("fetch: HTTP %d %s", rec.Code, rec.Body.String())
	}
	var sum apkSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Package != "com.example.shop" || sum.Source != "mirror" || sum.Attachment.Name != "com.example.shop.apk" {
		t.Fatalf("summary = %+v", sum)
	}
	if sum.Exported != 2 || sum.Components != 3 || sum.VersionName != "2.1.0" {
		t.Fatalf("summary counts = exported %d components %d version %q", sum.Exported, sum.Components, sum.VersionName)
	}
	if _, err := os.Stat(filepath.Join(dir, "drafts", "d1", "uploads", "com.example.shop.apk")); err != nil {
		t.Fatalf("fetched file not staged: %v", err)
	}

	// The mirror sends another package for this id: refused, nothing kept.
	rec = post("com.example.other")
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), "instead of") {
		t.Fatalf("package mismatch: HTTP %d %s", rec.Code, rec.Body.String())
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "drafts", "d1", "uploads"))
	if len(entries) != 1 {
		t.Fatalf("mismatched download left files: %v", entries)
	}

	t.Setenv(apkDownloadEnv, "off")
	if rec := post("com.example.shop"); rec.Code != 403 {
		t.Fatalf("download turned off: HTTP %d", rec.Code)
	}
}

func TestAPKInspectHandler(t *testing.T) {
	s, dir := apkTestServer(t)
	up := filepath.Join(dir, "drafts", "d2", "uploads")
	if err := os.MkdirAll(up, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(up, "shop.apk"), apkTestBytes(t, apkTestManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(up, "notes.txt"), []byte("not an apk"), 0o644); err != nil {
		t.Fatal(err)
	}
	inspect := func(draft, name string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"draft_id": draft, "name": name})
		rec := httptest.NewRecorder()
		s.apkInspect(rec, httptest.NewRequest(http.MethodPost, "/api/apk/inspect", bytes.NewReader(body)))
		return rec
	}
	rec := inspect("d2", "shop.apk")
	if rec.Code != 200 {
		t.Fatalf("inspect: HTTP %d %s", rec.Code, rec.Body.String())
	}
	var sum apkSummary
	_ = json.Unmarshal(rec.Body.Bytes(), &sum)
	if sum.Package != "com.example.shop" || sum.Source != "upload" || sum.Debuggable == nil || !*sum.Debuggable {
		t.Fatalf("summary = %+v", sum)
	}
	if len(sum.SuggestedDomains) != 1 || sum.SuggestedDomains[0] != "shop-example.com" {
		t.Fatalf("suggested domains = %v, want [shop-example.com]", sum.SuggestedDomains)
	}
	for _, tc := range []struct{ draft, name string }{
		{"d2", "notes.txt"}, {"d2", "missing.apk"}, {"d2", "../d2/uploads/shop.apk"}, {"../x", "shop.apk"}, {"d2", ".hidden"},
	} {
		if rec := inspect(tc.draft, tc.name); rec.Code == 200 {
			t.Errorf("inspect(%q, %q) = 200, want an error", tc.draft, tc.name)
		}
	}
}

func TestStagedUploadsMoveIntoTask(t *testing.T) {
	s, dir := apkTestServer(t)
	up := filepath.Join(dir, "drafts", "d3", "uploads")
	if err := os.MkdirAll(up, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(up, "app.apk"), []byte("PK\x03\x04"), 0o644); err != nil {
		t.Fatal(err)
	}
	list := []stagedUploadReq{{DraftID: "d3", Name: "app.apk"}}
	if err := s.validateStagedUploads(list); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]stagedUploadReq{
		{{DraftID: "d3", Name: "missing.apk"}},
		{{DraftID: "d3", Name: "../../x"}},
		{{DraftID: "..", Name: "app.apk"}},
		{{DraftID: "d3", Name: "app.apk"}, {DraftID: "d3", Name: "app.apk"}},
	} {
		if err := s.validateStagedUploads(bad); err == nil {
			t.Errorf("validateStagedUploads(%+v) accepted", bad)
		}
	}
	mainDir := filepath.Join(dir, "tasks", "9", "main")
	if errs := s.moveStagedUploads(mainDir, list); len(errs) != 0 {
		t.Fatalf("move errors: %v", errs)
	}
	if _, err := os.Stat(filepath.Join(mainDir, "uploads", "app.apk")); err != nil {
		t.Fatalf("file not in the task: %v", err)
	}
	if _, err := os.Stat(filepath.Join(up, "app.apk")); !os.IsNotExist(err) {
		t.Fatalf("staged file still in drafts: %v", err)
	}
}

// The APK Pentest page writes the package, the staged path and the hash into the
// description and goal. With no backend declared, the seed must not turn any of
// them into a network target; a declared backend is the target.
func TestAPKPentestTextSeedsOnlyTheBackend(t *testing.T) {
	text := "Android application penetration test of the package com.example.shop, version 2.1.0 (versionCode 7). APK SHA-256 ccb83c1a.\n" +
		"The APK is in the task workspace at main/uploads/com.example.shop.apk: from a worker run directory it is ../main/uploads/com.example.shop.apk.\n" +
		"App scope: com.example.shop (declared). Backend scope: none declared. " +
		"Find exploitable security issues in the Android app com.example.shop (APK at main/uploads/com.example.shop.apk)."
	appScopes := map[string]bool{"com.example.shop": true}
	if scheme, host, port, ok := parseTargetForTask(text, appScopes, true); ok {
		t.Fatalf("seed parsed (%q, %q, %d) from APK text with no backend", scheme, host, port)
	}
	withBackend := text + " Backend scope: shop-example.com and their subdomains."
	if _, host, _, ok := parseTargetForTask(withBackend, appScopes, true); !ok || host != "shop-example.com" {
		t.Fatalf("seed host = %q, %v; want shop-example.com", host, ok)
	}
}

func TestValidateCreateScope(t *testing.T) {
	if err := validateCreateScope([]taskScopeReq{
		{Kind: "app", Value: "com.example.shop"},
		{Kind: "root_domain", Value: "shop-example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []taskScopeReq{
		{Kind: "app", Value: "shop"},
		{Kind: "root_domain", Value: "https://shop-example.com/"},
		{Kind: "root_domain", Value: "localhost"},
		{Kind: "keyword", Value: "shop"},
	} {
		if err := validateCreateScope([]taskScopeReq{bad}); err == nil {
			t.Errorf("validateCreateScope(%+v) accepted", bad)
		}
	}
}

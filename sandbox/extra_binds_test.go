package sandbox

import (
	"reflect"
	"testing"
)

func TestWorkerExtraBinds(t *testing.T) {
	cases := []struct {
		name string
		env  string
		want []string
	}{
		{"empty unset", "", nil},
		{"whitespace only", "   ", nil},
		{"single two-field", "/srv/kb:/app/kb", []string{"/srv/kb:/app/kb"}},
		{"single ro", "/srv/kb:/app/kb:ro", []string{"/srv/kb:/app/kb:ro"}},
		{"single rw", "/srv/data:/app/data:rw", []string{"/srv/data:/app/data:rw"}},
		{"two entries", "/a/b:/x,/c/d:/y:ro", []string{"/a/b:/x", "/c/d:/y:ro"}},
		{"trailing comma kept clean", "/a:/b,", []string{"/a:/b"}},
		{"inner whitespace trimmed", "  /a:/b , /c:/d ", []string{"/a:/b", "/c:/d"}},
		{"relative host rejected", "rel:/app", nil},
		{"relative container rejected", "/host:rel", nil},
		{"root host rejected", "/:/app", nil},
		{"root container rejected", "/host:/", nil},
		{"reserved /workspace rejected", "/host:/workspace", nil},
		{"reserved /tmp rejected", "/host:/tmp", nil},
		{"reserved /home/exec rejected", "/host:/home/exec", nil},
		{"unknown mode rejected", "/a:/b:badmode", nil},
		{"too many fields rejected", "/a:/b:ro:extra", nil},
		{"one-field rejected", "/a", nil},
		{"mix keeps the valid entries", "/a:/b,bogus,/c:/d:rw", []string{"/a:/b", "/c:/d:rw"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvWorkerExtraBinds, tc.env)
			got := workerExtraBinds()
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("%s=%q: got %#v, want %#v", EnvWorkerExtraBinds, tc.env, got, tc.want)
			}
		})
	}
}

func TestValidateExtraBindReasons(t *testing.T) {
	cases := []struct {
		entry string
		ok    bool
	}{
		{"/a:/b", true},
		{"/a:/b:ro", true},
		{"/a:/b:rw", true},
		{"", false},
		{"/a", false},
		{"/a:/b:ro:extra", false},
		{"rel:/b", false},
		{"/a:rel", false},
		{"/:/b", false},
		{"/a:/", false},
		{"/a:/workspace", false},
		{"/a:/b:x", false},
	}
	for _, tc := range cases {
		reason, ok := validateExtraBind(tc.entry)
		if ok != tc.ok {
			t.Errorf("%q: ok=%v reason=%q, want ok=%v", tc.entry, ok, reason, tc.ok)
		}
		if ok && reason != "" {
			t.Errorf("%q: ok=true but reason=%q (want empty)", tc.entry, reason)
		}
		if !ok && reason == "" {
			t.Errorf("%q: ok=false but reason is empty", tc.entry)
		}
	}
}

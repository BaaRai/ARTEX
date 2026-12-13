package main

import (
	"strings"
	"testing"
)

// check() with no usable S3 configuration fails before touching any
// object store: unset/local (the default) reports "not configured", and
// an unknown storage value is an error from archivestore.FromEnv. The
// upload/download/delete round trip itself needs a real bucket and is
// covered through archivestore's own tests, not here.
func TestCheckWithoutS3Configured(t *testing.T) {
	for _, tc := range []struct {
		name, storage, want string
	}{
		{"unset", "", "S3 archive storage is not configured"},
		{"local", "local", "S3 archive storage is not configured"},
		{"unknown", "bogus", "ARTEX_ARCHIVE_STORAGE must be local or s3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_ARCHIVE_STORAGE", tc.storage)
			err := check()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("check() error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

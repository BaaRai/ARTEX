package server

import (
	"context"
	"testing"
)

// The retention window is read from settings; missing, zero or invalid values
// mean "keep forever", matching traffic retention (H1).
func TestServerLogRetentionSetting(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	old, had, _ := pg.GetSetting(settingServerLogRetentionDays)
	t.Cleanup(func() {
		if had {
			_ = pg.SetSetting(settingServerLogRetentionDays, old)
			return
		}
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingServerLogRetentionDays)
	})
	for _, tc := range []struct {
		stored string
		want   int
	}{
		{"7", 7},
		{"0", 0},
		{"not-a-number", 0},
		{"-3", 0},
	} {
		if err := pg.SetSetting(settingServerLogRetentionDays, tc.stored); err != nil {
			t.Fatal(err)
		}
		if got := serverLogRetentionDays(context.Background(), pg); got != tc.want {
			t.Fatalf("serverLogRetentionDays(%q) = %d, want %d", tc.stored, got, tc.want)
		}
	}
}

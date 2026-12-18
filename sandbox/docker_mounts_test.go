package sandbox

import (
	"context"
	"testing"
)

func TestHostPathForDestMounts(t *testing.T) {
	desktopVolume := mountPair{Type: "volume", Source: "/var/lib/docker/volumes/demo_data/_data", Destination: "/app/data"}
	for _, tc := range []struct {
		name   string
		mounts []mountPair
		dest   string
		want   string
	}{
		{
			name: "exact bind wins over covering volume",
			mounts: []mountPair{
				desktopVolume,
				{Type: "bind", Source: "/opt/artex/data/tasks", Destination: "/app/data/tasks"},
			},
			dest: "/app/data/tasks",
			want: "/opt/artex/data/tasks",
		},
		{
			name:   "named volume exact match",
			mounts: []mountPair{desktopVolume},
			dest:   "/app/data",
			want:   "/var/lib/docker/volumes/demo_data/_data",
		},
		{
			name:   "named volume workspace subpath",
			mounts: []mountPair{desktopVolume},
			dest:   "/app/data/tasks",
			want:   "/var/lib/docker/volumes/demo_data/_data/tasks",
		},
		{
			name:   "named volume audit subpath",
			mounts: []mountPair{desktopVolume},
			dest:   "/app/data/egress-audit",
			want:   "/var/lib/docker/volumes/demo_data/_data/egress-audit",
		},
		{
			name: "most specific volume wins",
			mounts: []mountPair{
				desktopVolume,
				{Type: "volume", Source: "/var/lib/docker/volumes/other/_data", Destination: "/app/data/tasks"},
			},
			dest: "/app/data/tasks/t1",
			want: "/var/lib/docker/volumes/other/_data/t1",
		},
		{
			name:   "non-matching prefix trap",
			mounts: []mountPair{desktopVolume},
			dest:   "/app/data2/tasks",
			want:   "",
		},
		{
			name:   "parent of volume is not covered",
			mounts: []mountPair{desktopVolume},
			dest:   "/app",
			want:   "",
		},
		{
			name:   "tmpfs is never used",
			mounts: []mountPair{{Type: "tmpfs", Source: "", Destination: "/app/data"}},
			dest:   "/app/data/tasks",
			want:   "",
		},
		{
			name:   "bind subpath is not inferred",
			mounts: []mountPair{{Type: "bind", Source: "/opt/artex/data", Destination: "/app/data"}},
			dest:   "/app/data/tasks",
			want:   "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newExtraBindsBackend(t, DockerConfig{}, selfMountsHandlerFunc(tc.mounts))
			if got := b.hostPathForDest(context.Background(), tc.dest); got != tc.want {
				t.Fatalf("hostPathForDest(%q) = %q, want %q", tc.dest, got, tc.want)
			}
		})
	}
}

func TestResolveHostRootsDesktopNamedVolume(t *testing.T) {
	// Compose defaults are relative (./data/tasks, ./data/egress-audit), so the
	// runner discovers the roots from its own /app/data named volume mount.
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot:     "/app/data/tasks",
		HostWorkspaceRoot: "./data/tasks",
		AuditRoot:         "/app/data/egress-audit",
		HostAuditRoot:     "./data/egress-audit",
		KeysRoot:          "/app/keys",
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "bind", Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock"},
		{Type: "volume", Source: "/var/lib/docker/volumes/demo_data/_data", Destination: "/app/data"},
	}))
	ctx := context.Background()
	if got := b.resolveHostWorkspaceRoot(ctx); got != "/var/lib/docker/volumes/demo_data/_data/tasks" {
		t.Fatalf("host workspace root = %q", got)
	}
	if got := b.resolveHostAuditRoot(ctx); got != "/var/lib/docker/volumes/demo_data/_data/egress-audit" {
		t.Fatalf("host audit root = %q", got)
	}
	// The derived keys root only feeds the refused-roots list for extra binds; a
	// path next to the volume mountpoint is harmless there.
	if got := b.resolveHostKeysRoot(ctx); got != "/var/lib/docker/volumes/demo_data/keys" {
		t.Fatalf("derived host keys root = %q", got)
	}
}

func TestResolveHostWorkspaceRootExplicitOverrideWins(t *testing.T) {
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot:     "/app/data/tasks",
		HostWorkspaceRoot: "/custom/tasks",
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "volume", Source: "/var/lib/docker/volumes/demo_data/_data", Destination: "/app/data"},
	}))
	if got := b.resolveHostWorkspaceRoot(context.Background()); got != "/custom/tasks" {
		t.Fatalf("host workspace root = %q, want explicit override", got)
	}
}

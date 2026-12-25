package sandbox

import (
	"strings"
	"testing"
)

func TestKubeCaptureConfigValidation(t *testing.T) {
	base := KubeConfig{APIServer: "http://127.0.0.1:1", Namespace: "ns", DataClaim: "c", allowPlainHTTP: true}

	t.Run("valid capture upstream and pod labels", func(t *testing.T) {
		c := base
		c.CaptureUpstream = "rel-artex-panel:8788"
		c.CapturePodLabels = map[string]string{"app.kubernetes.io/component": "panel"}
		b, err := NewKubernetesBackend(c)
		if err != nil {
			t.Fatalf("valid capture config rejected: %v", err)
		}
		if b.capturePort != 8788 {
			t.Fatalf("capturePort = %d, want 8788", b.capturePort)
		}
	})

	t.Run("upstream without capture pod labels fails closed", func(t *testing.T) {
		c := base
		c.CaptureUpstream = "rel-artex-panel:8788"
		if _, err := NewKubernetesBackend(c); err == nil || !strings.Contains(err.Error(), "capture") {
			t.Fatalf("err = %v, want capture labels error", err)
		}
	})

	for _, bad := range []string{"rel-artex-panel", ":8788", "rel-artex-panel:0", "rel-artex-panel:70000", "rel-artex-panel:abc", "http://rel-artex-panel:8788"} {
		t.Run("invalid upstream "+bad, func(t *testing.T) {
			c := base
			c.CaptureUpstream = bad
			c.CapturePodLabels = map[string]string{"app": "panel"}
			if _, err := NewKubernetesBackend(c); err == nil {
				t.Fatalf("invalid CaptureUpstream %q accepted", bad)
			}
		})
	}

	t.Run("KubeConfigFromEnv parses capture upstream and labels", func(t *testing.T) {
		t.Setenv("ARTEX_KUBE_DATA_CLAIM", "artex-sandbox")
		t.Setenv(EnvCaptureUpstream, "rel-artex-panel:8788")
		t.Setenv("ARTEX_KUBE_CAPTURE_LABELS", "app.kubernetes.io/name=artex,app.kubernetes.io/component=panel")
		cfg, err := KubeConfigFromEnv()
		if err != nil {
			t.Fatalf("KubeConfigFromEnv: %v", err)
		}
		if cfg.CaptureUpstream != "rel-artex-panel:8788" {
			t.Fatalf("CaptureUpstream = %q, want rel-artex-panel:8788", cfg.CaptureUpstream)
		}
		if cfg.CapturePodLabels["app.kubernetes.io/name"] != "artex" || cfg.CapturePodLabels["app.kubernetes.io/component"] != "panel" || len(cfg.CapturePodLabels) != 2 {
			t.Fatalf("CapturePodLabels = %v", cfg.CapturePodLabels)
		}
	})

	t.Run("KubeConfigFromEnv rejects malformed capture labels", func(t *testing.T) {
		for _, bad := range []string{"panel", "=panel", "a=1,bad"} {
			t.Setenv("ARTEX_KUBE_CAPTURE_LABELS", bad)
			if _, err := KubeConfigFromEnv(); err == nil {
				t.Fatalf("malformed ARTEX_KUBE_CAPTURE_LABELS %q accepted", bad)
			}
		}
	})
}

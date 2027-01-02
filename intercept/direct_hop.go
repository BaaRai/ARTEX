package intercept

import "context"

// directHopKey marks a check or a connection the platform opens itself to a
// named hop. A custom HTTP tool's own proxy is such a hop: the tool dials the
// proxy directly, and the proxy, not ARTEX, connects to the target. Pins for it
// bind the addresses the decision compared, never the name alone.
type directHopKey struct{}

// WithDirectHop marks ctx as a direct connection to the hop being checked or
// dialled: the target gate does not treat its pins as name-only.
func WithDirectHop(ctx context.Context) context.Context {
	return context.WithValue(ctx, directHopKey{}, true)
}

// DirectHop reports whether ctx was marked by WithDirectHop.
func DirectHop(ctx context.Context) bool {
	v, _ := ctx.Value(directHopKey{}).(bool)
	return v
}

type recordingProxyHopKey struct{}

// WithRecordingProxyHop marks the one connection that opens ARTEX's own recording proxy
// at addr. The target gate does not decide on it: a block rule for loopback is about
// targets, and the target behind the proxy is decided on its own (at the call, at each
// redirect hop and at the proxy's pinned upstream connection).
func WithRecordingProxyHop(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, recordingProxyHopKey{}, addr)
}

func isRecordingProxyHop(ctx context.Context, addr string) bool {
	hop, _ := ctx.Value(recordingProxyHopKey{}).(string)
	return hop != "" && hop == addr
}

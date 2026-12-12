//go:build !unix

package sandbox

// diskFree is unavailable on non-unix platforms, which the ARTEX images do not
// target. Returning ok=false keeps Log() writing without a floor check rather
// than failing every connection.
func diskFree(string) (uint64, bool) { return 0, false }

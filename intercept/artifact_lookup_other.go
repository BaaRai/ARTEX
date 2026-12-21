//go:build !windows

package intercept

func artifactLookupIsInvalidName(error) bool {
	return false
}

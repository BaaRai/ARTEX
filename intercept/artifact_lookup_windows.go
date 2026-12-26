//go:build windows

package intercept

import (
	"errors"

	"golang.org/x/sys/windows"
)

func artifactLookupIsInvalidName(err error) bool {
	return errors.Is(err, windows.ERROR_INVALID_NAME)
}

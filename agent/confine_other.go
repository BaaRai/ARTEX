//go:build !linux

package agent

import "errors"

// ConfineToDir is only available on Linux.
func ConfineToDir(string) error { return errors.New("confinement needs Linux Landlock") }

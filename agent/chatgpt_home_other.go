//go:build !linux

package agent

import "errors"

func newCodexHome() (string, error) {
	return "", errors.New("ChatGPT requires a Linux tmpfs credential directory")
}

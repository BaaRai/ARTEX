//go:build !windows

package chatgptplan

// The shared AES-GCM envelope protects the credential on non-Windows systems.
// Its file is created with mode 0600 in the ARTEX key directory.
func osSealCredential(data []byte) ([]byte, error)   { return data, nil }
func osUnsealCredential(data []byte) ([]byte, error) { return data, nil }

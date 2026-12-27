package scope

import (
	"fmt"
	"os"
	"strings"
)

const MinSecretLength = 8

// ResolveSecret turns a reference ("env:NAME" or "file:/path") into a value.
// Rejects short values so exact-match masking is not a footgun.
func ResolveSecret(ref string) (string, error) {
	var value string
	switch {
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimPrefix(ref, "env:")
		v, ok := os.LookupEnv(name)
		if !ok {
			return "", fmt.Errorf("scope: env %q not set", name)
		}
		value = v
	case strings.HasPrefix(ref, "file:"):
		path := strings.TrimPrefix(ref, "file:")
		info, err := os.Stat(path)
		if err != nil {
			return "", fmt.Errorf("scope: %w", err)
		}
		if info.Mode()&0o077 != 0 {
			return "", fmt.Errorf("scope: secret file %q has mode %o, want owner-only (0600)",
				path, info.Mode().Perm())
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("scope: %w", err)
		}
		value = strings.TrimRight(string(b), "\r\n")
	default:
		return "", fmt.Errorf("scope: unknown secret reference %q", ref)
	}
	if len(value) < MinSecretLength {
		return "", fmt.Errorf("scope: secret too short (%d < %d bytes)",
			len(value), MinSecretLength)
	}
	return value, nil
}

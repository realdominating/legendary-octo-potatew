package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// LocalFingerprint hashes this host's /etc/machine-id.
func LocalFingerprint() (string, error) {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if len(b) > 0 {
				h := sha256.Sum256(b)
				return hex.EncodeToString(h[:]), nil
			}
		}
	}
	return "", fmt.Errorf("serverlock: /etc/machine-id not found")
}

// EnforceServerLock reads SERVER_HASH= from the embedded hash.env content
// and compares it to sha256(this host's machine-id).
func EnforceServerLock(envContent string) error {
	expected := ""
	for _, line := range strings.Split(envContent, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "SERVER_HASH=") {
			expected = strings.TrimSpace(strings.TrimPrefix(line, "SERVER_HASH="))
			break
		}
	}
	if expected == "" || expected == strings.Repeat("0", 64) {
		return fmt.Errorf("SERVER_HASH not set in hash.env")
	}
	fp, err := LocalFingerprint()
	if err != nil {
		return err
	}
	if fp != expected {
		return fmt.Errorf("hash mismatch")
	}
	return nil
}
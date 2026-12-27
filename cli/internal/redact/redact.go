// Package redact keeps secrets and Device ids out of everything serve says: its
// log and the errors it sends to commands.
package redact

import (
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
)

var (
	mu     sync.RWMutex
	known  []string
	tokens []string // the latest ones
)

// Enough for the tokens of the last sign-ins that can still be in use.
const maxTokens = 32

// Add registers values that must never appear. They are kept for the life of
// the process, so a key stays covered after logout. Very short values would
// blank ordinary text and are ignored.
func Add(values ...string) {
	mu.Lock()
	defer mu.Unlock()
	for _, v := range values {
		if len(v) >= 6 && !slices.Contains(known, v) {
			known = append(known, v)
		}
	}
}

// AddToken is Add for tokens. serve gets new ones for years, so only the latest
// are kept; those before have long expired.
func AddToken(values ...string) {
	mu.Lock()
	defer mu.Unlock()
	for _, v := range values {
		if len(v) >= 6 && !slices.Contains(tokens, v) {
			tokens = append(tokens, v)
		}
	}
	tokens = slices.Clone(tokens[max(0, len(tokens)-maxTokens):])
}

// The patterns of app/src/main/engine/log-ring.ts, with the HMA field names and
// JWTs added.
var patterns = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`), ""},
	{regexp.MustCompile(`(inbound/mixed\[[^\]]*\]:\s*)\[[^\]]*\]`), "${1}[redacted]"},
	{regexp.MustCompile(`\b[A-Za-z0-9][\w.+-]*:[^@\s/]+@`), "[redacted]@"},
	{regexp.MustCompile(`(?i)("?\b(?:username|password|private_key|pre_shared_key|secret|udid|device_udid|device_password|wallet_key|walletKeys|access_token|refresh_token)\b"?\s*[:=]\s*)("(?:[^"\\]|\\.)*"|\S+)`), "${1}[redacted]"},
	{regexp.MustCompile(`\beyJ[\w-]+\.[\w-]+\.[\w-]*`), "[redacted]"},
	{regexp.MustCompile(`(?i)\bU\d+\.[0-9a-f-]{16,}\.hma\d+\b(\.[0-9a-f]+)?`), "[redacted]"},
	{regexp.MustCompile(`(?i)[0-9a-f]{64,}`), "[redacted]"},
}

// String returns s without the known values and anything shaped like a secret.
func String(s string) string {
	mu.RLock()
	for _, v := range slices.Concat(known, tokens) {
		s = strings.ReplaceAll(s, v, "[redacted]")
	}
	mu.RUnlock()
	for _, p := range patterns {
		s = p.re.ReplaceAllString(s, p.with)
	}
	return s
}

type writer struct{ w io.Writer }

// Writer redacts each Write; the log package makes one per entry.
func Writer(w io.Writer) io.Writer { return writer{w} }

func (r writer) Write(p []byte) (int, error) {
	if _, err := io.WriteString(r.w, String(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

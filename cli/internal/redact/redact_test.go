package redact

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	Add("KNOWN-LICENSE-KEY", "ab") // "ab" is too short to register
	hex := strings.Repeat("Ab", 32)
	udid := "U1.3bfdc5ab-a90f-4503-8349-34d0991d33a3.hma101." + hex
	for in, secret := range map[string]string{
		"key KNOWN-LICENSE-KEY refused":             "KNOWN-LICENSE-KEY",
		`{"password":"hunter2"}`:                    "hunter2",
		"device_password=hunter2":                   "hunter2",
		`"refresh_token": "opaque"`:                 "opaque",
		"socks5://alice:hunter2@127.0.0.1:1":        "hunter2",
		"inbound/mixed[in]: [alice] connection":     "alice",
		"GET /devices/" + udid + "/credentials":     udid,
		"token eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjF9.x": "eyJ",
		"fingerprint " + hex:                        hex,
		"\x1b[31mpassword\x1b[0m: hunter2":          "hunter2",
	} {
		if got := String(in); strings.Contains(got, secret) {
			t.Errorf("String(%q) = %q", in, got)
		}
	}
	if got := String("a absent cab"); got != "a absent cab" {
		t.Errorf("plain text changed: %q", got)
	}
}

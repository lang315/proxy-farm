package store

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestWriteFileReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	if err := WriteFile(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(path)
	if os.SameFile(before, after) {
		t.Error("written in place, not renamed over")
	}
	if got, _ := os.ReadFile(path); string(got) != "new" || after.Mode().Perm() != 0o600 {
		t.Errorf("content %q mode %o", got, after.Mode().Perm())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil || s.Version != Version {
		t.Fatalf("empty directory: %+v, %v", s, err)
	}
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(dir); err != nil || !reflect.DeepEqual(got, s) {
		t.Errorf("Load = %+v, %v", got, err)
	}
}

func TestCheckRefusesOtherOwner(t *testing.T) {
	dir := "/" // root's
	if os.Geteuid() == 0 {
		dir = t.TempDir()
		if err := os.Chown(dir, 12345, -1); err != nil {
			t.Fatal(err)
		}
	}
	for _, check := range []func(string) error{Check, Prepare} {
		if err := check(dir); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
			t.Errorf("err = %v", err)
		}
	}
}

// The files of a signed-in version 1, byte for byte as the released pfarm wrote
// them.
const (
	stateV1   = `{"version":1,"fingerprint":"f1","device":{"tenant":"11111111-2222-3333-4444-555555555555","containerId":"cba31cd9-3f1c-4e75","udid":"U1.x.hma101.ABAB","ca":"-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----","credentialsAt":1798500000000,"problem":"HMA refused","retryAt":1798521600000},"ports":[{"number":31001,"location":"us-ny-new-york","locationKey":"US-NY-NEW-YORK","server":"203.0.113.1","proven":true,"on":true},{"number":31002,"location":"us-or-portland","locationKey":"US-OR-PORTLAND","server":"198.51.100.1","proven":false,"on":false}],"pools":{"US-NY-NEW-YORK":[{"ip":"203.0.113.1","seenAt":1798500000001,"okAt":1798500000002},{"ip":"203.0.113.2","seenAt":1798500000001,"refusedAt":1798500000003}],"US-OR-PORTLAND":[{"ip":"198.51.100.1","seenAt":1798500000004}]},"attemptsFullAt":1798500060000}`
	secretsV1 = `{"version":1,"licenseKey":"TEST00-TEST11-TEST22","devicePassword":"device-password","refreshToken":"refresh-token","proxyPassword":"proxy-password"}`
)

func TestMigrateVersion1(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"state.json": stateV1, "secrets.json": secretsV1} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := State{
		Version: 2, Fingerprint: "f1", AttemptsFullAt: 1798500060000,
		Device: &Device{Tenant: "11111111-2222-3333-4444-555555555555", ContainerID: "cba31cd9-3f1c-4e75", UDID: "U1.x.hma101.ABAB",
			CA: "-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----", CredentialsAt: 1798500000000, Problem: "HMA refused", RetryAt: 1798521600000},
		Ports: []Port{
			{Number: 31001, Location: "us-ny-new-york", LocationKey: "US-NY-NEW-YORK", Server: "203.0.113.1", Proven: true, On: true},
			{Number: 31002, Location: "us-or-portland", LocationKey: "US-OR-PORTLAND", Server: "198.51.100.1"},
		},
		Pools: map[string][]Server{
			"US-NY-NEW-YORK": {{IP: "203.0.113.1", SeenAt: 1798500000001, OKAt: 1798500000002}, {IP: "203.0.113.2", SeenAt: 1798500000001, RefusedAt: 1798500000003}},
			"US-OR-PORTLAND": {{IP: "198.51.100.1", SeenAt: 1798500000004}},
		},
	}
	wantSecrets := Secrets{Version: 1, LicenseKey: "TEST00-TEST11-TEST22", DevicePassword: "device-password", RefreshToken: "refresh-token", ProxyPassword: "proxy-password"}
	// The second time state.json is a version 2 beside the same secrets.json, as
	// after a crash right after the migration.
	for _, before := range []string{stateV1, strings.Replace(stateV1, `"version":1`, `"version":2`, 1)} {
		if data, _ := os.ReadFile(filepath.Join(dir, "state.json")); string(data) != before {
			t.Fatalf("state.json = %s\nwant %s", data, before)
		}
		s, err := Load(dir)
		if err != nil || !reflect.DeepEqual(s, want) {
			t.Fatalf("Load = %+v, %v", s, err)
		}
		if secrets, err := LoadSecrets(dir); err != nil || secrets != wantSecrets {
			t.Fatalf("LoadSecrets: %v, or not what was written", err)
		}
		if err := Save(dir, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := SaveSecrets(dir, wantSecrets); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "secrets.json")); string(data) != secretsV1 {
		t.Errorf("secrets.json changed: %s", data)
	}
}

func TestUnknownVersionsLeftUntouched(t *testing.T) {
	dir := t.TempDir()
	for _, version := range []string{"0", "-1", "3"} {
		for name, load := range map[string]func() error{
			"state.json":   func() error { _, err := Load(dir); return err },
			"secrets.json": func() error { _, err := LoadSecrets(dir); return err },
		} {
			content := `{"version":` + version + `,"licenseKey":"TEST00"}`
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := load(); err == nil || !strings.Contains(err.Error(), "left untouched") || strings.Contains(err.Error(), "TEST00") {
				t.Errorf("%s version %s: %v", name, version, err)
			}
			if data, _ := os.ReadFile(filepath.Join(dir, name)); string(data) != content {
				t.Errorf("%s version %s was changed: %s", name, version, data)
			}
		}
	}
}

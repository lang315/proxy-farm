package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// secretsVersion did not go up with Version, which guards this file too: so there
// are no two files to migrate, and a crash cannot fall in between.
const secretsVersion = 1

// Secrets is secrets.json, the only file that holds secrets. It is readable by
// its owner only and not encrypted.
type Secrets struct {
	Version        int    `json:"version"`
	LicenseKey     string `json:"licenseKey"`
	DevicePassword string `json:"devicePassword"`
	RefreshToken   string `json:"refreshToken"`
	ProxyPassword  string `json:"proxyPassword,omitempty"` // of every Port
	NordLynxKey    string `json:"nordlynxKey,omitempty"`   // NordVPN's sign-in
}

func secretsPath(dir string) string { return filepath.Join(dir, "secrets.json") }

// LoadSecrets returns the zero value when nobody is signed in.
func LoadSecrets(dir string) (Secrets, error) {
	var s Secrets
	data, err := os.ReadFile(secretsPath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	// The decoder's error is left out: it can quote the content.
	if json.Unmarshal(data, &s) != nil || s.Version != secretsVersion {
		return Secrets{}, fmt.Errorf("%s is not a version %d secrets file; it was left untouched", secretsPath(dir), secretsVersion)
	}
	return s, nil
}

func SaveSecrets(dir string, s Secrets) error {
	s.Version = secretsVersion
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return WriteFile(secretsPath(dir), data)
}

// DeleteSecrets also removes the temporary copies a crash during a write leaves.
func DeleteSecrets(dir string) error { return removeAll(dir, "secrets.json*") }

// DeleteSecretCopies removes only those: they may hold what was signed out of.
func DeleteSecretCopies(dir string) error { return removeAll(dir, "secrets.json.*") }

func removeAll(dir, pattern string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if ok, _ := filepath.Match(pattern, e.Name()); ok {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

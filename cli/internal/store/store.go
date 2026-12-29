// Package store owns the state directory: where it is, who may use it, and the
// files in it.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Version is the schema version of state.json. Changing the shape of State or
// Secrets needs a higher number and a migration in Load: serve reads this file
// before any other, so the version keeps an older pfarm away from all of them.
//
// Version 2 has the shape of version 1, but its Ports may belong to another
// Provider than HMA, which a pfarm from before would take for HMA's.
const Version = 2

type State struct {
	Version int `json:"version"`
	// Fingerprint names this installation to HMA (ADR-0002). It is never
	// replaced and survives logout.
	Fingerprint string  `json:"fingerprint,omitempty"`
	Device      *Device `json:"device,omitempty"` // nil when signed out
	Ports       []Port  `json:"ports,omitempty"`
	// Pools are the known Servers of the Locations in use, by Location.Key.
	Pools map[string][]Server `json:"pools,omitempty"`
	// AttemptsFullAt is when the bucket of connection attempts is full again, in
	// Unix ms; see pace.Bucket. It outlives serve, so that a crash loop cannot
	// exceed the limit.
	AttemptsFullAt int64 `json:"attemptsFullAt,omitempty"`
	// NordKeys has a record of each NordLynx key that was ever tried, by an ID that
	// does not give the key away. They outlive serve, a sign-out and a sign-in with
	// another key, so that none of these starts a count over.
	NordKeys map[string]NordKey `json:"nordKeys,omitempty"`
}

// NordKey is what the attempts so far say about a NordLynx key.
type NordKey struct {
	// Proven says that a tunnel has worked with it.
	Proven bool `json:"proven,omitempty"`
	// Attempts without a tunnel, including those under way.
	Attempts int `json:"attempts,omitempty"`
}

// Port is what survives a restart of serve.
type Port struct {
	Number      int    `json:"number"`   // for life
	Location    string `json:"location"` // Location.Name
	LocationKey string `json:"locationKey"`
	Server      string `json:"server"` // IPv4 address
	Proven      bool   `json:"proven"` // it was online on this Server
	On          bool   `json:"on"`     // as the user left it; also true for a failed Port
}

// Server is one VPN server of a Location. The times are Unix ms, 0 for never.
type Server struct {
	IP        string `json:"ip"`
	SeenAt    int64  `json:"seenAt"` // in an answer of the Provider
	OKAt      int64  `json:"okAt,omitempty"`
	RefusedAt int64  `json:"refusedAt,omitempty"`
	// PublicKey is the Server's own WireGuard key; empty for one of HMA's.
	PublicKey string `json:"publicKey,omitempty"`
}

// Location is one city that a Provider sells.
type Location struct {
	// Name is what the user types. It stands for one Location of one Provider.
	Name        string `json:"name"`
	Key         string `json:"key"` // the Provider's own name for it
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	City        string `json:"city"`
	// Virtual says that the Servers stand in another country than this one.
	Virtual bool `json:"virtual,omitempty"`
	// Servers is the size of the Server pool; 0 if not known.
	Servers int `json:"servers,omitempty"`
}

// Matches reports whether filter is the country code, or begins a word of the
// country name or city; case is ignored. Any other substring would make "us"
// list Australia and Russia. An empty filter matches everything.
func (l Location) Matches(filter string) bool {
	f := strings.ToLower(strings.TrimSpace(filter))
	wordStart := func(s string) bool { return strings.Contains(" "+strings.ToLower(s), " "+f) }
	return f == "" || strings.EqualFold(l.CountryCode, f) || wordStart(l.Country) || wordStart(l.City)
}

// Device is the non-secret part of the registration under the License.
type Device struct {
	Tenant        string `json:"tenant"`
	ContainerID   string `json:"containerId"`
	UDID          string `json:"udid"`
	CA            string `json:"ca"`            // PEM, signs the VPN servers' certificate
	CredentialsAt int64  `json:"credentialsAt"` // Unix ms; 0 if the password may not be this Device's
	// Problem is why HMA refused to renew the sign-in; empty once it did. serve
	// does not ask again by itself before RetryAt, in Unix ms. Both outlive serve,
	// so that a crash loop cannot sign in over and over.
	Problem string `json:"problem,omitempty"`
	RetryAt int64  `json:"retryAt,omitempty"`
}

// Dir is PFARM_STATE_DIR, or the per-user default of the platform.
func Dir() (string, error) {
	if dir := os.Getenv("PFARM_STATE_DIR"); dir != "" {
		// serve and the other commands may run from different directories.
		return filepath.Abs(dir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "pfarm"), nil
	}
	if base := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(base) {
		return filepath.Join(base, "pfarm"), nil
	}
	return filepath.Join(home, ".local", "state", "pfarm"), nil
}

func SocketPath(dir string) string { return filepath.Join(dir, "pfarm.sock") }

// Prepare creates dir for its owner only.
func Prepare(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return Check(dir)
}

// Check refuses a directory that belongs to another user or that others can
// enter: whoever puts a socket there would be sent the license key. It is not
// changed, because it may be one like /tmp that the user named by mistake.
func Check(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !owned(info) {
		return fmt.Errorf("state directory %s belongs to another user; run pfarm as that user or set PFARM_STATE_DIR", dir)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("state directory %s is open to other users (mode %04o); run: chmod 700 %q", dir, mode, dir)
	}
	return nil
}

// Load reads state.json and brings an older version up to date in memory; the
// next Save writes it. A file it does not understand is an error and is never
// rewritten.
func Load(dir string) (State, error) {
	path := filepath.Join(dir, "state.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{Version: Version}, nil
	}
	if err != nil {
		return State{}, err
	}
	var s State
	// The version is checked first: a newer schema may not decode into State.
	var head struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return s, fmt.Errorf("%s is not valid (%w); the file was left untouched", path, err)
	}
	if head.Version < 1 || head.Version > Version {
		return s, fmt.Errorf("%s has version %d, this pfarm reads versions 1 to %d; the file was left untouched", path, head.Version, Version)
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("%s is not valid (%w); the file was left untouched", path, err)
	}
	s.Version = Version
	return s, nil
}

func Save(dir string, s State) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return WriteFile(filepath.Join(dir, "state.json"), data)
}

// WriteFile atomically replaces path with a file only its owner can read: after
// a crash it holds either the old content or the new.
func WriteFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails harmlessly after the rename
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	// Persist the rename itself.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

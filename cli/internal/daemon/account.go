package daemon

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/hma"
	"github.com/lang315/proxy-farm/cli/internal/nordvpn"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// notSignedIn says to which Provider, and how to change that. Each one is an
// errNotSignedIn, which itself is for somebody who is signed in to none.
type notSignedIn string

func (e notSignedIn) Error() string      { return string(e) }
func (notSignedIn) Is(target error) bool { return target == errNotSignedIn }

var (
	errNotSignedIn        error = notSignedIn("not signed in; run: pfarm login hma, or: pfarm login nordvpn")
	errNotSignedInHMA     error = notSignedIn("not signed in to HMA; run: pfarm login hma")
	errNotSignedInNordVPN error = notSignedIn("not signed in to NordVPN; run: pfarm login nordvpn")
)

// LoginRequest carries the license key, or for NordVPN the access token or
// NordLynx key, to serve over the owner-only socket.
type LoginRequest struct {
	Key string `json:"key"`
}

type account struct {
	dir  string
	hma  *hma.Client
	nord *nordvpn.Client // set by Run

	// turn makes login to HMA, logout of it and renewing the sign-in take turns; it
	// is held while HMA answers. nordTurn does the same for NordVPN. Take either
	// before mu, and never both: neither Provider waits for the other's service.
	turn, nordTurn sync.Mutex

	// mu guards everything in serve that changes: the fields below and the live
	// Ports. It is never held while waiting for the network or a process. The
	// slices in state are shared with copies of it: replace them, do not modify
	// them.
	mu          sync.Mutex
	state       store.State
	secrets     store.Secrets
	accessToken string // in memory only
	tokenAt     time.Time

	// renewed is called under mu when there are new credentials, and nordRenewed
	// after each sign-in to NordVPN.
	renewed, nordRenewed func()

	// nordFlying counts the attempts under way with an unproven NordLynx key, by its
	// ID; see nordkey.go.
	nordFlying map[string]int
}

func openAccount(dir string, state store.State, hmaURL string) (*account, error) {
	client, err := hma.New(hmaURL)
	if err != nil {
		return nil, err
	}
	secrets, err := store.LoadSecrets(dir)
	if err != nil {
		return nil, err
	}
	redact.Add(secrets.LicenseKey, secrets.DevicePassword, secrets.ProxyPassword, secrets.NordLynxKey)
	redact.AddToken(secrets.RefreshToken)
	if d := state.Device; d != nil {
		redact.Add(d.UDID, d.ContainerID)
	}
	return &account{dir: dir, hma: client, state: state, secrets: secrets, renewed: func() {}, nordRenewed: func() {}, nordFlying: map[string]int{}}, nil
}

func (a *account) snapshot() (store.State, store.Secrets) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state, a.secrets
}

// save stores next and makes it current. The caller holds mu and has derived
// next from state under the same lock.
func (a *account) save(next store.State) error {
	if err := store.Save(a.dir, next); err != nil {
		return err
	}
	a.state = next
	return nil
}

// signedIn needs mu. The secrets can be missing although there is a Device: after
// a crash in the middle of logout, or if somebody has deleted the file.
func (a *account) signedIn() bool { return a.state.Device != nil && a.secrets.LicenseKey != "" }

func (a *account) login(ctx context.Context, in LoginRequest) (struct{}, error) {
	key := strings.TrimSpace(in.Key)
	if key == "" {
		return struct{}{}, errors.New("no license key given")
	}
	redact.Add(key)
	a.turn.Lock()
	defer a.turn.Unlock()
	err := a.register(ctx, key)
	if err != nil {
		log.Printf("login failed: %v", err)
		return struct{}{}, err
	}
	log.Print("signed in")
	return struct{}{}, nil
}

func (a *account) register(ctx context.Context, key string) error {
	// Saved before HMA first sees it: an interrupted login must not use up
	// another Device slot.
	a.mu.Lock()
	if a.state.Fingerprint == "" {
		next := a.state
		next.Fingerprint = hma.NewFingerprint()
		if err := a.save(next); err != nil {
			a.mu.Unlock()
			return err
		}
	}
	fingerprint, tenant := a.state.Fingerprint, hma.Tenant
	if a.state.Device != nil {
		tenant = a.state.Device.Tenant
	}
	a.mu.Unlock()
	r, err := a.hma.Register(ctx, key, fingerprint, tenant)
	if err != nil {
		return err
	}
	password, ca, err := a.replacePassword(ctx, r.Tenant, r.DeviceUDID, r.AccessToken)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	secrets := a.secrets // with the other Provider's
	secrets.LicenseKey, secrets.DevicePassword, secrets.RefreshToken = key, password, r.RefreshToken
	secrets.ProxyPassword = cmp.Or(secrets.ProxyPassword, rand.Text())
	redact.Add(secrets.ProxyPassword)
	device := store.Device{Tenant: r.Tenant, ContainerID: r.ContainerID, UDID: r.DeviceUDID, CA: ca, CredentialsAt: time.Now().UnixMilli()}
	if err := a.adopt(secrets, device); err != nil {
		return err
	}
	a.accessToken, a.tokenAt = r.AccessToken, time.Now().Round(0)
	return nil
}

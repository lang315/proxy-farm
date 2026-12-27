package daemon

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/hma"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

var errNotSignedIn = errors.New("not signed in; run: pfarm login")

// LoginRequest carries the license key to serve over the owner-only socket.
type LoginRequest struct {
	Key string `json:"key"`
}

type account struct {
	dir string
	hma *hma.Client

	// turn makes login, logout and getting a token take turns; it is held while
	// HMA answers. Take it before mu.
	turn sync.Mutex

	// mu guards everything in serve that changes: the fields below and the live
	// Ports. It is never held while waiting for the network or a process. The
	// slices in state are shared with copies of it: replace them, do not modify
	// them.
	mu          sync.Mutex
	state       store.State
	secrets     store.Secrets
	accessToken string // in memory only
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
	redact.Add(secrets.LicenseKey, secrets.DevicePassword, secrets.RefreshToken, secrets.ProxyPassword)
	if d := state.Device; d != nil {
		redact.Add(d.UDID, d.ContainerID)
	}
	return &account{dir: dir, hma: client, state: state, secrets: secrets}, nil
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
	a.mu.Lock()
	defer a.mu.Unlock()
	secrets := store.Secrets{LicenseKey: key, DevicePassword: r.Password, RefreshToken: r.RefreshToken, ProxyPassword: a.secrets.ProxyPassword}
	next := a.state
	next.Device = &store.Device{Tenant: r.Tenant, ContainerID: r.ContainerID, UDID: r.DeviceUDID, CA: r.CA, CredentialsAt: time.Now().UnixMilli()}
	if err := store.SaveSecrets(a.dir, secrets); err != nil {
		return err
	}
	if err := a.save(next); err != nil {
		// Put the old secrets back, so that they still match the old Device.
		if a.secrets == (store.Secrets{}) {
			return errors.Join(err, store.DeleteSecrets(a.dir))
		}
		return errors.Join(err, store.SaveSecrets(a.dir, a.secrets))
	}
	a.secrets, a.accessToken = secrets, r.AccessToken
	return nil
}

// session returns an access token that is still good for a while, and the
// tenant it belongs to. Without one it associates the License again, which HMA
// answers with the same Device.
func (a *account) session(ctx context.Context) (token, tenant string, err error) {
	a.turn.Lock()
	defer a.turn.Unlock()
	a.mu.Lock()
	state, secrets, token := a.state, a.secrets, a.accessToken
	a.mu.Unlock()
	if state.Device == nil {
		return "", "", errNotSignedIn
	}
	if time.Until(hma.Expiry(token)) > 5*time.Minute {
		return token, state.Device.Tenant, nil
	}
	s, err := a.hma.Associate(ctx, secrets.LicenseKey, state.Fingerprint, state.Device.Tenant, state.Device.ContainerID)
	if err != nil {
		return "", "", err
	}
	if s.DeviceUDID != state.Device.UDID {
		return "", "", errors.New("HMA returned a different Device for this License, so the stored credentials are no longer valid; run: pfarm login")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	secrets = a.secrets
	secrets.RefreshToken = s.RefreshToken
	// Saved before the access token is used: a refresh token works only once.
	if err := store.SaveSecrets(a.dir, secrets); err != nil {
		return "", "", err
	}
	a.secrets, a.accessToken = secrets, s.AccessToken
	return s.AccessToken, state.Device.Tenant, nil
}

// logout keeps the fingerprint, so that a later login reuses the same Device.
func (a *account) logout(context.Context, struct{}) (struct{}, error) {
	a.turn.Lock()
	defer a.turn.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := store.DeleteSecrets(a.dir); err != nil {
		return struct{}{}, err
	}
	a.secrets, a.accessToken = store.Secrets{}, ""
	next := a.state
	next.Device = nil
	if err := a.save(next); err != nil {
		return struct{}{}, err
	}
	log.Print("signed out")
	return struct{}{}, nil
}

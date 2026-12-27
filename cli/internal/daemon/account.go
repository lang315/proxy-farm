package daemon

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/hma"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/rpc"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// LoginRequest carries the license key to serve over the owner-only socket.
type LoginRequest struct {
	Key string `json:"key"`
}

type account struct {
	dir string
	hma *hma.Client

	// mu makes login and logout take turns. Anything else that changes state
	// must hold it too.
	mu      sync.Mutex
	state   store.State
	secrets store.Secrets
}

func handleAccount(mux *http.ServeMux, dir string, state store.State) error {
	log.SetOutput(redact.Writer(os.Stderr))
	// PFARM_TEST_HMA_URL points the tests at their fake backend. It is not in
	// the help, and hma.New accepts loopback addresses only.
	client, err := hma.New(os.Getenv("PFARM_TEST_HMA_URL"))
	if err != nil {
		return err
	}
	secrets, err := store.LoadSecrets(dir)
	if err != nil {
		return err
	}
	redact.Add(secrets.LicenseKey, secrets.DevicePassword, secrets.RefreshToken)
	if d := state.Device; d != nil {
		redact.Add(d.UDID, d.ContainerID)
	}
	a := &account{dir: dir, hma: client, state: state, secrets: secrets}
	rpc.Handle(mux, "login", a.login)
	rpc.Handle(mux, "logout", a.logout)
	return nil
}

func (a *account) login(ctx context.Context, in LoginRequest) (struct{}, error) {
	key := strings.TrimSpace(in.Key)
	if key == "" {
		return struct{}{}, errors.New("no license key given")
	}
	redact.Add(key)
	a.mu.Lock()
	defer a.mu.Unlock()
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
	if a.state.Fingerprint == "" {
		next := a.state
		next.Fingerprint = hma.NewFingerprint()
		if err := store.Save(a.dir, next); err != nil {
			return err
		}
		a.state = next
	}
	tenant := hma.Tenant
	if a.state.Device != nil {
		tenant = a.state.Device.Tenant
	}
	r, err := a.hma.Register(ctx, key, a.state.Fingerprint, tenant)
	if err != nil {
		return err
	}
	secrets := store.Secrets{LicenseKey: key, DevicePassword: r.Password, RefreshToken: r.RefreshToken}
	next := a.state
	next.Device = &store.Device{Tenant: r.Tenant, ContainerID: r.ContainerID, UDID: r.DeviceUDID, CA: r.CA, CredentialsAt: time.Now().UnixMilli()}
	if err := store.SaveSecrets(a.dir, secrets); err != nil {
		return err
	}
	if err := store.Save(a.dir, next); err != nil {
		// Put the old secrets back, so that they still match the old Device.
		if a.secrets == (store.Secrets{}) {
			return errors.Join(err, store.DeleteSecrets(a.dir))
		}
		return errors.Join(err, store.SaveSecrets(a.dir, a.secrets))
	}
	a.state, a.secrets = next, secrets
	return nil
}

// logout keeps the fingerprint, so that a later login reuses the same Device.
func (a *account) logout(context.Context, struct{}) (struct{}, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := store.DeleteSecrets(a.dir); err != nil {
		return struct{}{}, err
	}
	a.secrets = store.Secrets{}
	next := a.state
	next.Device = nil
	if err := store.Save(a.dir, next); err != nil {
		return struct{}{}, err
	}
	a.state = next
	log.Print("signed out")
	return struct{}{}, nil
}

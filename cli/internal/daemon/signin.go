package daemon

// Keeping the sign-in alive: the access token, the refresh token and the
// credentials of the Device. All of it runs under account.turn, so login and
// logout never happen in between.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/hma"
	"github.com/lang315/proxy-farm/cli/internal/pool"
	"github.com/lang315/proxy-farm/cli/internal/redact"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

const (
	// More than discoverEvery: while a Port is on, the token never expires.
	renewBefore = 15 * time.Minute

	// The HMA app trusts the credentials for as long.
	credentialsFor = 7 * 24 * time.Hour

	// How long serve waits by itself after HMA refused to renew the sign-in, and
	// how long new credentials are above suspicion: a Server that refuses them
	// then refuses this Device.
	refusedPause = 6 * time.Hour
	// The same after an attempt that failed for another reason.
	failedPause = 10 * time.Minute
)

// signInError is HMA's refusal to renew the sign-in.
type signInError string

func (e signInError) Error() string { return string(e) }

func refusedSignIn(err error) error {
	return signInError(redact.String(fmt.Sprintf("HMA refused to renew the sign-in (%v); if the subscription has ended, renew it and run: pfarm login (pfarm itself tries again after %.0f hours)", err, refusedPause.Hours())))
}

func isSignInError(err error) bool {
	_, ok := errors.AsType[signInError](err)
	return ok
}

// recent compares wall time, which goes on while a laptop sleeps. A time in the
// future means that the clock was set back, and must still pass.
func recent(ms int64, d time.Duration) bool {
	return time.Since(time.UnixMilli(ms)).Abs() < d
}

// paused says whether serve must not renew the sign-in by itself for now. After
// the clock was set back RetryAt may be far away, which does not count.
func paused(d *store.Device) bool {
	left := time.Until(time.UnixMilli(d.RetryAt))
	return left > 0 && left <= refusedPause
}

// denied returns why HMA refuses the sign-in, while serve does not ask again. It
// needs mu.
func (a *account) denied() error {
	if d := a.state.Device; d != nil && d.Problem != "" && paused(d) {
		return signInError(d.Problem)
	}
	return nil
}

// tryNow ends the pause after a failure: the user has run a command.
func (a *account) tryNow() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state.Device != nil && a.state.Device.RetryAt != 0 {
		a.setProblem(a.state.Device.Problem, 0)
	}
}

// recheck asks HMA again if it refused the sign-in last time, and returns the
// error if it still does.
func (a *account) recheck(ctx context.Context) error {
	if state, _ := a.snapshot(); state.Device == nil || state.Device.Problem == "" {
		return nil // without waiting for a fetch on its way
	}
	a.turn.Lock()
	defer a.turn.Unlock()
	_, device, err := a.token(ctx, "")
	if err == nil && device.CredentialsAt == 0 {
		err = a.fetch(ctx) // the token is good, so that was refused
	}
	if isSignInError(err) {
		return err
	}
	return nil
}

// setProblem needs mu and a Device. It holds in memory even if it cannot be
// saved, so that a full disk does not lift the limit.
func (a *account) setProblem(problem string, retryAt int64) {
	device := *a.state.Device
	device.Problem, device.RetryAt = problem, retryAt
	a.state.Device = &device
	if err := store.Save(a.dir, a.state); err != nil {
		log.Printf("cannot save the state of the sign-in: %v", err)
	}
}

// postpone makes serve wait after a failure.
func (a *account) postpone(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if isSignInError(err) {
		a.setProblem(err.Error(), time.Now().Add(refusedPause).UnixMilli())
	} else {
		a.setProblem(a.state.Device.Problem, time.Now().Add(failedPause).UnixMilli())
	}
}

// adopt replaces the Device and the secrets, which are in two files. A crash in
// between leaves CredentialsAt 0, so that the next serve fetches new credentials
// rather than blame the Servers. It needs turn and mu.
func (a *account) adopt(secrets store.Secrets, device store.Device) error {
	if err := a.distrust(); err != nil {
		return err
	}
	if err := store.SaveSecrets(a.dir, secrets); err != nil {
		return err
	}
	next := a.state
	next.Device = &device
	if device.CredentialsAt != 0 {
		next.Pools = pool.Forgive(next.Pools)
	}
	if err := a.save(next); err != nil {
		// Put the old secrets back, so that they still match the old Device.
		if a.secrets == (store.Secrets{}) {
			return errors.Join(err, store.DeleteSecrets(a.dir))
		}
		return errors.Join(err, store.SaveSecrets(a.dir, a.secrets))
	}
	a.secrets = secrets
	if device.CredentialsAt != 0 {
		a.renewed()
	}
	return nil
}

// distrust notes that the password may no longer be the Device's. It needs mu.
func (a *account) distrust() error {
	if a.state.Device == nil || a.state.Device.CredentialsAt == 0 {
		return nil
	}
	device, next := *a.state.Device, a.state
	device.CredentialsAt = 0
	next.Device = &device
	return a.save(next)
}

// replacePassword gets a new Device password. If the answer gets lost, or serve
// dies, the old one may be gone all the same: then a refusal must lead to another
// fetch, not count against the Servers. It needs the turn.
func (a *account) replacePassword(ctx context.Context, tenant, udid, token string) (password, ca string, err error) {
	a.mu.Lock()
	err = a.distrust()
	a.mu.Unlock()
	if err != nil {
		return "", "", err
	}
	return a.hma.Credentials(ctx, tenant, udid, token)
}

// tokenGood says whether the access token can be used. One that looked expired
// on arrival means that this machine's clock is wrong: it is used for an hour, or
// until HMA rejects it, instead of getting another one each time. It needs mu.
func (a *account) tokenGood() bool {
	expires := hma.Expiry(a.accessToken)
	return a.accessToken != "" && (time.Until(expires) > renewBefore ||
		expires.Sub(a.tokenAt) <= renewBefore && time.Since(a.tokenAt).Abs() < time.Hour)
}

// session returns an access token and the tenant it belongs to. rejected is a
// token that HMA did not accept, or empty: whoever comes second with it gets the
// new one of whoever came first.
func (a *account) session(ctx context.Context, rejected string) (token, tenant string, err error) {
	a.turn.Lock()
	defer a.turn.Unlock()
	token, device, err := a.token(ctx, rejected)
	if err == nil && device.CredentialsAt == 0 && !paused(&device) {
		// Most likely HMA has just returned a different Device. The token is good
		// all the same.
		if err := a.fetch(ctx); err != nil {
			log.Printf("cannot fetch the credentials of the Device: %v", err)
		}
		token, device, err = a.token(ctx, rejected)
	}
	return token, device.Tenant, err
}

// token is session for a caller that has the turn.
func (a *account) token(ctx context.Context, rejected string) (string, store.Device, error) {
	a.mu.Lock()
	state, secrets, token, good := a.state, a.secrets, a.accessToken, a.tokenGood()
	a.mu.Unlock()
	if state.Device == nil || secrets.LicenseKey == "" {
		return "", store.Device{}, errNotSignedInHMA
	}
	device := *state.Device
	if good && token != rejected {
		return token, device, nil
	}
	s, err := a.renew(ctx, device, state.Fingerprint, secrets)
	if errors.Is(err, hma.ErrRejected) {
		err = refusedSignIn(err)
		a.postpone(err)
		a.mu.Lock()
		a.accessToken = "" // it may look good, but HMA has rejected it
		a.mu.Unlock()
	}
	if err != nil {
		return "", device, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	secrets = a.secrets
	secrets.RefreshToken = s.RefreshToken
	// Saved before the access token is used: a refresh token works only once.
	if s.DeviceUDID == device.UDID {
		if err := store.SaveSecrets(a.dir, secrets); err != nil {
			return "", device, err
		}
		a.secrets = secrets
		if device.Problem != "" || device.RetryAt != 0 {
			a.setProblem("", 0)
		}
	} else {
		log.Print("HMA returned a different Device for this License: the old one was removed from it")
		device = store.Device{Tenant: hma.TenantOf(s.DeviceUDID, device.Tenant), ContainerID: device.ContainerID, UDID: s.DeviceUDID, CA: device.CA}
		if err := a.adopt(secrets, device); err != nil {
			return "", device, err
		}
	}
	a.accessToken, a.tokenAt = s.AccessToken, time.Now().Round(0)
	return s.AccessToken, *a.state.Device, nil
}

// renew uses the refresh token, and associates the License again only if HMA
// refuses it: after an outage that would fail as well.
func (a *account) renew(ctx context.Context, device store.Device, fingerprint string, secrets store.Secrets) (hma.Session, error) {
	if secrets.RefreshToken != "" {
		s, err := a.hma.Renew(ctx, device.Tenant, device.UDID, secrets.RefreshToken)
		if !errors.Is(err, hma.ErrRejected) && !errors.Is(err, hma.ErrResponse) {
			return s, err
		}
		log.Printf("the refresh token no longer works, associating the License again: %v", err)
		a.mu.Lock()
		a.secrets.RefreshToken = ""
		a.mu.Unlock()
	}
	return a.hma.Associate(ctx, secrets.LicenseKey, fingerprint, device.Tenant, device.ContainerID)
}

// fetchCredentials gets a new Device password, which replaces that of every
// Port, unless needed says under mu that somebody else just did.
func (a *account) fetchCredentials(ctx context.Context, needed func() bool) error {
	a.turn.Lock()
	defer a.turn.Unlock()
	a.mu.Lock()
	still := needed()
	a.mu.Unlock()
	if !still {
		return nil
	}
	return a.fetch(ctx)
}

// fetch needs the turn. After a failure serve waits before the next one.
func (a *account) fetch(ctx context.Context) error {
	err := a.fetchOnce(ctx)
	if errors.Is(err, hma.ErrRejected) {
		err = refusedSignIn(err)
	}
	if err != nil && ctx.Err() == nil {
		a.postpone(err)
	}
	return err
}

func (a *account) fetchOnce(ctx context.Context) error {
	token, device, err := a.token(ctx, "")
	if err != nil {
		return err
	}
	password, ca, err := a.replacePassword(ctx, device.Tenant, device.UDID, token)
	if errors.Is(err, hma.ErrUnauthorized) {
		if token, device, err = a.token(ctx, token); err != nil {
			return err
		}
		password, ca, err = a.replacePassword(ctx, device.Tenant, device.UDID, token)
	}
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	secrets := a.secrets
	secrets.DevicePassword = password
	device.CA, device.CredentialsAt, device.Problem, device.RetryAt = ca, time.Now().UnixMilli(), "", 0
	if err := a.adopt(secrets, device); err != nil {
		return err
	}
	log.Print("fetched new credentials for the Device")
	return nil
}

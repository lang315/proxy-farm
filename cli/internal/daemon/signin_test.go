package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/hma"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

func jwt(expires time.Time, id string) string {
	claims := fmt.Sprintf(`{"exp":%d,"id":%q}`, expires.Unix(), id)
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
}

const (
	oldDevice = "U1.11111111-2222-3333-4444-555555555555.hma101.ABAB"
	newDevice = "U1.99999999-2222-3333-4444-555555555555.hma101.CDCD"
)

// backend answers renewals, associations and credentials.
type backend struct {
	*account
	mu     sync.Mutex
	calls  []string
	n      int            // of all calls so far
	status map[string]int // by call; 0 for a good answer, -1 for a cut connection
	device string
	life   time.Duration // of the access tokens
	hold   chan struct{} // an answer waits for it, if set
}

func newBackend(t *testing.T) *backend {
	t.Helper()
	b := &backend{status: map[string]int{}, device: oldDevice, life: 12 * time.Hour}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		_, call, _ := strings.Cut(r.URL.Path[1:], "/")
		call = call[strings.LastIndex(call, "/")+1:]
		b.mu.Lock()
		b.calls = append(b.calls, call)
		b.n++
		n, status, device, life, hold := b.n, b.status[call], b.device, b.life, b.hold
		b.mu.Unlock()
		if hold != nil {
			<-hold
		}
		switch {
		case status == -1:
			panic(http.ErrAbortHandler)
		case status != 0:
			w.WriteHeader(status)
		case call == "get-exact-application-licenses":
			io.WriteString(w, `[{"id":"c","walletKeys":["TEST00"]}]`)
		case call == "credentials" && !strings.Contains(r.URL.Path, device):
			w.WriteHeader(410) // that Device was removed
		case call == "credentials":
			fmt.Fprintf(w, `{"data":{"credentials":{"device_udid":%q,"device_password":"password-%d","openvpn_ca_certificate":"CA"}}}`, device, n)
		default:
			fmt.Fprintf(w, `{"device_udid":%q,"access_token":%q,"refresh_token":"refresh-%d"}`, device, jwt(time.Now().Add(life), fmt.Sprint(n)), n)
		}
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	state := store.State{Version: store.Version, Fingerprint: "f", Device: &store.Device{Tenant: "t", ContainerID: "c", UDID: oldDevice, CA: "CA", CredentialsAt: time.Now().UnixMilli()}}
	if err := errors.Join(store.Save(dir, state), store.SaveSecrets(dir, store.Secrets{LicenseKey: "TEST00", DevicePassword: "password-0", RefreshToken: "refresh-0"})); err != nil {
		t.Fatal(err)
	}
	b.account = b.reopen(t, dir, server.URL)
	return b
}

func (b *backend) reopen(t *testing.T, dir, url string) *account {
	t.Helper()
	state, err := store.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := openAccount(dir, state, url)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (b *backend) want(t *testing.T, what string, calls ...string) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if !slices.Equal(b.calls, calls) {
		t.Errorf("%s: calls = %v, want %v", what, b.calls, calls)
	}
	b.calls = nil
}

func (b *backend) token(t *testing.T, rejected string) string {
	t.Helper()
	token, _, err := b.session(t.Context(), rejected)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (b *backend) refreshToken(t *testing.T) string {
	t.Helper()
	s, err := store.LoadSecrets(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	return s.RefreshToken
}

func TestOneRenewalForAll(t *testing.T) {
	b := newBackend(t)
	all := func(rejected string) string {
		tokens := make([]string, 8)
		var wg sync.WaitGroup
		for i := range tokens {
			wg.Go(func() { tokens[i], _, _ = b.session(t.Context(), rejected) })
		}
		wg.Wait()
		for _, token := range tokens {
			if token != tokens[0] || token == "" || token == rejected {
				t.Errorf("tokens = %q", tokens)
			}
		}
		return tokens[0]
	}
	first := all("")
	b.want(t, "at first", "renew")
	all(first)
	b.want(t, "rejected", "renew")
	if got := b.refreshToken(t); got != "refresh-2" {
		t.Errorf("saved %q", got)
	}
}

func TestTokenLifetime(t *testing.T) {
	b := newBackend(t)
	b.life = renewBefore + time.Hour
	b.token(t, "")
	b.token(t, "")
	b.want(t, "a good token", "renew")
	b.accessToken = jwt(time.Now().Add(renewBefore-time.Minute), "") // time went by
	b.tokenAt = time.Now().Add(-11 * time.Hour)
	b.token(t, "")
	b.want(t, "shortly before it expires", "renew")

	// The clock of this machine is a day ahead, or the token would not look
	// expired when it arrives.
	b.life = -24 * time.Hour
	b.accessToken = ""
	token := b.token(t, "")
	b.token(t, "")
	b.want(t, "looks expired", "renew")
	b.token(t, token)
	b.want(t, "looks expired and is rejected", "renew")
	b.tokenAt = b.tokenAt.Add(-time.Hour)
	b.token(t, "")
	b.want(t, "an hour later", "renew")
}

func TestRenewalFailures(t *testing.T) {
	b := newBackend(t)
	fails := func(want error) {
		t.Helper()
		if _, _, err := b.session(t.Context(), ""); !errors.Is(err, want) {
			t.Errorf("err = %v, want %v", err, want)
		}
	}
	for _, status := range []int{503, 500, 429, 408, -1} {
		b.status["renew"] = status
		fails(hma.ErrNetwork)
		b.want(t, fmt.Sprintf("renewal: %d", status), "renew")
	}
	if d := b.state.Device; d.Problem != "" || d.RetryAt != 0 || b.refreshToken(t) != "refresh-0" {
		t.Errorf("an outage left %+v", d)
	}
	// The last one may have spent the token.
	for _, status := range []int{401, 403, 410, 400} {
		b.status["renew"], b.accessToken, b.secrets.RefreshToken = status, "", "spent"
		b.token(t, "")
		b.want(t, fmt.Sprintf("renewal: %d", status), "renew", "associate-license")
	}
	// Refused, then no answer: the next try does not repeat the refused one.
	b.status["associate-license"], b.accessToken = 503, ""
	fails(hma.ErrNetwork)
	fails(hma.ErrNetwork)
	b.want(t, "association: 503", "renew", "associate-license", "associate-license")
}

func TestSignInEnds(t *testing.T) {
	b := newBackend(t)
	b.status["renew"], b.status["associate-license"] = 410, 403
	_, _, err := b.session(t.Context(), "")
	if !isSignInError(err) || !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), "pfarm login") {
		t.Errorf("err = %v", err)
	}
	if b.denied() == nil || b.denied().Error() != err.Error() {
		t.Errorf("denied = %v", b.denied())
	}
	again := b.reopen(t, b.dir, "http://127.0.0.1:1")
	if again.denied() == nil {
		t.Error("a restart forgets it")
	}
	b.tryNow()
	if b.denied() != nil || b.state.Device.Problem == "" {
		t.Errorf("after a command: %+v", b.state.Device)
	}
	b.status["associate-license"] = 0
	b.token(t, "")
	if b.state.Device.Problem != "" {
		t.Error("the problem outlives it")
	}
	b.want(t, "all", "renew", "associate-license", "associate-license")
}

func TestDifferentDevice(t *testing.T) {
	b := newBackend(t)
	renewed := 0
	b.renewed = func() { renewed++ }
	b.status["renew"], b.status["credentials"], b.device = 410, 503, newDevice
	b.token(t, "") // good for discovery all the same
	b.want(t, "no credentials", "renew", "associate-license", "credentials")
	saved, err := store.Load(b.dir)
	if err != nil || saved.Device.UDID != newDevice || saved.Device.CredentialsAt != 0 || renewed != 0 {
		t.Errorf("saved %+v, %v; renewed %d", saved.Device, err, renewed)
	}
	b.token(t, "")
	b.want(t, "not at once")

	b.status["credentials"] = 0
	b.tryNow()
	b.token(t, "")
	b.want(t, "later", "credentials")
	saved, err = store.Load(b.dir)
	secrets, err2 := store.LoadSecrets(b.dir)
	if err != nil || err2 != nil || saved.Device.Tenant != "99999999-2222-3333-4444-555555555555" || saved.Device.ContainerID != "c" ||
		saved.Device.CredentialsAt == 0 || secrets.DevicePassword != "password-4" || secrets.LicenseKey != "TEST00" || renewed != 1 {
		t.Errorf("saved %+v, %v, %v; renewed %d", saved.Device, err, err2, renewed)
	}
}

func TestFetchCredentials(t *testing.T) {
	b := newBackend(t)
	always := func() bool { return true }
	b.accessToken, b.tokenAt = jwt(time.Now().Add(time.Hour), "revoked"), time.Now()
	b.status["credentials"] = 401
	if err := b.fetchCredentials(t.Context(), always); !isSignInError(err) {
		t.Errorf("err = %v", err)
	}
	b.want(t, "one renewal, one repeat", "credentials", "renew", "credentials")
	if !paused(b.state.Device) || b.denied() == nil {
		t.Errorf("device = %+v", b.state.Device)
	}
	b.status["credentials"] = 0
	if err := b.fetchCredentials(t.Context(), func() bool { return false }); err != nil {
		t.Error(err)
	}
	b.want(t, "somebody else did")
	if err := b.fetchCredentials(t.Context(), always); err != nil {
		t.Error(err)
	}
	b.want(t, "works", "credentials")
	if d := b.state.Device; paused(d) || d.Problem != "" || b.secrets.DevicePassword != "password-4" {
		t.Errorf("device = %+v, %q", d, b.secrets.DevicePassword)
	}

	// The secrets cannot be written: nothing changes, and serve does not repeat it.
	if err := os.Chmod(b.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(b.dir, 0o700)
	if os.Geteuid() == 0 {
		return // root can write all the same
	}
	if err := b.fetchCredentials(t.Context(), always); err == nil || b.secrets.DevicePassword != "password-4" || !paused(b.state.Device) {
		t.Errorf("err = %v, device = %+v", err, b.state.Device)
	}
}

// Whoever waited while the user signed out gets no token and writes no secrets.
func TestLogoutMeanwhile(t *testing.T) {
	b := newBackend(t)
	p := newPorts(t.Context(), b.account, nil, "", DefaultListen, 12, Options{})
	defer p.close()
	b.hold = make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() { b.session(t.Context(), "") })
	for begun := false; !begun; time.Sleep(time.Millisecond) {
		b.mu.Lock()
		begun = len(b.calls) == 1
		b.mu.Unlock()
	}
	wg.Go(func() {
		if _, _, err := p.signOut(""); err != nil {
			t.Error(err)
		}
	})
	time.Sleep(50 * time.Millisecond) // so that logout waits for the turn
	close(b.hold)
	wg.Wait()
	if _, _, err := b.session(t.Context(), ""); err != errNotSignedInHMA {
		t.Errorf("err = %v", err)
	}
	p.refetchOld(t.Context())
	b.want(t, "in all", "renew")
	if s, err := store.LoadSecrets(b.dir); err != nil || s != (store.Secrets{}) {
		t.Errorf("secrets = %+v, %v", s, err)
	}
}

// A service that does not answer holds up signing out of its own Provider only.
func TestLogoutBesideHangingProvider(t *testing.T) {
	sign := func(p *ports) {
		p.account.secrets.LicenseKey, p.account.secrets.NordLynxKey = "TEST00", testKey("a")
	}
	within := func(t *testing.T, what string, f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { defer close(done); f() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("%s waits", what)
		}
	}
	p := testPorts(t, onePort())
	defer p.close()
	sign(p)
	p.account.turn.Lock()
	within(t, "logout nordvpn", func() {
		if out, _, err := p.signOut(NordVPN); err != nil || out != (LogoutResult{NordVPN, true}) {
			t.Errorf("signOut = %+v, %v", out, err)
		}
	})
	p.account.turn.Unlock()
	if s, err := store.LoadSecrets(p.account.dir); err != nil || s.NordLynxKey != "" || s.LicenseKey == "" {
		t.Errorf("secrets = %+v, %v", s, err)
	}

	sign(p)
	p.account.nordTurn.Lock()
	within(t, "logout hma", func() {
		if out, _, err := p.signOut(HMA); err != nil || out != (LogoutResult{HMA, true}) {
			t.Errorf("signOut = %+v, %v", out, err)
		}
	})
	p.account.nordTurn.Unlock()

	// Without a name it is settled before the wait. Who signs in to the other one
	// meanwhile has made that ambiguous, or wrong.
	for _, licenseKey := range []string{"TEST00", ""} {
		p := testPorts(t, onePort())
		defer p.close()
		p.account.secrets.LicenseKey = licenseKey
		p.account.turn.Lock()
		ended := make(chan error, 1)
		go func() {
			_, _, err := p.signOut("")
			ended <- err
		}()
		time.Sleep(50 * time.Millisecond) // so that it waits for the turn
		p.set(func() { p.account.secrets.NordLynxKey = testKey("a") })
		p.account.turn.Unlock()
		if err := <-ended; err == nil || !strings.Contains(err.Error(), "name one") {
			t.Errorf("signOut = %v", err)
		}
		if state, s := p.account.snapshot(); s.LicenseKey != licenseKey || s.NordLynxKey == "" || state.Device == nil {
			t.Errorf("secrets = %+v, Device %v", s, state.Device)
		}
	}
}

// Who is not signed in is told so, but what a crash in the middle of a logout has
// left is cleared all the same.
func TestLogoutWithoutSignIn(t *testing.T) {
	nord := store.Port{Number: 2, Location: nordLocation, LocationKey: nordLocation, Server: "192.0.2.1"}
	state := onePort()
	state.Ports = append(state.Ports, nord)
	state.Ports[0].On = false
	p := testPorts(t, state)
	defer p.close()
	p.account.secrets = store.Secrets{LicenseKey: "TEST00"}
	device := p.account.state.Device
	if out, _, err := p.signOut(NordVPN); err == nil || err.Error() != "not signed in to NordVPN" {
		t.Errorf("logout nordvpn = %+v, %v", out, err)
	}
	p.account.secrets = store.Secrets{NordLynxKey: testKey("a")}
	p.account.state.Device = nil
	if out, _, err := p.signOut(HMA); err == nil || err.Error() != "not signed in to HMA" {
		t.Errorf("logout hma = %+v, %v", out, err)
	}
	if p.account.secrets.NordLynxKey == "" {
		t.Error("the other sign-in is gone")
	}
	// Half done: the secrets are gone.
	p.account.state.Device = device
	if out, _, err := p.signOut(HMA); err != nil || p.account.state.Device != nil {
		t.Errorf("logout hma = %+v, %v; %+v", out, err, p.account.state.Device)
	}
	on := func(i int) {
		p.account.state.Ports = slices.Clone(p.account.state.Ports)
		p.account.state.Ports[i].On = true
	}
	on(0)
	if out, _, err := p.signOut(HMA); err != nil || p.account.state.Ports[0].On {
		t.Errorf("logout hma = %+v, %v; %+v", out, err, p.account.state.Ports)
	}
	p.account.secrets = store.Secrets{}
	on(1)
	if out, _, err := p.signOut(NordVPN); err != nil || p.account.state.Ports[1].On {
		t.Errorf("logout nordvpn = %+v, %v; %+v", out, err, p.account.state.Ports)
	}
	if _, _, err := p.signOut(NordVPN); err == nil {
		t.Error("logout nordvpn once more")
	}
	// As ever without a name, and for the Ports of both.
	on(0)
	on(1)
	if out, _, err := p.signOut(""); err != nil || out != (LogoutResult{Provider: HMA}) || p.account.state.Ports[0].On || p.account.state.Ports[1].On {
		t.Errorf("logout = %+v, %v; %+v", out, err, p.account.state.Ports)
	}
	if _, _, err := p.signOut(""); err != nil {
		t.Errorf("logout of nothing = %v", err)
	}
}

// HMA has replaced the password, but the answer got lost.
func TestLostCredentials(t *testing.T) {
	for name, call := range map[string]func(b *backend) error{
		"login": func(b *backend) error { _, err := b.login(t.Context(), LoginRequest{Key: "TEST00"}); return err },
		"fetch": func(b *backend) error { return b.fetchCredentials(t.Context(), func() bool { return true }) },
	} {
		b := newBackend(t)
		b.token(t, "")
		b.state.Device.CredentialsAt = time.Now().UnixMilli()
		before := b.secrets
		b.status["credentials"] = -1
		if err := call(b); !errors.Is(err, hma.ErrNetwork) {
			t.Errorf("%s: err = %v", name, err)
		}
		saved, err := store.Load(b.dir)
		if err != nil || saved.Device == nil || saved.Device.CredentialsAt != 0 || b.state.Device.CredentialsAt != 0 || saved.Device.UDID != oldDevice || b.secrets != before {
			t.Errorf("%s: saved %+v, %v", name, saved.Device, err)
		}
		b.want(t, name, map[string][]string{
			"login": {"renew", "get-exact-application-licenses", "associate-license", "credentials"},
			"fetch": {"renew", "credentials"},
		}[name]...)
		b.status["credentials"] = 0
		b.tryNow()
		b.token(t, "")
		b.want(t, name+": later", "credentials")
		if b.state.Device.CredentialsAt == 0 || b.secrets.DevicePassword == before.DevicePassword {
			t.Errorf("%s: device = %+v", name, b.state.Device)
		}
	}

	// A wrong key does not get that far.
	b := newBackend(t)
	at := b.state.Device.CredentialsAt
	if _, err := b.login(t.Context(), LoginRequest{Key: "WRONG0"}); !errors.Is(err, hma.ErrNoLicense) || at == 0 || b.state.Device.CredentialsAt != at {
		t.Errorf("err = %v, device = %+v", err, b.state.Device)
	}
}

// HMA answers 410 for a removed Device although the access token looks good.
func TestRemovedDevice(t *testing.T) {
	b := newBackend(t)
	p := newPorts(t.Context(), b.account, nil, "", DefaultListen, 12, Options{})
	defer p.close()
	b.token(t, "")
	b.status["renew"], b.device = 410, newDevice
	if err := b.fetchCredentials(t.Context(), func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	b.want(t, "credentials", "renew", "credentials", "renew", "associate-license", "credentials")
	if d := b.state.Device; d.UDID != newDevice || d.CredentialsAt == 0 || d.Problem != "" {
		t.Errorf("device = %+v", d)
	}
	b.status["renew"], b.status["discover"] = 0, 410
	p.discover(t.Context(), []string{"L"})
	b.want(t, "discovery", "discover", "renew", "discover")
}

// A command repeats what HMA has refused, whether or not the token looks good,
// and an online Port does not lose its connection to it.
func TestRecheck(t *testing.T) {
	b := newBackend(t)
	next := b.state
	next.Ports = []store.Port{{Number: 31001, Location: "loc", LocationKey: "L", Server: "s1", On: true}}
	next.Pools = map[string][]store.Server{"L": {{IP: "s1", SeenAt: time.Now().UnixMilli()}, {IP: "s2", SeenAt: time.Now().UnixMilli()}}}
	if err := b.save(next); err != nil {
		t.Fatal(err)
	}
	p := newPorts(t.Context(), b.account, nil, "", DefaultListen, 12, Options{})
	defer p.close()
	l := p.begin(31001, func(ctx context.Context, l *live) error {
		p.set(func() { l.online("s1") })
		<-ctx.Done()
		return ctx.Err()
	})
	<-l.settled
	all := Selection{All: true}
	commands := func(what string, calls ...string) {
		t.Helper()
		if _, err := p.rotate(t.Context(), RotateRequest{Number: 31001}); !isSignInError(errors.Unwrap(err)) {
			t.Errorf("%s: rotate: %v", what, err)
		}
		b.want(t, what+": rotate", calls...)
		if out, err := p.start(t.Context(), all); err != nil || len(out) != 1 || out[0].Problem != "" {
			t.Errorf("%s: start = %+v, %v", what, out, err)
		}
		b.want(t, what+": start", calls...)
		if l.ctx.Err() != nil || b.denied() == nil {
			t.Errorf("%s: the connection ended (%v) or the problem is gone (%v)", what, l.ctx.Err(), b.denied())
		}
	}

	works := func(what, call string) {
		t.Helper()
		b.status[call] = 0
		if _, err := p.start(t.Context(), all); err != nil || b.state.Device.Problem != "" || b.state.Device.CredentialsAt == 0 {
			t.Errorf("%s: err = %v, device = %+v", what, err, b.state.Device)
		}
		b.want(t, what+": works again", call)
	}

	// The access token is rejected before its time, and there is no new one.
	b.token(t, "")
	b.state.Device.CredentialsAt = time.Now().UnixMilli()
	b.status["renew"], b.status["associate-license"] = 403, 403
	if _, _, err := b.session(t.Context(), b.accessToken); !isSignInError(err) {
		t.Fatal(err)
	}
	b.want(t, "rejected", "renew", "renew", "associate-license")
	commands("token", "associate-license")
	works("token", "associate-license")

	b.status["credentials"] = 400
	if err := b.fetchCredentials(t.Context(), func() bool { return true }); !isSignInError(err) {
		t.Fatal(err)
	}
	b.want(t, "refused", "credentials")
	commands("credentials", "credentials")
	works("credentials", "credentials")

	if _, err := p.start(t.Context(), all); err != nil {
		t.Error(err)
	}
	b.want(t, "no problem")
}

// A crash in the middle of logout, or somebody has deleted secrets.json.
func TestSecretsMissing(t *testing.T) {
	p := testPorts(t, onePort())
	defer p.close()
	p.account.secrets = store.Secrets{}
	if err := p.ready(); err != errNotSignedIn {
		t.Errorf("ready = %v", err)
	}
	if _, _, err := p.credentials(&live{}); err != errNotSignedInHMA {
		t.Errorf("credentials: %v", err)
	}
	if out, err := p.export(t.Context(), ExportRequest{}); err != errNotSignedIn {
		t.Errorf("export = %+v, %v", out, err)
	}
	p.recover()
	if row := p.only(t); row.State != stateFailed || row.LastError != errNotSignedInHMA.Error() {
		t.Errorf("row = %+v", row)
	}
}

// The client goes away while the credentials are fetched.
func TestAddInterrupted(t *testing.T) {
	b := newBackend(t)
	data, err := json.Marshal(locationCache{time.Now().UnixMilli(), []hma.Location{{Name: "loc", Key: "L"}}})
	if err == nil {
		err = os.WriteFile(filepath.Join(b.dir, "locations.json"), data, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	b.state.Pools = map[string][]store.Server{"L": {{IP: "s1", SeenAt: time.Now().UnixMilli()}}}
	b.state.Device.CredentialsAt = time.Now().Add(-8 * 24 * time.Hour).UnixMilli()
	p := newPorts(t.Context(), b.account, &locations{account: b.account}, "", DefaultListen, 12, Options{})
	defer p.close()
	ctx, cancel := context.WithCancel(t.Context())
	p.fetch = func(context.Context, func() bool) error { cancel(); return nil }
	if out, err := p.add(ctx, AddRequest{"loc", 1}); ctx.Err() == nil || !errors.Is(err, context.Canceled) || len(b.state.Ports) != 0 {
		t.Errorf("add = %+v, %v; Ports %+v", out, err, b.state.Ports)
	}
}

// HMA's sign-in and NordVPN's are in one file: whatever writes one keeps the
// other.
func TestSecretsOfBothProviders(t *testing.T) {
	b := newBackend(t)
	nordKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	before := b.secrets
	if _, err := b.loginNordVPN(t.Context(), LoginRequest{Key: nordKey}); err != nil {
		t.Fatal(err)
	}
	kept := func(what string) {
		t.Helper()
		s, err := store.LoadSecrets(b.dir)
		if err != nil || s != b.secrets || s.NordLynxKey != nordKey || s.LicenseKey != "TEST00" || s.ProxyPassword == "" {
			t.Errorf("%s: secrets = %+v, %v", what, s, err)
		}
	}
	kept("login to NordVPN")
	if b.secrets.DevicePassword != before.DevicePassword || b.secrets.RefreshToken != before.RefreshToken {
		t.Errorf("secrets = %+v", b.secrets)
	}
	b.token(t, "")
	kept("renewal")
	if err := b.fetchCredentials(t.Context(), func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	kept("new credentials")
	b.status["renew"], b.device = 410, newDevice
	b.token(t, b.accessToken)
	if b.state.Device.UDID != newDevice {
		t.Fatalf("device = %+v", b.state.Device)
	}
	kept("another Device")
	if _, err := b.login(t.Context(), LoginRequest{Key: "TEST00"}); err != nil {
		t.Fatal(err)
	}
	kept("login to HMA")
}

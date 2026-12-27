package daemon

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
	for _, status := range []int{503, 500, -1} {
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
		if _, err := p.signOut(); err != nil {
			t.Error(err)
		}
	})
	time.Sleep(50 * time.Millisecond) // so that logout waits for the turn
	close(b.hold)
	wg.Wait()
	if _, _, err := b.session(t.Context(), ""); err != errNotSignedIn {
		t.Errorf("err = %v", err)
	}
	p.refetchOld(t.Context())
	b.want(t, "in all", "renew")
	if s, err := store.LoadSecrets(b.dir); err != nil || s != (store.Secrets{}) {
		t.Errorf("secrets = %+v, %v", s, err)
	}
}

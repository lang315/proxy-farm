package main_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func (f *farm) restart(t *testing.T) {
	t.Helper()
	f.serve.stop(t, os.Interrupt)
	f.start(t)
}

// age restarts serve with credentials that are so old.
func (f *farm) age(t *testing.T, d time.Duration) {
	t.Helper()
	f.serve.stop(t, os.Interrupt)
	path := filepath.Join(f.dir, "state.json")
	state := readJSON(t, path)
	state["device"].(map[string]any)["credentialsAt"] = time.Now().Add(-d).UnixMilli()
	data, err := json.Marshal(state)
	if err == nil {
		err = os.WriteFile(path, data, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.start(t)
}

func (f *farm) device(t *testing.T) map[string]any {
	t.Helper()
	device, _ := readJSON(t, filepath.Join(f.dir, "state.json"))["device"].(map[string]any)
	return device
}

// wantCalls compares the calls since the last look, by path.
func (f *farm) wantCalls(t *testing.T, what string, want ...string) []hmaCall {
	t.Helper()
	calls := f.hma.take()
	var got []string
	for _, c := range calls {
		got = append(got, c.path)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%s: calls = %v, want %v", what, got, want)
	}
	return calls
}

// spend makes HMA refuse the refresh token that pfarm has.
func (f *fakeHMA) spend() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refresh = "another one"
}

func TestSignInRenewal(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	ok(t, f, "locations")
	f.hma.take()
	secret := func(name string) any { return readJSON(t, filepath.Join(f.dir, "secrets.json"))[name] }

	// No access token in memory. The new refresh token is on disk before the new
	// access token is used.
	f.restart(t)
	savedFirst := make(chan any, 1)
	f.hma.setFail(discoverPath, func(w http.ResponseWriter, r *http.Request) {
		savedFirst <- secret("refreshToken")
		w.WriteHeader(503)
	})
	wantFailure(t, pfarm(t, f.dir, "add", ny), "network problem")
	renew := f.wantCalls(t, "after a restart", renewPath, discoverPath)[0]
	if got := <-savedFirst; got != "refresh-renewed-1" {
		t.Errorf("refresh token at discovery: %v", got)
	}
	if renew.method != "POST" || renew.body != `{"grant_type":"refresh_token","refresh_token":"`+refreshToken+`"}` {
		t.Errorf("renewal = %+v", renew)
	}
	// Basic nsv:<udid>
	wantHeaders(t, renew, seHeaders(tenant, map[string]string{"Authorization": "Basic bnN2OlUxLjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NS5obWExMDEuQUJBQkFCQUJBQkFCQUJBQkFCQUJBQkFCQUJBQkFCQUJBQkFCQUJBQkFCQUJBQkFCQUJBQkFCQUJBQkFCQUJBQg=="}))
	f.hma.setFail("", nil)
	ok(t, f, "add", ny)
	f.wantCalls(t, "the token is kept", discoverPath)

	// An outage is no reason to associate again. The answer that got lost has
	// spent the token, so the next try has to.
	f.restart(t)
	f.hma.setFail(renewPath, func(http.ResponseWriter, *http.Request) { f.hma.spend(); panic(http.ErrAbortHandler) })
	wantFailure(t, pfarm(t, f.dir, "add", ny), "network problem")
	f.wantCalls(t, "no answer", renewPath)
	f.hma.setFail("", nil)
	ok(t, f, "add", ny)
	f.wantCalls(t, "a spent token", renewPath, associatePath, discoverPath)

	// The access token is rejected, once and then for good.
	rejected := 0
	f.hma.setFail(discoverPath, func(w http.ResponseWriter, r *http.Request) {
		if rejected++; rejected != 2 {
			w.WriteHeader(401)
			return
		}
		f.hma.mux.ServeHTTP(w, r)
	})
	ok(t, f, "add", ny)
	f.wantCalls(t, "rejected once", discoverPath, renewPath, discoverPath)
	wantFailure(t, pfarm(t, f.dir, "add", ny), "HTTP 401 during server discovery")
	f.wantCalls(t, "rejected for good", discoverPath, renewPath, discoverPath)
	f.hma.setFail("", nil)

	// The Device was removed from the License: HMA returns another one.
	other := strings.Replace(udid, "ABAB", "CDCD", 1)
	f.restart(t)
	f.hma.spend()
	f.hma.setSession(other, accessToken, "refresh-other")
	ok(t, f, "add", ny)
	passage := passagePath + other + "/credentials"
	f.wantCalls(t, "another Device", renewPath, associatePath, passage, discoverPath)
	if d := f.device(t); d["udid"] != other || secret("refreshToken") != "refresh-other" {
		t.Errorf("device = %v, refresh token %v", d, secret("refreshToken"))
	}
	f.until(t, "all online", func(rows []row) bool { return states(rows) == "online online online online" })
	for _, s := range []string{other, "refresh-other", "refresh-renewed", accessToken} {
		if strings.Contains(f.serve.stderr.String(), s) {
			t.Errorf("serve log contains %q", s)
		}
	}
}

func TestStaleCredentials(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	f := newFarm(t)
	ok(t, f, "add", ny)
	number := strconv.Itoa(f.first)
	passage := passagePath + udid + "/credentials"

	// The Server refuses the old password, and gets the new one.
	f.script(t, "203.0.113.1", "ok", "refused", "ok") // the first was for the add
	f.hma.take()
	f.age(t, 8*day)
	online := func(rows []row) bool { return rows[0].State == "online" && rows[0].ExitIP == "203.0.113.1" }
	f.until(t, "online on the same Server", online)
	f.wantCalls(t, "refused", renewPath, passage)
	if strings.Contains(string(mustRead(t, filepath.Join(f.dir, "state.json"))), "refusedAt") {
		t.Error("the Server is marked as refused")
	}

	// With every Port off, a start gets new credentials first.
	ok(t, f, "stop", number)
	f.age(t, 8*day)
	ok(t, f, "start", number)
	f.wantCalls(t, "7 days old", renewPath, passage)

	// The subscription ends.
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	f.hma.mu.Lock()
	f.hma.fail[renewPath], f.hma.fail[associatePath] = status(410), status(403)
	f.hma.mu.Unlock()
	f.script(t, "203.0.113.1", "refused")
	f.age(t, day)
	refused := func(rows []row) bool {
		return rows[0].State == "failed" && strings.Contains(rows[0].LastError, "HMA refused to renew the sign-in") && strings.Contains(rows[0].LastError, "subscription")
	}
	f.until(t, "refused", refused)
	f.wantCalls(t, "it has ended", renewPath, associatePath)
	runs := len(f.runs(t))
	time.Sleep(2 * time.Second) // more than the first back-off
	f.wantCalls(t, "no repetition")
	if n := len(f.runs(t)); n != runs {
		t.Errorf("%d more attempts", n-runs)
	}
	f.restart(t)
	f.until(t, "refused after a restart", refused)
	f.wantCalls(t, "a restart changes nothing")

	// A command tries at once, first in vain.
	wantFailure(t, pfarm(t, f.dir, "start", number), "HMA refused to renew the sign-in")
	f.wantCalls(t, "a command", renewPath, associatePath)
	f.hma.setFail("", nil)
	f.script(t, "203.0.113.1", "ok")
	ok(t, f, "start", number)
	f.until(t, "online again", online)
	if r := login(t, f.dir, licenseKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	if rows := f.ls(t); rows[0].LastError != "" || f.device(t)["problem"] != nil {
		t.Errorf("row = %+v, device = %v", rows[0], f.device(t))
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The running connection outlives the password; the one of a rotation does not.
func TestRotateWithStalePassword(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	f := newFarm(t)
	ok(t, f, "add", ny)
	number := strconv.Itoa(f.first)
	passage := passagePath + udid + "/credentials"
	f.age(t, 8*day)
	f.until(t, "online", func(rows []row) bool { return rows[0].State == "online" })
	f.hma.take()
	f.script(t, "203.0.113.2", "refused", "ok")
	if got := ok(t, f, "rotate", number); !strings.Contains(got, "Exit IP 203.0.113.2 (was 203.0.113.1)") {
		t.Errorf("rotate = %q", got)
	}
	f.wantCalls(t, "rotation", renewPath, passage)

	// A rotation while the new password is on its way.
	f.script(t, "203.0.113.2", "ok", "ok", "refused")
	f.script(t, "203.0.113.3", "refused", "ok")
	arrived, answer := make(chan bool, 9), make(chan bool)
	f.hma.setFail(passagePath, func(w http.ResponseWriter, r *http.Request) {
		arrived <- true
		<-answer
		f.hma.mux.ServeHTTP(w, r)
	})
	f.age(t, 8*day)
	<-arrived
	done := make(chan result, 1)
	runs := len(f.runs(t))
	go func() { done <- finish(t, command(f.dir, "rotate", number)) }()
	for deadline := time.Now().Add(patience); len(f.runs(t)) == runs && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	close(answer)
	if r := <-done; r.code != 0 || !strings.Contains(r.stdout, "Exit IP 203.0.113.3") {
		t.Errorf("rotate = %+v", r)
	}
	f.wantCalls(t, "one fetch for both", renewPath, passage)
	if strings.Contains(string(mustRead(t, filepath.Join(f.dir, "state.json"))), "refusedAt") {
		t.Error("a Server is marked as refused")
	}

	// The subscription has ended: do not give up the connection there is.
	f.restart(t)
	f.until(t, "online", func(rows []row) bool { return rows[0].State == "online" })
	refuse := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }
	f.hma.mu.Lock()
	f.hma.fail = map[string]http.HandlerFunc{renewPath: refuse, associatePath: refuse}
	f.hma.mu.Unlock()
	wantFailure(t, pfarm(t, f.dir, "add", ny), "HMA refused to renew the sign-in")
	runs = len(f.runs(t))
	wantFailure(t, pfarm(t, f.dir, "rotate", number), "is left as it is: HMA refused to renew the sign-in")
	if rows := f.ls(t); len(f.runs(t)) != runs || rows[0].State != "online" || !strings.Contains(rows[0].LastError, "HMA refused") {
		t.Errorf("rows = %+v", rows)
	}
}

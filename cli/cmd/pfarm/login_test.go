package main_test

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func login(t *testing.T, dir, key string) result {
	t.Helper()
	cmd := command(dir, "login")
	cmd.Stdin = strings.NewReader(key + "\n")
	return finish(t, cmd)
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func fingerprintOf(t *testing.T, dir string) string {
	t.Helper()
	fp, _ := readJSON(t, filepath.Join(dir, "state.json"))["fingerprint"].(string)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(fp) {
		t.Fatalf("fingerprint = %q", fp)
	}
	return fp
}

// wantHeaders compares the whole header set, less what the Go transport adds.
func wantHeaders(t *testing.T, c hmaCall, want map[string]string) {
	t.Helper()
	got := c.header.Clone()
	got.Del("Accept-Encoding")
	got.Del("Content-Length")
	for name, value := range want {
		if got.Get(name) != value {
			t.Errorf("%s %s: header %s = %q, want %q", c.method, c.path, name, got.Get(name), value)
		}
		got.Del(name)
	}
	if len(got) != 0 {
		t.Errorf("%s %s: unexpected headers %v", c.method, c.path, got)
	}
}

func seHeaders(tenantID string, extra map[string]string) map[string]string {
	h := map[string]string{
		"Accept":            "application/json",
		"Cache-Control":     "no-cache",
		"Content-Type":      "application/json; charset=utf-8",
		"SE-Client-API-Key": "DECE424681E71043331A3DB13CB0905E03EB605478F1584055ED0EECE80A3E01",
		"SE-Client-Name":    "GVPN",
		"SE-Client-Type":    "hma101",
		"SE-Client-Version": "26.9.12397",
		"User-Agent":        "GVPN",
		"X-NLok-Tenant-ID":  tenantID,
	}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

func TestLoginRequests(t *testing.T) {
	t.Parallel()
	dir, hma := stateDir(t), newFakeHMA(t)
	startServe(t, hma.serve(dir))
	if r := login(t, dir, "  "+licenseKey+" "); r.code != 0 || !strings.Contains(r.stdout, "Signed in") {
		t.Fatalf("login = %+v", r)
	}
	fp := fingerprintOf(t, dir)
	calls := hma.take()
	if len(calls) != 3 {
		t.Fatalf("calls = %+v", calls)
	}

	license, associate, passage := calls[0], calls[1], calls[2]
	if license.method != "POST" || license.path != licensePath || license.body != `{"walletKeys":["`+licenseKey+`"]}` {
		t.Errorf("license call = %+v", license)
	}
	wantHeaders(t, license, map[string]string{
		"User-Agent":                      "Avast Antivirus",
		"Vaar-Version":                    "0",
		"Vaar-Header-App-Build-Version":   "12397",
		"Vaar-Header-App-Id":              "00000000-0000-0000-0000-000000000000",
		"Vaar-Header-App-IPM-Product":     "78",
		"Vaar-Header-App-Product-Brand":   "PRIVAX",
		"Vaar-Header-App-Product-Edition": "HMA_VPN_CONSUMER",
		"Vaar-Header-App-Product-Mode":    "PAID",
		"Vaar-Header-Device-Id":           fp,
		"Vaar-Header-Device-Platform":     "WIN",
	})

	wantBody := `{"container_id":"cba31cd93f1c4e75","device_fingerprint":"` + fp + `","wallet_key":"` + licenseKey + `"}`
	if associate.method != "POST" || associate.path != associatePath || associate.body != wantBody {
		t.Errorf("associate call = %+v", associate)
	}
	wantHeaders(t, associate, seHeaders(hmaTenant, map[string]string{
		"SE-Client-Locale":            "en-US",
		"SE-Operating-System-Type":    "Windows 10 Pro",
		"SE-Operating-System-Version": "10.0.19045",
		"SE-Platform-ID":              "win-x86-64",
		"SE-SDK-Version":              "win-26.9.12397",
	}))

	if passage.method != "PUT" || passage.path != passagePath+udid+"/credentials" || passage.body != "null" {
		t.Errorf("passage call = %+v", passage)
	}
	// From here the tenant is the one the Device was bound under.
	wantHeaders(t, passage, seHeaders(tenant, map[string]string{"Authorization": "Bearer " + accessToken}))
}

func TestLoginStorageAndLogout(t *testing.T) {
	t.Parallel()
	dir, hma := stateDir(t), newFakeHMA(t)
	serve := startServe(t, hma.serve(dir))
	first := login(t, dir, licenseKey)
	if first.code != 0 {
		t.Fatalf("login = %+v", first)
	}
	fp := fingerprintOf(t, dir)

	secretsFile := filepath.Join(dir, "secrets.json")
	if info, err := os.Stat(secretsFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets file: %v, %v", info, err)
	}
	secrets := readJSON(t, secretsFile)
	for k, want := range map[string]string{"licenseKey": licenseKey, "devicePassword": devicePassword, "refreshToken": refreshToken} {
		if secrets[k] != want {
			t.Errorf("secrets %s = %v", k, secrets[k])
		}
	}
	device, _ := readJSON(t, filepath.Join(dir, "state.json"))["device"].(map[string]any)
	for k, want := range map[string]string{"tenant": tenant, "containerId": licenseID, "udid": udid, "ca": caPEM} {
		if device[k] != want {
			t.Errorf("device %s = %v", k, device[k])
		}
	}
	if at, _ := device["credentialsAt"].(float64); at < 1e12 {
		t.Errorf("credentialsAt = %v", device["credentialsAt"])
	}
	noSecrets := func(skip string) {
		t.Helper()
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() || d.Name() == skip {
				return err
			}
			data, err := os.ReadFile(path)
			for _, s := range []string{licenseKey, devicePassword, refreshToken, accessToken} {
				if strings.Contains(string(data), s) {
					t.Errorf("%s contains %q", path, s)
				}
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	noSecrets("secrets.json")

	// The same key again, under the same fingerprint: HMA returns the same Device.
	hma.take()
	if r := login(t, dir, licenseKey); r.code != 0 {
		t.Fatalf("second login = %+v", r)
	}
	if calls := hma.take(); len(calls) != 3 || calls[0].header.Get("Vaar-Header-Device-Id") != fp || calls[1].header.Get("X-NLok-Tenant-ID") != tenant {
		t.Errorf("second login calls = %+v", calls)
	}

	// A crashed write leaves a temporary copy of the secrets behind.
	stray := filepath.Join(dir, "secrets.json.123.tmp")
	if err := os.WriteFile(stray, []byte(licenseKey), 0o600); err != nil {
		t.Fatal(err)
	}
	out := pfarm(t, dir, "logout")
	if out.code != 0 || !strings.Contains(out.stdout, "Device slot at HMA is not released") {
		t.Errorf("logout = %+v", out)
	}
	for _, f := range []string{secretsFile, stray} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", f, err)
		}
	}
	noSecrets("")
	if got := fingerprintOf(t, dir); got != fp {
		t.Errorf("logout changed the fingerprint")
	}
	if _, ok := readJSON(t, filepath.Join(dir, "state.json"))["device"]; ok {
		t.Error("logout kept the Device")
	}
	if len(hma.take()) != 0 {
		t.Error("logout contacted HMA")
	}

	// After logout and a restart the fingerprint is still the same.
	serve.stop(t, os.Interrupt)
	startServe(t, hma.serve(dir))
	if r := login(t, dir, licenseKey); r.code != 0 {
		t.Fatalf("login after logout = %+v", r)
	}
	if calls := hma.take(); len(calls) != 3 || calls[0].header.Get("Vaar-Header-Device-Id") != fp {
		t.Errorf("calls after logout = %+v", calls)
	}
	for _, s := range []string{licenseKey, devicePassword, refreshToken, accessToken, udid} {
		if strings.Contains(serve.stderr.String(), s) {
			t.Errorf("serve log contains %q", s)
		}
	}
}

func TestLoginFailures(t *testing.T) {
	t.Parallel()
	dir, hma := stateDir(t), newFakeHMA(t)
	startServe(t, hma.serve(dir))
	if r := login(t, dir, licenseKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	snapshot := func() string {
		a, err := os.ReadFile(filepath.Join(dir, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, "secrets.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(a) + string(b)
	}
	credentialsAt := regexp.MustCompile(`"credentialsAt":\d+`)
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	hangUp := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	for name, c := range map[string]struct {
		key, path string
		h         http.HandlerFunc
		want      string
		calls     int
	}{
		"unknown key":         {key: "WRONG-KEY-0000", want: "no such license", calls: 1},
		"license forbidden":   {path: licensePath, h: status(403), want: "rejected by HMA", calls: 1},
		"association refused": {path: associatePath, h: status(401), want: "rejected by HMA", calls: 2},
		"credentials refused": {path: passagePath, h: status(410), want: "rejected by HMA", calls: 3},
		"server error":        {path: associatePath, h: status(503), want: "network problem", calls: 2},
		"connection cut":      {path: passagePath, h: hangUp, want: "network problem", calls: 3},
		"redirect not followed": {path: associatePath, h: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, want: "rejected by HMA", calls: 2},
		"not JSON": {path: licensePath, h: status(200), want: "unexpected answer", calls: 1},
	} {
		// Sequential: they share the fake's failure.
		key := c.key
		if key == "" {
			key = licenseKey
		}
		want := snapshot()
		if c.path == passagePath {
			// HMA may have replaced the password; the rest of the sign-in stays.
			want = credentialsAt.ReplaceAllString(want, `"credentialsAt":0`)
		}
		hma.setFail(c.path, c.h)
		hma.take()
		r := login(t, dir, key)
		if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%s: %+v, want %q", name, r, c.want)
		}
		if got := len(hma.take()); got != c.calls {
			t.Errorf("%s: %d calls, want %d (no retry)", name, got, c.calls)
		}
		if snapshot() != want {
			t.Errorf("%s: the existing sign-in changed", name)
		}
	}
}

// The fingerprint must be on disk before HMA first sees it, or an interrupted
// login would use up another Device slot.
func TestFingerprintSavedBeforeFirstCall(t *testing.T) {
	t.Parallel()
	dir, hma := stateDir(t), newFakeHMA(t)
	saved := make(chan string, 1)
	hma.setFail(licensePath, func(w http.ResponseWriter, r *http.Request) {
		data, _ := os.ReadFile(filepath.Join(dir, "state.json"))
		sent := r.Header.Get("Vaar-Header-Device-Id")
		if sent == "" || !strings.Contains(string(data), sent) {
			sent = ""
		}
		saved <- sent
		panic(http.ErrAbortHandler)
	})
	startServe(t, hma.serve(dir))
	wantFailure(t, login(t, dir, licenseKey), "network problem")
	select {
	case sent := <-saved:
		if sent == "" {
			t.Error("fingerprint was not saved before the first call")
		}
	default:
		t.Error("HMA was never called")
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.json")); !os.IsNotExist(err) {
		t.Errorf("a failed login wrote secrets: %v", err)
	}
}

func TestRedaction(t *testing.T) {
	t.Parallel()
	dir, hma := stateDir(t), newFakeHMA(t)
	serve := startServe(t, hma.serve(dir))
	// The backend echoes every secret in an error message.
	echoed := []string{licenseKey, devicePassword, refreshToken, accessToken, udid, licenseID}
	hma.setFail(passagePath, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"status": map[string]any{"code": 5, "message": "bad " + strings.Join(echoed, " ")}})
	})
	r := login(t, dir, licenseKey)
	wantFailure(t, r, "[redacted]")
	log := serve.stderr.String()
	if !strings.Contains(log, "login failed") {
		t.Errorf("serve did not log the failure:\n%s", log)
	}
	for _, s := range echoed {
		if strings.Contains(r.stderr, s) || strings.Contains(log, s) {
			t.Errorf("%q leaked\nclient: %s\nserve: %s", s, r.stderr, log)
		}
	}
}

func TestLoginTakesNoArgument(t *testing.T) {
	t.Parallel()
	dir := stateDir(t)
	for _, args := range [][]string{{"login", licenseKey}, {"login", "--key", licenseKey}, {"login", "nordvpn", nordToken}, {"logout", "x"}} {
		if r := pfarm(t, dir, args...); r.code != 2 || strings.Contains(r.stderr, licenseKey) {
			t.Errorf("pfarm %v = %+v", args, r)
		}
	}
	startServe(t, command(dir, "serve"))
	wantFailure(t, login(t, dir, ""), "no license key")
}

func TestHMAOverrideMustBeLoopback(t *testing.T) {
	t.Parallel()
	for _, url := range []string{"https://api.se-platform.com", "http://example.com", "http://127.0.0.1.example.com",
		"http://127.0.0.1@example.com", "http://localhost:1", "http://10.0.0.1:1", "junk"} {
		cmd := command(stateDir(t), "serve")
		cmd.Env = append(cmd.Env, "PFARM_TEST_HMA_URL="+url)
		wantFailure(t, finish(t, cmd), "loopback")
	}
}

package nordvpn

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// Dummy values of the right shape, those of credentials.test.ts in the app.
var (
	token = strings.Repeat("ab", 32)
	key   = "kNWOz8Z0Ft2V0vHn8bU1Hc0w2m9yBq7Ri3sXkQe1hGc="
	// Buffer.from(`token:${TOKEN}`).toString('base64'), after "Basic "
	authorization = "Basic dG9rZW46YWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYg=="
)

type answer struct {
	status int // 0 is 200
	body   string
}

func services(vpnUntil time.Time) string {
	return `[{"service":{"identifier":"vpn"},"expires_at":"` + vpnUntil.UTC().Format("2006-01-02 15:04:05") + `"},
		{"service":{"identifier":"meshnet"},"expires_at":"2050-01-01 00:00:00"}]`
}

func TestExchange(t *testing.T) {
	later, before := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	creds := answer{body: `{"id":1,"nordlynx_private_key":"` + key + `"}`}
	active := answer{body: services(later)}
	for name, c := range map[string]struct {
		creds, svc answer
		want       error // nil: the key
		calls      int
	}{
		"active":              {creds, active, nil, 2},
		"ended":               {creds, answer{body: services(before)}, ErrExpired, 2},
		"no vpn service":      {creds, answer{body: `[{"service":{"identifier":"meshnet"},"expires_at":"2050-01-01 00:00:00"}]`}, ErrExpired, 2},
		"no services":         {creds, answer{body: `[]`}, ErrExpired, 2},
		"services status":     {creds, answer{status: 500, body: `[]`}, nil, 2},
		"services not a list": {creds, answer{body: `{"odd":true}`}, nil, 2},
		"services null":       {creds, answer{body: `null`}, nil, 2},
		"services not JSON":   {creds, answer{body: `<html>`}, nil, 2},
		"401":                 {answer{status: 401}, active, ErrRejected, 1},
		"403":                 {answer{status: 403}, active, ErrRejected, 1},
		"429":                 {answer{status: 429}, active, ErrNetwork, 1},
		"500":                 {answer{status: 500}, active, ErrNetwork, 1},
		"redirect":            {answer{status: 307}, active, ErrNetwork, 1},
		"not JSON":            {answer{body: `<html>`}, active, ErrNetwork, 1},
		"too large":           {answer{body: `{"pad":"` + strings.Repeat("x", 1<<20) + `","nordlynx_private_key":"` + key + `"}`}, active, ErrNetwork, 1},
		"empty":               {answer{body: `{}`}, active, ErrNoKey, 1},
		"null":                {answer{body: `null`}, active, ErrNoKey, 1},
		"short key":           {answer{body: `{"nordlynx_private_key":"short="}`}, active, ErrNoKey, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var paths []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.Method+" "+r.URL.RequestURI())
				if got := r.Header.Get("Authorization"); got != authorization || r.Header.Get("Accept") != "application/json" {
					t.Errorf("headers = %v", r.Header)
				}
				a := c.creds
				if r.URL.Path == "/v1/users/services" {
					a = c.svc
				}
				if a.status == 307 {
					w.Header().Set("Location", "/elsewhere")
				}
				if a.status != 0 {
					w.WriteHeader(a.status)
				}
				io.WriteString(w, a.body)
			}))
			defer server.Close()
			client, err := New(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.Exchange(t.Context(), token)
			if !errors.Is(err, c.want) || (err == nil) != (got == key) {
				t.Errorf("Exchange = %q, %v; want %v", got, err, c.want)
			}
			want := []string{"GET /v1/users/services/credentials", "GET /v1/users/services"}[:c.calls]
			if !slices.Equal(paths, want) {
				t.Errorf("calls = %v", paths)
			}
		})
	}
}

func TestExchangeOffline(t *testing.T) {
	client, err := New("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Exchange(t.Context(), token); !errors.Is(err, ErrNetwork) {
		t.Errorf("err = %v", err)
	}
}

func TestOverrideStaysLocal(t *testing.T) {
	for _, url := range []string{"https://127.0.0.1", "http://example.com", "http://192.0.2.1", "http://u@127.0.0.1", "http://127.0.0.1/x"} {
		if _, err := New(url); err == nil {
			t.Errorf("New(%q) accepted", url)
		}
	}
}

func TestShapes(t *testing.T) {
	if !IsToken(token) || !IsToken(strings.ToUpper(token)) || IsToken(token[1:]) || IsToken(token+"a") || IsToken(key) {
		t.Error("IsToken")
	}
	if !IsKey(key) || IsKey(key[:43]) || IsKey(token) || IsKey(strings.Repeat("a", 44)) || IsKey("") {
		t.Error("IsKey")
	}
}

// Who gives up between the two requests is not signed in: whether the subscription
// has ended was not looked at.
func TestExchangeInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == servicesPath {
			cancel()
			<-r.Context().Done()
			return
		}
		io.WriteString(w, `{"nordlynx_private_key":"`+key+`"}`)
	}))
	defer server.Close()
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.Exchange(ctx, token); got != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("Exchange = %q, %v", got, err)
	}
}

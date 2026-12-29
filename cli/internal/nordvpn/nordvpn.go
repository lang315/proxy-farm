// Package nordvpn talks to NordVPN. Requests are those of the desktop app
// (app/src/main/providers/nordvpn, spec §5.5).
package nordvpn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/redact"
)

const (
	apiHost         = "https://api.nordvpn.com"
	credentialsPath = "/v1/users/services/credentials"
	servicesPath    = "/v1/users/services"
	// Far above what the two sign-in requests answer.
	maxAnswer = 1 << 20
)

var (
	ErrRejected = errors.New("NordVPN rejected the access token: it is wrong, expired or revoked; create a new one in your Nord Account")
	ErrNoKey    = errors.New("this Nord account has no NordLynx key, so it has no NordVPN service that can be used")
	ErrExpired  = errors.New("the NordVPN subscription of this account has ended")
	ErrNetwork  = errors.New("cannot reach NordVPN")
)

var accessToken = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// IsToken reports whether s has the shape of a Nord Account access token.
func IsToken(s string) bool { return accessToken.MatchString(s) }

// IsKey reports whether s is a WireGuard private key: 32 bytes in base64.
func IsKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return len(s) == 44 && err == nil && len(b) == 32
}

type Client struct {
	api  string
	http *http.Client
}

// New returns a client of the real service. override replaces its host so that
// tests can run a fake; it may only be a loopback address, so that it can never
// send a token anywhere else.
func New(override string) (*Client, error) {
	c := &Client{api: apiHost, http: &http.Client{
		Timeout: 20 * time.Second,
		// A redirect could repeat the token to whoever it names.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if override == "" {
		return c, nil
	}
	u, err := url.Parse(override)
	if err == nil {
		var ip netip.Addr
		ip, err = netip.ParseAddr(u.Hostname())
		if err == nil && u.Scheme == "http" && u.User == nil && u.Path == "" && ip.IsLoopback() {
			c.api = override
			return c, nil
		}
	}
	return nil, fmt.Errorf("the NordVPN test override %q is not a plain http loopback address", override)
}

// Exchange returns the account's NordLynx private key, which does not expire.
// The token is not kept.
func (c *Client) Exchange(ctx context.Context, token string) (string, error) {
	basic := base64.StdEncoding.EncodeToString([]byte("token:" + token))
	redact.Add(token, basic)
	status, body, err := c.get(ctx, c.http, credentialsPath, basic, maxAnswer)
	switch {
	case err != nil:
		return "", fmt.Errorf("%w: %v", ErrNetwork, err)
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", ErrRejected
	case status < 200 || status > 299:
		return "", fmt.Errorf("%w: it answered with status %d", ErrNetwork, status)
	case !json.Valid(body):
		return "", fmt.Errorf("%w: its answer is not JSON", ErrNetwork)
	}
	// The error is left out: any other JSON has no key.
	var answer struct {
		Key string `json:"nordlynx_private_key"`
	}
	json.Unmarshal(body, &answer)
	if !IsKey(answer.Key) {
		return "", ErrNoKey
	}
	redact.Add(answer.Key)
	// Nord hands out the key of an ended subscription too, but its Servers never
	// answer it.
	ended := c.ended(ctx, basic)
	if err := ctx.Err(); err != nil {
		return "", err // the user gave up, which must not pass for an unreadable list
	}
	if ended {
		return "", ErrExpired
	}
	return answer.Key, nil
}

// ended says that the vpn service has. A list that cannot be read says nothing.
func (c *Client) ended(ctx context.Context, basic string) bool {
	status, body, err := c.get(ctx, c.http, servicesPath, basic, maxAnswer)
	var services []json.RawMessage
	if err != nil || status < 200 || status > 299 || json.Unmarshal(body, &services) != nil || services == nil {
		return false
	}
	for _, raw := range services {
		var s struct {
			Service struct {
				Identifier string `json:"identifier"`
			} `json:"service"`
			ExpiresAt string `json:"expires_at"` // UTC
		}
		json.Unmarshal(raw, &s) // what does not fit stays empty
		expires, err := time.Parse(time.DateTime, strings.TrimSpace(s.ExpiresAt))
		if s.Service.Identifier == "vpn" && err == nil && expires.After(time.Now()) {
			return false
		}
	}
	return true
}

// get reads at most limit bytes. Without basic it sends no credential.
func (c *Client) get(ctx context.Context, client *http.Client, path, basic string, limit int64) (status int, body []byte, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.api+path, nil)
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Accept", "application/json")
	if basic != "" {
		request.Header.Set("Authorization", "Basic "+basic)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	body, err = io.ReadAll(io.LimitReader(response.Body, limit))
	return response.StatusCode, body, err
}

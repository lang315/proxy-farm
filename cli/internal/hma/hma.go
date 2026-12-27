// Package hma registers this installation as a Device of an HMA License on the
// Avast/NLOK se-platform backend. Requests are those of the HMA Windows app, as
// ported from app/src/main/providers/hma/se-platform (docs/HMA-SE-PLATFORM.md).
package hma

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/redact"
)

// The HMA app's own static client identity, the same in every install.
const (
	seHost      = "https://api.se-platform.com"
	licenseHost = "https://my-win.avast.com"

	apiKey        = "DECE424681E71043331A3DB13CB0905E03EB605478F1584055ED0EECE80A3E01"
	clientName    = "GVPN"
	clientType    = "hma101"
	clientVersion = "26.9.12397"

	// Tenant is HMA's: the app sends it before any Device exists.
	Tenant = "3bfdc5ab-a90f-4503-8349-34d0991d33a3"
)

var (
	ErrNoLicense = errors.New("no such license: HMA knows no license with this key")
	ErrRejected  = errors.New("rejected by HMA")
	ErrNetwork   = errors.New("network problem")
	ErrResponse  = errors.New("unexpected answer from HMA")

	// ErrUnauthorized is the ErrRejected of a token that HMA does not accept.
	ErrUnauthorized = fmt.Errorf("%w", ErrRejected)
)

type Client struct {
	license, api string
	http         *http.Client
}

// New returns a client of the real service. override replaces both hosts so
// that tests can run a fake; it may only be a loopback address, so that it can
// never send a license key anywhere else.
func New(override string) (*Client, error) {
	c := &Client{license: licenseHost, api: seHost, http: &http.Client{
		Timeout: 15 * time.Second,
		// A redirect would repeat the license key to whoever it names.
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
			c.license, c.api = override, override
			return c, nil
		}
	}
	return nil, fmt.Errorf("the HMA test override %q is not a plain http loopback address", override)
}

// NewFingerprint returns a random Device fingerprint (ADR-0002).
func NewFingerprint() string {
	b := make([]byte, 32)
	rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

// Registration is what joining a License yields. Password and RefreshToken are
// secrets.
type Registration struct {
	Tenant, ContainerID, CA string
	Password                string
	Session
}

// Session is what associating the License yields: the Device it is bound to and
// its tokens. The access token lasts about 12 hours; the refresh token works
// once.
type Session struct {
	DeviceUDID, AccessToken, RefreshToken string
}

var udidTenant = regexp.MustCompile(`^U1\.([0-9a-fA-F-]{36})\.`)

// Register looks up the License of key, binds the Device of fingerprint to it
// and fetches that Device's credentials. Nothing is retried. The same key and
// fingerprint give the same Device.
func (c *Client) Register(ctx context.Context, key, fingerprint, tenant string) (Registration, error) {
	var r Registration
	var err error
	if r.ContainerID, err = c.licenseID(ctx, key, fingerprint); err != nil {
		return r, err
	}
	if r.Session, err = c.Associate(ctx, key, fingerprint, tenant, r.ContainerID); err != nil {
		return r, err
	}
	// The backend echoes the tenant it really bound the Device under.
	r.Tenant = TenantOf(r.DeviceUDID, tenant)
	r.Password, r.CA, err = c.Credentials(ctx, r.Tenant, r.DeviceUDID, r.AccessToken)
	return r, err
}

// Credentials fetches the VPN password and CA certificate of a Device. The
// password is a new one each time and replaces the one before.
func (c *Client) Credentials(ctx context.Context, tenant, udid, accessToken string) (password, ca string, err error) {
	var passage struct {
		Status struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"status"`
		Data struct {
			Credentials struct {
				DeviceUDID string `json:"device_udid"`
				Password   string `json:"device_password"`
				CA         string `json:"openvpn_ca_certificate"`
			} `json:"credentials"`
		} `json:"data"`
	}
	header := seHeader(tenant)
	header["Authorization"] = []string{"Bearer " + accessToken}
	address := c.api + "/passage/v6/devices/" + url.PathEscape(udid) + "/credentials"
	if err := c.call(ctx, "credentials", "PUT", address, header, []byte("null"), &passage); err != nil {
		return "", "", err
	}
	credentials := passage.Data.Credentials
	redact.Add(credentials.Password)
	if passage.Status.Code != 0 {
		return "", "", fmt.Errorf("%w: credentials status %d: %s", ErrRejected, passage.Status.Code, passage.Status.Message)
	}
	if credentials.DeviceUDID == "" || credentials.Password == "" || credentials.CA == "" {
		return "", "", fmt.Errorf("%w: the credentials are incomplete", ErrResponse)
	}
	return credentials.Password, credentials.CA, nil
}

// Renew trades the refresh token of a Device for a new pair of tokens. The old
// one is spent as soon as HMA has seen it, even if the answer gets lost.
func (c *Client) Renew(ctx context.Context, tenant, udid, refreshToken string) (Session, error) {
	body := struct {
		GrantType    string `json:"grant_type"`
		RefreshToken string `json:"refresh_token"`
	}{"refresh_token", refreshToken}
	header := seHeader(tenant)
	header["Authorization"] = []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("nsv:"+udid))}
	type tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	// The app reads the tokens at the top level; the usual envelope works too.
	var answer struct {
		tokens
		Data tokens `json:"data"`
	}
	if err := c.call(ctx, "sign-in renewal", "POST", c.api+"/elysium/v1/renew", header, marshal(body), &answer); err != nil {
		return Session{}, err
	}
	if answer.AccessToken == "" {
		answer.tokens = answer.Data
	}
	redact.AddToken(answer.AccessToken, answer.RefreshToken)
	if answer.AccessToken == "" || answer.RefreshToken == "" {
		return Session{}, fmt.Errorf("%w: the sign-in renewal lacks the tokens", ErrResponse)
	}
	return Session{udid, answer.AccessToken, answer.RefreshToken}, nil
}

// TenantOf reads the tenant that a Device is bound under from its id.
func TenantOf(udid, fallback string) string {
	if m := udidTenant.FindStringSubmatch(udid); m != nil {
		return m[1]
	}
	return fallback
}

// Associate binds the Device of fingerprint to the License again. HMA answers
// with the same Device, unless it was removed from the License.
func (c *Client) Associate(ctx context.Context, key, fingerprint, tenant, containerID string) (Session, error) {
	container := strings.ReplaceAll(containerID, "-", "")
	redact.Add(containerID, container)
	body := struct {
		ContainerID string `json:"container_id"`
		Fingerprint string `json:"device_fingerprint"`
		Key         string `json:"wallet_key"`
	}{container, fingerprint, key}
	header := seHeader(tenant)
	header["SE-Client-Locale"] = []string{"en-US"}
	header["SE-Operating-System-Type"] = []string{"Windows 10 Pro"}
	header["SE-Operating-System-Version"] = []string{"10.0.19045"}
	header["SE-Platform-ID"] = []string{"win-x86-64"}
	header["SE-SDK-Version"] = []string{"win-" + clientVersion}
	var token struct {
		DeviceUDID   string `json:"device_udid"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := c.call(ctx, "device registration", "POST", c.api+"/aladdin/v1/authorization/associate-license", header, marshal(body), &token); err != nil {
		return Session{}, err
	}
	redact.Add(token.DeviceUDID)
	redact.AddToken(token.AccessToken, token.RefreshToken)
	if token.DeviceUDID == "" || token.AccessToken == "" || token.RefreshToken == "" {
		return Session{}, fmt.Errorf("%w: device registration lacks the Device or its tokens", ErrResponse)
	}
	return Session(token), nil
}

func (c *Client) licenseID(ctx context.Context, key, fingerprint string) (string, error) {
	// Header names are set as written; Set would change their case. The app
	// sends no Content-Type here.
	header := http.Header{
		"User-Agent":                      {"Avast Antivirus"},
		"Vaar-Version":                    {"0"},
		"Vaar-Header-App-Build-Version":   {"12397"},
		"Vaar-Header-App-Id":              {"00000000-0000-0000-0000-000000000000"},
		"Vaar-Header-App-IPM-Product":     {"78"},
		"Vaar-Header-App-Product-Brand":   {"PRIVAX"},
		"Vaar-Header-App-Product-Edition": {"HMA_VPN_CONSUMER"},
		"Vaar-Header-App-Product-Mode":    {"PAID"},
		"Vaar-Header-Device-Id":           {fingerprint},
		"Vaar-Header-Device-Platform":     {"WIN"},
	}
	body := map[string][]string{"walletKeys": {key}}
	var licenses []struct {
		ID         string   `json:"id"`
		WalletKeys []string `json:"walletKeys"`
	}
	if err := c.call(ctx, "license lookup", "POST", c.license+"/v1/query/get-exact-application-licenses", header, marshal(body), &licenses); err != nil {
		return "", err
	}
	for _, l := range licenses {
		if l.ID != "" && slices.Contains(l.WalletKeys, key) {
			return l.ID, nil
		}
	}
	return "", ErrNoLicense
}

// seHeader is the client identity every se-platform call carries.
func seHeader(tenant string) http.Header {
	return http.Header{
		"Accept":            {"application/json"},
		"Cache-Control":     {"no-cache"},
		"Content-Type":      {"application/json; charset=utf-8"},
		"SE-Client-API-Key": {apiKey},
		"SE-Client-Name":    {clientName},
		"SE-Client-Type":    {clientType},
		"SE-Client-Version": {clientVersion},
		"User-Agent":        {clientName},
		"X-NLok-Tenant-ID":  {tenant},
	}
}

func marshal(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err) // only strings are marshalled
	}
	return data
}

// call sends one request. step names it in errors.
func (c *Client) call(ctx context.Context, step, method, address string, header http.Header, body []byte, out any) error {
	request, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header = header
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("%w during %s: %v", ErrNetwork, step, err)
	}
	defer response.Body.Close()
	switch code := response.StatusCode; {
	case code >= 500:
		return fmt.Errorf("%w: HMA answered HTTP %d during %s", ErrNetwork, code, step)
	case code == 401 || code == 403:
		return fmt.Errorf("%w: HTTP %d during %s", ErrUnauthorized, code, step)
	case code < 200 || code >= 300:
		return fmt.Errorf("%w: HTTP %d during %s", ErrRejected, code, step)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w during %s: %v", ErrNetwork, step, err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w during %s: not the expected JSON", ErrResponse, step)
	}
	return nil
}

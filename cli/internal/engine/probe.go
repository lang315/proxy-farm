package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"syscall"
	"time"
)

// ErrNoTraffic means that nothing gets through the tunnel.
var ErrNoTraffic = errors.New("no traffic passes through the tunnel")

// Healthy asks sing-box's control API to fetch a page through the tunnel.
func Healthy(ctx context.Context, controlPort int, secret string) error {
	// sing-box gives up after 5 s and answers 504; the rest covers a hung one.
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	address := fmt.Sprintf("http://127.0.0.1:%d/proxies/%s/delay?timeout=5000&url=%s",
		controlPort, tunnelTag, url.QueryEscape("https://www.gstatic.com/generate_204"))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+secret)
	// Not the default transport: it would obey HTTP_PROXY.
	response, err := (&http.Transport{DisableKeepAlives: true}).RoundTrip(request)
	if err != nil {
		return fmt.Errorf("the control API does not answer: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ErrNoTraffic
	}
	return nil
}

// ExitIPServices answer with the caller's address, tried in this order.
var ExitIPServices = []string{"https://api.ipify.org?format=json", "https://ifconfig.co/json", "https://ipinfo.io/json"}

// ExitIP asks the services, through the Port's own proxy, which address they
// see. The proxy also resolves their names. There is no other route: an error
// never falls back to a direct connection, and HTTP_PROXY is not read.
func ExitIP(ctx context.Context, proxyPort int, user, password string, services []string) (string, error) {
	proxy := &url.URL{Scheme: "socks5h", User: url.UserPassword(user, password), Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort))}
	client := &http.Client{
		Timeout:   8 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
	}
	var failures []error
	for _, service := range services {
		ip, err := askExitIP(ctx, client, service)
		if err == nil {
			return ip, nil
		}
		failures = append(failures, err)
	}
	return "", errors.Join(failures...)
}

func askExitIP(ctx context.Context, client *http.Client, service string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, service, nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var answer struct {
		IP string `json:"ip"`
	}
	if response.StatusCode == http.StatusOK {
		err = json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&answer)
	}
	// ipinfo.io reports its rate limit with status 200 and no address.
	ip, parseErr := netip.ParseAddr(answer.IP)
	if err != nil || parseErr != nil {
		return "", fmt.Errorf("%s gave no address (HTTP %d)", request.URL.Host, response.StatusCode)
	}
	return ip.String(), nil
}

// PortFree reports whether nothing listens on the port. All three addresses
// are tried: with a foreign listener on the wildcard address, listening on
// 127.0.0.1 succeeds without any error (desktop spec §6.2).
func PortFree(port int) bool {
	// Not plain "tcp": Go would turn 0.0.0.0 into the IPv6 wildcard address.
	for _, a := range [][2]string{{"tcp4", "127.0.0.1"}, {"tcp4", "0.0.0.0"}, {"tcp6", "::"}} {
		l, err := net.Listen(a[0], net.JoinHostPort(a[1], strconv.Itoa(port)))
		if err == nil {
			l.Close()
		} else if a[0] != "tcp6" || errors.Is(err, syscall.EADDRINUSE) { // there may be no IPv6
			return false
		}
	}
	return true
}

// ControlPort returns a free random port for the control API. Another program
// can still take it before sing-box does; see Process.TakenPort.
func ControlPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

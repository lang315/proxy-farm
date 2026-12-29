// Package engine runs one unmodified sing-box process per Port (ADR-0001) and
// asks it about its tunnel. Configs reach sing-box on standard input only.
package engine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// The tags of a config. sing-box repeats them in its log.
const (
	tunnelTag  = "ep"
	inboundTag = "in"
	dnsTag     = "dns-ep"
)

// Config is what differs between Ports.
type Config struct {
	// The tunnel, which the Provider fills in: a Server, and what it takes to
	// connect to it with OpenVPN or, if there is a PrivateKey, with NordLynx.
	Server                string
	Username, Password    string
	CA                    string // PEM
	PrivateKey, PublicKey string // the second one is the Server's

	Listen                   string
	Port                     int
	ProxyUser, ProxyPassword string

	ControlPort   int
	ControlSecret string
}

type object = map[string]any

// WireGuard says whether the tunnel is one, whose log tells nothing about it.
func (c Config) WireGuard() bool { return c.PrivateKey != "" }

// What is the same in every NordLynx tunnel (desktop spec §5.5).
const (
	nordLynxAddress   = "10.5.0.2/32"
	nordLynxMTU       = 1280
	nordLynxPort      = 51820
	nordLynxKeepalive = 25
	everyIPv4         = "0.0.0.0/0"
)

// endpoint is the tunnel part of the config.
func (c Config) endpoint() object {
	if c.WireGuard() {
		return object{
			"type":        "wireguard",
			"tag":         tunnelTag,
			"system":      false,
			"address":     []string{nordLynxAddress},
			"private_key": c.PrivateKey,
			"mtu":         nordLynxMTU,
			"peers": []object{{
				"address":                       c.Server,
				"port":                          nordLynxPort,
				"public_key":                    c.PublicKey,
				"allowed_ips":                   []string{everyIPv4},
				"persistent_keepalive_interval": nordLynxKeepalive,
			}},
		}
	}
	var ca []string
	for line := range strings.Lines(c.CA) {
		if line = strings.TrimSpace(line); line != "" {
			ca = append(ca, line)
		}
	}
	return object{
		"type":        "openvpn-client",
		"tag":         tunnelTag,
		"system":      false,
		"server":      c.Server,
		"server_port": 1194,
		"network":     "udp",
		"username":    c.Username,
		"password":    c.Password,
		"tls": object{
			"certificate":            ca,
			"server_name":            "openvpn.gen-vpn.com",
			"remote_certificate_tls": "server",
		},
		"data_ciphers":          []string{"AES-256-GCM"},
		"data_ciphers_fallback": "AES-256-GCM",
		"route_no_pull":         true,
		"explicit_exit_notify":  2,
		"mtu":                   1400,
	}
}

// Render returns the sing-box config. It holds secrets: never store or log it.
func (c Config) Render() []byte {
	data, err := json.Marshal(object{
		"log": object{"level": "info", "timestamp": true},
		"dns": object{
			"servers":  []object{{"type": "https", "server": "1.1.1.1", "tag": dnsTag, "detour": tunnelTag}},
			"final":    dnsTag,
			"strategy": "ipv4_only",
		},
		"endpoints": []object{c.endpoint()},
		"inbounds": []object{{
			"type":        "mixed",
			"tag":         inboundTag,
			"listen":      c.Listen,
			"listen_port": c.Port,
			"users":       []object{{"username": c.ProxyUser, "password": c.ProxyPassword}},
		}},
		"outbounds": []object{{"type": "block", "tag": "block"}},
		"route": object{
			"rules": []object{{"inbound": []string{inboundTag}, "outbound": tunnelTag}},
			"final": "block",
		},
		"experimental": object{"clash_api": object{
			"external_controller": fmt.Sprintf("127.0.0.1:%d", c.ControlPort),
			"secret":              c.ControlSecret,
		}},
	})
	if err != nil {
		panic(err) // only strings and numbers are marshalled
	}
	return data
}

var pathKey = regexp.MustCompile(`(?i)_path$`)

// check rejects a config that could leak traffic, names or secrets (desktop
// spec §6.1). It reads the rendered JSON, not Config, because its job is to
// catch a mistake in Render. Unknown keys are refused too: many sing-box
// options open a listener, a file or a direct connection. Its errors name keys,
// never values.
func check(data []byte) error {
	var cfg object
	if err := json.Unmarshal(data, &cfg); err != nil {
		return errors.New("unsafe sing-box config: not a JSON object")
	}
	for _, clause := range []func(object) error{
		checkKeys, checkLog, checkTunnel, checkOutbounds, checkDNS, checkInbound, checkControl, checkRoute,
	} {
		if err := clause(cfg); err != nil {
			return fmt.Errorf("unsafe sing-box config: %w", err)
		}
	}
	return nil
}

// only reports a key of o that is not allowed.
func only(what string, o object, allowed ...string) error {
	for key := range o {
		if !slices.Contains(allowed, key) {
			return fmt.Errorf("%s must not have %q", what, key)
		}
	}
	return nil
}

func child(o object, key string) object {
	v, _ := o[key].(object)
	return v
}

func children(o object, key string) []object {
	list, _ := o[key].([]any)
	out := make([]object, len(list))
	for i, v := range list {
		out[i], _ = v.(object) // nil fails every clause
	}
	return out
}

func text(o object, key string) string {
	s, _ := o[key].(string)
	return s
}

func findPathKey(v any) string {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			if key := findPathKey(item); key != "" {
				return key
			}
		}
	case object:
		for key, item := range v {
			if pathKey.MatchString(key) {
				return key
			}
			if key := findPathKey(item); key != "" {
				return key
			}
		}
	}
	return ""
}

func checkKeys(cfg object) error {
	if key := findPathKey(cfg); key != "" {
		return fmt.Errorf("%q names a file; certificates and keys must be inline", key)
	}
	return only("the config", cfg, "log", "dns", "endpoints", "inbounds", "outbounds", "route", "experimental")
}

func checkLog(cfg object) error {
	if text(child(cfg, "log"), "level") != "info" {
		return errors.New(`log.level must be "info"`) // the tunnel's state is read from it
	}
	return only("log", child(cfg, "log"), "level", "timestamp") // "output" is a file
}

func isIPv4(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is4()
}

func checkTunnel(cfg object) error {
	endpoints := children(cfg, "endpoints")
	if len(endpoints) != 1 {
		return fmt.Errorf("want one endpoint, got %d", len(endpoints))
	}
	e := endpoints[0]
	if kind := text(e, "type"); kind != "openvpn-client" && kind != "wireguard" || text(e, "tag") != tunnelTag {
		return errors.New("the endpoint must be the OpenVPN or the WireGuard tunnel")
	}
	if e["system"] != false {
		return errors.New("the endpoint must have system: false (no TUN device)")
	}
	if text(e, "type") == "wireguard" {
		return checkWireGuard(e)
	}
	if !isIPv4(text(e, "server")) {
		return errors.New("the Server must be an IPv4 address") // a name would need DNS outside the tunnel
	}
	ca, _ := child(e, "tls")["certificate"].([]any)
	if len(ca) == 0 || ca[0] != "-----BEGIN CERTIFICATE-----" {
		return errors.New("the CA certificate must be inline")
	}
	return nil
}

func checkWireGuard(e object) error {
	peers := children(e, "peers")
	if len(peers) != 1 {
		return fmt.Errorf("want one WireGuard peer, got %d", len(peers))
	}
	peer := peers[0]
	if !isIPv4(text(peer, "address")) {
		return errors.New("the Server must be an IPv4 address")
	}
	if !isKey(text(e, "private_key")) || !isKey(text(peer, "public_key")) {
		return errors.New("the WireGuard keys must be 32 bytes in base64")
	}
	if !isOnly(e["address"], nordLynxAddress) || !isOnly(peer["allowed_ips"], everyIPv4) {
		return errors.New("the WireGuard addresses must be those of NordLynx")
	}
	// JSON numbers are float64.
	if e["mtu"] != float64(nordLynxMTU) || peer["port"] != float64(nordLynxPort) || peer["persistent_keepalive_interval"] != float64(nordLynxKeepalive) {
		return errors.New("the WireGuard MTU, port and keepalive must be those of NordLynx")
	}
	return errors.Join(
		only("the endpoint", e, "type", "tag", "system", "address", "private_key", "mtu", "peers"),
		only("the peer", peer, "address", "port", "public_key", "allowed_ips", "persistent_keepalive_interval"))
}

func isKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return len(s) == 44 && err == nil && len(b) == 32
}

// isOnly says whether v is a list of just this text.
func isOnly(v any, want string) bool {
	list, _ := v.([]any)
	return len(list) == 1 && list[0] == want
}

func checkOutbounds(cfg object) error {
	outbounds := children(cfg, "outbounds")
	if len(outbounds) != 1 || len(outbounds[0]) != 2 || text(outbounds[0], "type") != "block" || text(outbounds[0], "tag") != "block" {
		return errors.New("the only outbound must be block")
	}
	return nil
}

func checkDNS(cfg object) error {
	dns := child(cfg, "dns")
	if text(dns, "strategy") != "ipv4_only" {
		return errors.New(`dns.strategy must be "ipv4_only"`)
	}
	final := false
	for _, s := range children(dns, "servers") {
		if text(s, "type") != "https" || !isIPv4(text(s, "server")) || text(s, "detour") != tunnelTag {
			return errors.New("every DNS server must be DNS over HTTPS at an IPv4 address through the tunnel")
		}
		final = final || text(s, "tag") != "" && s["tag"] == dns["final"]
	}
	if !final {
		return errors.New("dns.final must name one of the DNS servers")
	}
	return only("dns", dns, "servers", "final", "strategy")
}

func checkInbound(cfg object) error {
	inbounds := children(cfg, "inbounds")
	if len(inbounds) != 1 {
		return fmt.Errorf("want one inbound, got %d", len(inbounds))
	}
	in := inbounds[0]
	if text(in, "type") != "mixed" || text(in, "tag") != inboundTag {
		return errors.New("the inbound must be the mixed proxy")
	}
	if CheckListen(text(in, "listen")) != nil { // its message quotes the value
		return errors.New("the inbound must listen on 127.0.0.1 or 0.0.0.0")
	}
	users := children(in, "users")
	if len(users) == 0 {
		return errors.New("the proxy needs a password")
	}
	for _, u := range users {
		if text(u, "username") == "" || text(u, "password") == "" {
			return errors.New("the proxy needs a password")
		}
	}
	return only("the inbound", in, "type", "tag", "listen", "listen_port", "users")
}

func checkControl(cfg object) error {
	experimental := child(cfg, "experimental")
	control := child(experimental, "clash_api")
	if a, err := netip.ParseAddrPort(text(control, "external_controller")); err != nil || a.Addr() != netip.MustParseAddr("127.0.0.1") {
		return errors.New("the control API must be on 127.0.0.1")
	}
	if text(control, "secret") == "" {
		return errors.New("the control API needs a secret")
	}
	return errors.Join(
		only("experimental", experimental, "clash_api"),
		only("clash_api", control, "external_controller", "secret"))
}

func checkRoute(cfg object) error {
	route := child(cfg, "route")
	if text(route, "final") != "block" {
		return errors.New(`route.final must be "block"`)
	}
	for _, r := range children(route, "rules") {
		if out := text(r, "outbound"); out != tunnelTag && out != "block" {
			return errors.New("a route rule must lead to the tunnel or to block")
		}
		if err := only("a route rule", r, "inbound", "outbound"); err != nil {
			return err
		}
	}
	return only("route", route, "rules", "final")
}

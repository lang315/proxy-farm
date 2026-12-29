package engine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func testConfig(t *testing.T) Config {
	return Config{
		Server: "203.0.113.7", Username: "U1.device", Password: "device-password", CA: testCA(t),
		Listen: "127.0.0.1", Port: 31001, ProxyUser: "pfarm", ProxyPassword: "proxy-password",
		ControlPort: 40001, ControlSecret: "control-secret",
	}
}

func nordConfig() Config {
	return Config{
		Server: "203.0.113.7", PrivateKey: testKey("a"), PublicKey: testKey("b"),
		Listen: "127.0.0.1", Port: 31001, ProxyUser: "pfarm", ProxyPassword: "proxy-password",
		ControlPort: 40001, ControlSecret: "control-secret",
	}
}

func testKey(b string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(b, 32)))
}

func TestRenderedConfigPassesCheck(t *testing.T) {
	c := testConfig(t)
	if err := check(c.Render()); err != nil {
		t.Error(err)
	}
	c.CA = strings.ReplaceAll(c.CA, "\n", "\r\n")
	if err := check(c.Render()); err != nil {
		t.Errorf("CA with CRLF: %v", err)
	}
	c.Listen = "0.0.0.0"
	if err := check(c.Render()); err != nil {
		t.Errorf("0.0.0.0 with a password: %v", err)
	}
	c.ProxyPassword = ""
	if err := check(c.Render()); err == nil {
		t.Error("0.0.0.0 without a password passed")
	}
}

func TestCheckRejects(t *testing.T) {
	good := testConfig(t).Render()
	first := func(cfg object, key string) object { return cfg[key].([]any)[0].(object) }
	direct := object{"type": "direct", "tag": "direct"}
	for name, spoil := range map[string]func(object){
		"final direct":           func(c object) { c["route"].(object)["final"] = "direct" },
		"no final":               func(c object) { delete(c["route"].(object), "final") },
		"direct rule":            func(c object) { first(c["route"].(object), "rules")["outbound"] = "direct" },
		"rule action":            func(c object) { first(c["route"].(object), "rules")["action"] = "bypass" },
		"route option":           func(c object) { c["route"].(object)["default_interface"] = "en0" },
		"no route":               func(c object) { delete(c, "route") },
		"direct outbound":        func(c object) { c["outbounds"] = []any{direct} },
		"extra outbound":         func(c object) { c["outbounds"] = append(c["outbounds"].([]any), direct) },
		"block with options":     func(c object) { first(c, "outbounds")["detour"] = "x" },
		"no outbounds":           func(c object) { delete(c, "outbounds") },
		"no endpoint":            func(c object) { c["endpoints"] = []any{} },
		"two endpoints":          func(c object) { c["endpoints"] = append(c["endpoints"].([]any), first(c, "endpoints")) },
		"endpoint tag":           func(c object) { first(c, "endpoints")["tag"] = "other" },
		"endpoint type":          func(c object) { first(c, "endpoints")["type"] = "tailscale" },
		"system tunnel":          func(c object) { first(c, "endpoints")["system"] = true },
		"system unset":           func(c object) { delete(first(c, "endpoints"), "system") },
		"server by name":         func(c object) { first(c, "endpoints")["server"] = "vpn.example.com" },
		"server on IPv6":         func(c object) { first(c, "endpoints")["server"] = "2001:db8::1" },
		"CA from a file":         func(c object) { first(c, "endpoints")["tls"].(object)["certificate_path"] = "/ca.pem" },
		"no CA":                  func(c object) { delete(first(c, "endpoints")["tls"].(object), "certificate") },
		"DNS over UDP":           func(c object) { first(c["dns"].(object), "servers")["type"] = "udp" },
		"local DNS":              func(c object) { first(c["dns"].(object), "servers")["type"] = "local" },
		"DNS beside the tunnel":  func(c object) { delete(first(c["dns"].(object), "servers"), "detour") },
		"DNS server by name":     func(c object) { first(c["dns"].(object), "servers")["server"] = "dns.google" },
		"DNS final unknown":      func(c object) { c["dns"].(object)["final"] = "other" },
		"no DNS servers":         func(c object) { c["dns"].(object)["servers"] = []any{} },
		"IPv6 DNS":               func(c object) { c["dns"].(object)["strategy"] = "prefer_ipv4" },
		"DNS rules":              func(c object) { c["dns"].(object)["rules"] = []any{object{}} },
		"no DNS":                 func(c object) { delete(c, "dns") },
		"TUN inbound":            func(c object) { first(c, "inbounds")["type"] = "tun" },
		"extra inbound":          func(c object) { c["inbounds"] = append(c["inbounds"].([]any), object{"type": "tun"}) },
		"no inbound":             func(c object) { c["inbounds"] = []any{} },
		"listen everywhere IPv6": func(c object) { first(c, "inbounds")["listen"] = "::" },
		"open proxy":             func(c object) { in := first(c, "inbounds"); in["listen"] = "0.0.0.0"; delete(in, "users") },
		"open proxy, no users":   func(c object) { in := first(c, "inbounds"); in["listen"] = "0.0.0.0"; in["users"] = []any{} },
		"local, no users":        func(c object) { delete(first(c, "inbounds"), "users") },
		"local, no password":     func(c object) { first(first(c, "inbounds"), "users")["password"] = "" },
		"system proxy":           func(c object) { first(c, "inbounds")["set_system_proxy"] = true },
		"control API open":       func(c object) { control(c)["external_controller"] = "0.0.0.0:40001" },
		"control API lookalike":  func(c object) { control(c)["external_controller"] = "127.0.0.1.example.com:40001" },
		"control API, no secret": func(c object) { control(c)["secret"] = "" },
		"control API UI":         func(c object) { control(c)["external_ui"] = "ui" },
		"no control API":         func(c object) { delete(c, "experimental") },
		"v2ray API":              func(c object) { c["experimental"].(object)["v2ray_api"] = object{} },
		"cache file":             func(c object) { c["experimental"].(object)["cache_file"] = object{"enabled": true} },
		"log level":              func(c object) { c["log"].(object)["level"] = "debug" },
		"log file":               func(c object) { c["log"].(object)["output"] = "box.log" },
		"services":               func(c object) { c["services"] = []any{object{"type": "derp"}} },
		"time sync beside":       func(c object) { c["ntp"] = object{"enabled": true} },
	} {
		var cfg object
		if err := json.Unmarshal(good, &cfg); err != nil {
			t.Fatal(err)
		}
		spoil(cfg)
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		err = check(data)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, secret := range []string{"device-password", "proxy-password", "control-secret"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error holds a secret: %v", name, err)
			}
		}
		// Start must refuse it before there is any process.
		if p, err := Start("/nonexistent/sing-box", data, nil); p != nil || err == nil || !strings.Contains(err.Error(), "unsafe") {
			t.Errorf("%s: Start = %v, %v", name, p, err)
		}
	}
	for _, junk := range []string{"", "null", "[]", "{}", "junk"} {
		if check([]byte(junk)) == nil {
			t.Errorf("%q: accepted", junk)
		}
	}
}

// The endpoint of the desktop app (nordvpn/index.ts, render-config.ts).
func TestNordLynxEndpoint(t *testing.T) {
	data := nordConfig().Render()
	if err := check(data); err != nil {
		t.Error(err)
	}
	var cfg object
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(cfg["endpoints"])
	want := `[{"address":["10.5.0.2/32"],"mtu":1280,"peers":[{"address":"203.0.113.7","allowed_ips":["0.0.0.0/0"],"persistent_keepalive_interval":25,"port":51820,"public_key":"` +
		testKey("b") + `"}],"private_key":"` + testKey("a") + `","system":false,"tag":"ep","type":"wireguard"}]`
	if string(got) != want {
		t.Errorf("endpoints = %s", got)
	}
	// The rest is the same for both kinds of tunnel.
	var other object
	if err := json.Unmarshal(testConfig(t).Render(), &other); err != nil {
		t.Fatal(err)
	}
	delete(cfg, "endpoints")
	delete(other, "endpoints")
	if !reflect.DeepEqual(cfg, other) {
		t.Errorf("config = %v, want %v", cfg, other)
	}
}

func TestCheckRejectsWireGuard(t *testing.T) {
	good := nordConfig().Render()
	short := base64.StdEncoding.EncodeToString(make([]byte, 31))
	set := func(key string, value any) func(e, peer object) { return func(e, _ object) { e[key] = value } }
	peer := func(key string, value any) func(e, peer object) { return func(_, p object) { p[key] = value } }
	for name, spoil := range map[string]func(e, peer object){
		"type":                  set("type", "tailscale"),
		"OpenVPN's type":        set("type", "openvpn-client"),
		"tag":                   set("tag", "other"),
		"system":                set("system", true),
		"no system":             func(e, _ object) { delete(e, "system") },
		"interface name":        set("name", "wg0"),
		"listen port":           set("listen_port", 51820),
		"detour":                set("detour", "direct"),
		"workers":               set("workers", 2),
		"UDP timeout":           set("udp_timeout", "5m"),
		"network interface":     set("bind_interface", "en0"),
		"routing mark":          set("routing_mark", 1),
		"key from a file":       set("private_key_path", "/key"),
		"no key":                func(e, _ object) { delete(e, "private_key") },
		"empty key":             set("private_key", ""),
		"short key":             set("private_key", short),
		"key in hex":            set("private_key", strings.Repeat("ab", 32)),
		"key as a list":         set("private_key", []string{testKey("a")}),
		"MTU":                   set("mtu", 1420),
		"no MTU":                func(e, _ object) { delete(e, "mtu") },
		"other address":         set("address", []string{"10.5.0.3/32"}),
		"wide address":          set("address", []string{"10.5.0.2/16"}),
		"IPv6 address":          set("address", []string{"10.5.0.2/32", "fd00::2/128"}),
		"address as text":       set("address", "10.5.0.2/32"),
		"no address":            set("address", []string{}),
		"no peers":              func(e, _ object) { delete(e, "peers") },
		"empty peers":           set("peers", []any{}),
		"peer is no object":     set("peers", []any{"203.0.113.7"}),
		"two peers":             func(e, p object) { e["peers"] = []any{p, p} },
		"Server by name":        peer("address", "vn53.nordvpn.com"),
		"Server on IPv6":        peer("address", "2001:db8::1"),
		"no Server":             func(_, p object) { delete(p, "address") },
		"port":                  peer("port", 443),
		"no port":               func(_, p object) { delete(p, "port") },
		"no public key":         func(_, p object) { delete(p, "public_key") },
		"short public key":      peer("public_key", short),
		"pre-shared key":        peer("pre_shared_key", testKey("c")),
		"pre-shared key's file": peer("pre_shared_key_path", "/psk"),
		"reserved":              peer("reserved", []int{1, 2, 3}),
		"allowed IPv6":          peer("allowed_ips", []string{"0.0.0.0/0", "::/0"}),
		"fewer allowed":         peer("allowed_ips", []string{"10.0.0.0/8"}),
		"none allowed":          peer("allowed_ips", []string{}),
		"keepalive":             peer("persistent_keepalive_interval", 1),
		"no keepalive":          func(_, p object) { delete(p, "persistent_keepalive_interval") },
	} {
		var cfg object
		if err := json.Unmarshal(good, &cfg); err != nil {
			t.Fatal(err)
		}
		e := cfg["endpoints"].([]any)[0].(object)
		spoil(e, e["peers"].([]any)[0].(object))
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		err = check(data)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), testKey("a")) || strings.Contains(err.Error(), short) {
			t.Errorf("%s: the error holds a key: %v", name, err)
		}
		if p, err := Start("/nonexistent/sing-box", data, nil); p != nil || err == nil || !strings.Contains(err.Error(), "unsafe") {
			t.Errorf("%s: Start = %v, %v", name, p, err)
		}
	}
	// Both kinds at once.
	var cfg, other object
	json.Unmarshal(good, &cfg)
	json.Unmarshal(testConfig(t).Render(), &other)
	cfg["endpoints"] = append(cfg["endpoints"].([]any), other["endpoints"].([]any)...)
	if data, _ := json.Marshal(cfg); check(data) == nil {
		t.Error("two endpoints: accepted")
	}
}

func control(c object) object { return c["experimental"].(object)["clash_api"].(object) }

// Only `check`: it opens no connection.
func TestRealSingboxAcceptsConfig(t *testing.T) {
	bin := os.Getenv("PFARM_REAL_SINGBOX")
	if bin == "" {
		t.Skip("set PFARM_REAL_SINGBOX to a sing-box 1.14.2 binary to check the rendered config with it")
	}
	run := func(config []byte) (string, error) {
		cmd := exec.Command(bin, "check", "-c", "stdin")
		cmd.Env = []string{}
		cmd.Stdin = bytes.NewReader(config)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	config := testConfig(t).Render()
	if out, err := run(config); err != nil {
		t.Errorf("sing-box check: %v\n%s", err, out)
	}
	nord := nordConfig().Render()
	if out, err := run(nord); err != nil {
		t.Errorf("sing-box check of NordLynx: %v\n%s", err, out)
	}
	if out, err := run(bytes.Replace(nord, []byte(`"allowed_ips"`), []byte(`"allowed_ip"`), 1)); err == nil {
		t.Errorf("sing-box accepted a misspelt option of NordLynx\n%s", out)
	}
	// It does look inside the endpoint.
	if out, err := run(bytes.Replace(config, []byte(`"route_no_pull"`), []byte(`"route_no_pul"`), 1)); err == nil {
		t.Errorf("sing-box accepted a misspelt option\n%s", out)
	}
}

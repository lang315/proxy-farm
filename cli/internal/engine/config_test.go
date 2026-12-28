package engine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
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
	// It does look inside the endpoint.
	if out, err := run(bytes.Replace(config, []byte(`"route_no_pull"`), []byte(`"route_no_pul"`), 1)); err == nil {
		t.Errorf("sing-box accepted a misspelt option\n%s", out)
	}
}

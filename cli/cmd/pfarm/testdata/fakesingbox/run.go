package main

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// run is a sing-box without a tunnel: a working SOCKS5 and HTTP proxy and
// control API. A test tells it what to do through files beside the executable
// (see fakeports_test.go), because serve passes it no environment:
//
//	script/<server>  the behaviours of its successive runs, comma separated; the
//	                 last one repeats, and without the file every run is "ok"
//	runs             written here: one JSON line for each run
//	conns/<port>     written here: the Server behind an outgoing connection, by
//	                 its local port, so that the Exit IP service can tell
//
// Behaviours:
//
//	ok             the tunnel comes up at once
//	slow           ... once the test has created the file "go"
//	silent         the Server never answers
//	refused        the Server refuses the credentials
//	crash          exits with a fatal error that quotes the credentials
//	blind          the tunnel is up, but Exit IP lookups fail
//	dead           the tunnel is up and passes nothing
//	drop           ok until the test creates the file "drop", then like dead
//	reconnect      ... then the log says that the tunnel is up again
//	stubborn       ok, but ignores SIGINT
//	control-taken  another program has the port of the control API
//	port-taken     another program has the Port number
type config struct {
	Endpoints []struct {
		Type, Tag                  string
		Server, Username, Password string // OpenVPN
		PrivateKey                 string `json:"private_key"` // WireGuard
		Peers                      []struct{ Address string }
	}
	Inbounds []struct {
		Listen     string
		ListenPort int `json:"listen_port"`
		Users      []struct{ Username, Password string }
	}
	Experimental struct {
		ClashAPI struct {
			ExternalController string `json:"external_controller"`
			Secret             string
		} `json:"clash_api"`
	}
}

type fake struct {
	config
	dir, behaviour string
	server         string
}

// wireGuard says whether the tunnel is one: its log never tells whether it works.
func (f *fake) wireGuard() bool { return f.Endpoints[0].Type == "wireguard" }

// logf writes a line the way sing-box does on standard error, colours included.
func logf(level, format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s \x1b[36m%s\x1b[0m %s\n", time.Now().Format("-0700 2006-01-02 15:04:05"), level, fmt.Sprintf(format, args...))
}

func fatal(format string, args ...any) {
	logf("FATAL", format, args...)
	os.Exit(1)
}

func run() {
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt)
	// Tests kill serve on purpose; whatever a failed or interrupted one leaves
	// behind ends by itself.
	time.AfterFunc(2*time.Minute, func() { os.Exit(1) })
	f := fake{dir: filepath.Dir(os.Args[0])}
	if len(os.Args) != 4 || os.Args[2] != "-c" || os.Args[3] != "stdin" {
		fatal("unexpected arguments %q", os.Args[1:])
	}
	data, err := io.ReadAll(os.Stdin)
	if err == nil {
		err = json.Unmarshal(data, &f.config)
	}
	if err != nil {
		fatal("decode config at stdin: %v", err)
	}
	server := f.Endpoints[0].Server
	if f.wireGuard() {
		server = f.Endpoints[0].Peers[0].Address
	}
	f.server = server
	f.behaviour = f.next(server, data)
	in, controller := f.Inbounds[0], f.Experimental.ClashAPI.ExternalController
	address := net.JoinHostPort(in.Listen, strconv.Itoa(in.ListenPort))

	switch f.behaviour {
	case "control-taken":
		net.Listen("tcp", controller)
	case "port-taken":
		net.Listen("tcp", address)
	case "crash":
		if key := f.Endpoints[0].PrivateKey; f.wireGuard() {
			raw, _ := base64.StdEncoding.DecodeString(key)
			fatal("start service: endpoint/wireguard[ep]: key %s, private_key=%x rejected by %s", key, raw, server)
		}
		fatal("start service: username=%s password=%s rejected by %s", f.Endpoints[0].Username, f.Endpoints[0].Password, server)
	}
	control, err := net.Listen("tcp", controller)
	if err != nil {
		fatal("start service: start clash-server: external controller listen error: %v", err)
	}
	proxy, err := net.Listen("tcp", address)
	if err != nil {
		fatal("start service: start inbound/mixed[in]: %v", err)
	}
	go http.Serve(control, http.HandlerFunc(f.control))
	go func() {
		for {
			c, err := proxy.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	logf("INFO", "inbound/mixed[in]: tcp server started at %s", address)
	logf("INFO", "sing-box started (0.02s)")
	switch f.behaviour {
	case "silent":
	case "refused":
		logf("ERROR", "endpoint/openvpn-client[%s]: authentication failed: terminal", f.Endpoints[0].Tag)
	default:
		if f.wireGuard() {
			break
		}
		for f.behaviour == "slow" {
			if f.exists("go") {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		logf("INFO", "endpoint/openvpn-client[%s]: tunnel established to %s:1194 over udp", f.Endpoints[0].Tag, server)
		if f.behaviour == "reconnect" {
			go func() {
				for !f.exists("drop") {
					time.Sleep(10 * time.Millisecond)
				}
				logf("INFO", "endpoint/openvpn-client[%s]: tunnel re-established to %s:1194 over udp", f.Endpoints[0].Tag, server)
			}()
		}
	}
	for range interrupted {
		if f.behaviour != "stubborn" {
			os.Exit(0)
		}
	}
}

func (f *fake) exists(name string) bool {
	_, err := os.Stat(filepath.Join(f.dir, name))
	return err == nil
}

// dead says whether the tunnel passes nothing.
func (f *fake) dead() bool {
	switch f.behaviour {
	case "dead":
		return true
	case "drop":
		return f.exists("drop")
	case "silent":
		return f.wireGuard()
	case "slow":
		return f.wireGuard() && !f.exists("go")
	}
	return false
}

// next records this run and returns its behaviour.
func (f *fake) next(server string, config []byte) string {
	path := filepath.Join(f.dir, "runs")
	earlier, _ := os.ReadFile(path)
	n := strings.Count(string(earlier), `"server":"`+server+`"`)
	record := map[string]any{
		"server": server, "port": f.Inbounds[0].ListenPort, "control": f.Experimental.ClashAPI.ExternalController,
		"secret": f.Experimental.ClashAPI.Secret, "pid": os.Getpid(), "group": syscall.Getpgrp(), "at": time.Now().UnixMilli(),
		"args": os.Args[1:], "env": os.Environ(),
	}
	if f.wireGuard() {
		record["config"] = json.RawMessage(config)
	}
	line, _ := json.Marshal(record)
	log, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fatal("%v", err)
	}
	defer log.Close()
	log.Write(append(line, '\n'))
	script, err := os.ReadFile(filepath.Join(f.dir, "script", server))
	if err != nil {
		return "ok"
	}
	steps := strings.Split(string(script), ",")
	return steps[min(n, len(steps)-1)]
}

func (f *fake) control(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Header.Get("Authorization") != "Bearer "+f.Experimental.ClashAPI.Secret:
		w.WriteHeader(http.StatusUnauthorized)
	case r.URL.Path != "/proxies/"+f.Endpoints[0].Tag+"/delay" || r.URL.Query().Get("url") == "":
		w.WriteHeader(http.StatusNotFound)
	case f.dead():
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		io.WriteString(w, `{"delay":42}`)
	}
}

// dial connects to a target. It resolves only names under .test, all of them to
// this machine, and reaches nothing beyond it.
func (f *fake) dial(address string) (net.Conn, func(), error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, nil, err
	}
	if f.dead() || f.behaviour == "blind" {
		return nil, nil, errors.New("no route")
	}
	if ip := net.ParseIP(host); !strings.HasSuffix(host, ".test") && (ip == nil || !ip.IsLoopback()) {
		return nil, nil, errors.New("not a test address")
	}
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return nil, nil, err
	}
	name := filepath.Join(f.dir, "conns", strconv.Itoa(c.LocalAddr().(*net.TCPAddr).Port))
	if err := os.WriteFile(name, []byte(f.server), 0o600); err != nil {
		c.Close()
		return nil, nil, err
	}
	return c, func() { os.Remove(name); c.Close() }, nil
}

func (f *fake) allowed(user, password string) bool {
	for _, u := range f.Inbounds[0].Users {
		if u.Username == user && u.Password == password {
			return true
		}
	}
	return len(f.Inbounds[0].Users) == 0
}

func (f *fake) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	first, err := r.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 5 {
		f.socks(c, r)
		return
	}
	request, err := http.ReadRequest(r)
	if err != nil {
		return
	}
	login := &http.Request{Header: http.Header{"Authorization": {request.Header.Get("Proxy-Authorization")}}}
	if user, password, _ := login.BasicAuth(); !f.allowed(user, password) {
		io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	target := request.Host
	if request.Method != http.MethodConnect && request.URL.Port() == "" {
		target = net.JoinHostPort(request.URL.Hostname(), "80")
	}
	out, done, err := f.dial(target)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer done()
	if request.Method == http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	} else {
		request.URL = &url.URL{Path: request.URL.Path, RawQuery: request.URL.RawQuery}
		request.Header.Del("Proxy-Authorization")
		request.Close = true
		request.Write(out)
	}
	relay(c, r, out)
}

// socks serves one CONNECT of RFC 1928, with the password login of RFC 1929.
func (f *fake) socks(c net.Conn, r *bufio.Reader) {
	take := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return make([]byte, n)
		}
		return b
	}
	take(int(take(2)[1])) // the methods offered
	if len(f.Inbounds[0].Users) > 0 {
		c.Write([]byte{5, 2})
		user := string(take(int(take(2)[1])))
		password := string(take(int(take(1)[0])))
		if !f.allowed(user, password) {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	} else {
		c.Write([]byte{5, 0})
	}
	var host string
	switch take(4)[3] {
	case 1:
		host = net.IP(take(4)).String()
	case 3:
		host = string(take(int(take(1)[0])))
	case 4:
		host = net.IP(take(16)).String()
	}
	port := binary.BigEndian.Uint16(take(2))
	out, done, err := f.dial(net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer done()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	relay(c, r, out)
}

// relay ends when either side does.
func relay(client net.Conn, buffered io.Reader, out net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(out, buffered); done <- struct{}{} }()
	go func() { io.Copy(client, out); done <- struct{}{} }()
	<-done
}

package engine

import (
	"net"
	"testing"
)

// A foreign listener on any of these addresses would share or hide the port.
func TestPortFree(t *testing.T) {
	addresses := [][2]string{{"tcp4", "127.0.0.1:0"}, {"tcp4", "0.0.0.0:0"}, {"tcp", ":0"}}
	// With serve --listen 0.0.0.0, one on an interface would take its clients.
	if all := Addresses(); len(all) > 0 {
		addresses = append(addresses, [2]string{"tcp4", all[0] + ":0"})
	}
	for _, a := range addresses {
		l, err := net.Listen(a[0], a[1])
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		if PortFree(port) {
			t.Errorf("%v: port %d counts as free while in use", a, port)
		}
		l.Close()
		if !PortFree(port) {
			t.Errorf("%v: port %d counts as taken after closing", a, port)
		}
	}
}

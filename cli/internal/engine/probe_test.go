package engine

import (
	"net"
	"testing"
)

// A foreign listener on any of these addresses would share or hide the port.
func TestPortFree(t *testing.T) {
	for _, a := range [][2]string{{"tcp4", "127.0.0.1:0"}, {"tcp4", "0.0.0.0:0"}, {"tcp", ":0"}} {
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

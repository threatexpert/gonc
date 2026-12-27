package secure

import (
	"net"
	"testing"
)

type wrappedUDPConn struct {
	net.Conn
	read, write int
}

func (c *wrappedUDPConn) SetReadBuffer(n int) error  { c.read = n; return nil }
func (c *wrappedUDPConn) SetWriteBuffer(n int) error { c.write = n; return nil }

func TestConfigUDPConnReachesWrappedSocket(t *testing.T) {
	c := &wrappedUDPConn{}
	configUDPConn(c)
	if c.read != 512*1024 || c.write != 512*1024 {
		t.Fatalf("buffers = %d/%d, want both enlarged", c.read, c.write)
	}
}

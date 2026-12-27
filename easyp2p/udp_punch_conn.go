package easyp2p

import (
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	// The peer rebinds its socket when it commits; hold back application data
	// this long so it does not land in the socket being closed.
	udpPunchRebindGrace = 80 * time.Millisecond
	// Covers the rest of a peer's punching round (at least 8 one-second PINGs).
	udpPunchRepeatWindow = 10 * time.Second
	udpPunchRepeatMax    = time.Second
)

// punchedUDPConn is the connection returned by a bidirectional punch. The side
// that commits first cannot know whether its last handshake packet arrived, so
// it repeats that packet until the peer is heard from. Handshake packets that
// arrive late are never passed on as application data.
type punchedUDPConn struct {
	net.Conn
	base       []byte
	settled    chan struct{} // closed once nothing more needs repeating
	settleOnce sync.Once
}

// newPunchedUDPConn sends repeat at once and keeps resending it in the
// background. A nil repeat only filters handshake packets.
func newPunchedUDPConn(conn net.Conn, base, repeat []byte) *punchedUDPConn {
	c := &punchedUDPConn{Conn: conn, base: base, settled: make(chan struct{})}
	if repeat == nil {
		c.settle()
		return c
	}
	_, _ = conn.Write(repeat)
	go c.repeatUntilSettled(repeat)
	return c
}

func (c *punchedUDPConn) repeatUntilSettled(payload []byte) {
	defer c.settle()
	window := time.NewTimer(udpPunchRepeatWindow)
	defer window.Stop()
	for delay := udpPunchRebindGrace; ; delay = min(delay*3/2, udpPunchRepeatMax) {
		next := time.NewTimer(delay)
		select {
		case <-next.C:
			_, _ = c.Conn.Write(payload)
		case <-c.settled:
			next.Stop()
			return
		case <-window.C:
			next.Stop()
			return
		}
	}
}

func (c *punchedUDPConn) settle() {
	c.settleOnce.Do(func() { close(c.settled) })
}

func (c *punchedUDPConn) isSettled() bool {
	select {
	case <-c.settled:
		return true
	default:
		return false
	}
}

func (c *punchedUDPConn) Read(b []byte) (int, error) {
	for {
		n, err := c.Conn.Read(b)
		if err != nil {
			// A repeat can hit the peer's port while it is being rebound.
			if !c.isSettled() && errors.Is(err, syscall.ECONNREFUSED) {
				continue
			}
			return n, err
		}
		switch classifyUDPPunchPacket(b[:n], c.base, true) {
		case udpPunchPacketPing, udpPunchPacketPong:
			// The peer has not committed yet; keep repeating.
		case udpPunchPacketAck:
			c.settle()
		default:
			// Peers send application data only after committing.
			c.settle()
			return n, nil
		}
	}
}

func (c *punchedUDPConn) Close() error {
	c.settle()
	return c.Conn.Close()
}

// The secure layer enlarges the socket buffers through these.

func (c *punchedUDPConn) SetReadBuffer(bytes int) error {
	if u, ok := c.Conn.(*net.UDPConn); ok {
		return u.SetReadBuffer(bytes)
	}
	return errors.ErrUnsupported
}

func (c *punchedUDPConn) SetWriteBuffer(bytes int) error {
	if u, ok := c.Conn.(*net.UDPConn); ok {
		return u.SetWriteBuffer(bytes)
	}
	return errors.ErrUnsupported
}

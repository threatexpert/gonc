package easyp2p

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// dialPunchedPeer returns a UDP socket connected to a loopback peer.
func dialPunchedPeer(t *testing.T) (conn, peer *net.UDPConn) {
	t.Helper()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	conn, err = net.DialUDP("udp4", nil, peer.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, peer
}

func countPackets(t *testing.T, c *net.UDPConn, want []byte, d time.Duration) int {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(d)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	for n := 0; ; {
		k, _, err := c.ReadFromUDP(buf)
		if err != nil {
			return n
		}
		if bytes.Equal(buf[:k], want) {
			n++
		}
	}
}

func TestPunchedUDPConnRepeatsUntilPeerIsHeard(t *testing.T) {
	base := []byte("abcdefgh")
	_, _, ack := makeUDPPunchPackets(base, true)
	for name, reply := range map[string][]byte{"ack": ack, "application data": []byte("hello")} {
		t.Run(name, func(t *testing.T) {
			raw, peer := dialPunchedPeer(t)
			c := newPunchedUDPConn(raw, base, ack)
			defer c.Close()
			if n := countPackets(t, peer, ack, 600*time.Millisecond); n < 3 {
				t.Fatalf("got %d ACKs without a reply, want repeats", n)
			}

			go io.Copy(io.Discard, c)
			if _, err := peer.WriteToUDP(reply, raw.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			select {
			case <-c.settled:
			case <-time.After(2 * time.Second):
				t.Fatal("still repeating after the peer replied")
			}
			countPackets(t, peer, ack, 50*time.Millisecond) // drain one already in flight
			if n := countPackets(t, peer, ack, 1200*time.Millisecond); n != 0 {
				t.Fatalf("sent %d more ACKs after the peer replied", n)
			}
		})
	}
}

func TestPunchedUDPConnHidesHandshakePackets(t *testing.T) {
	base := []byte("abcdefgh")
	ping, pong, ack := makeUDPPunchPackets(base, true)
	raw, peer := dialPunchedPeer(t)
	c := newPunchedUDPConn(raw, base, nil)
	defer c.Close()

	// "abcdefgh4" has the handshake length and prefix but is application data.
	for _, p := range [][]byte{ping, ack, []byte("abcdefgh4"), pong, ack, []byte("data")} {
		if _, err := peer.WriteToUDP(p, raw.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 64)
	for _, want := range []string{"abcdefgh4", "data"} {
		if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("Read = %q, %v; want %q", buf[:n], err, want)
		}
	}
	if err := c.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("unexpected extra packet %q", buf[:n])
	}
}

func TestPunchedUDPConnCloseStopsRepeats(t *testing.T) {
	raw, _ := dialPunchedPeer(t)
	c := newPunchedUDPConn(raw, []byte("abcdefgh"), []byte("abcdefgh3"))
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if !c.isSettled() {
		t.Fatal("Close left the repeats running")
	}
}

// Losing the server's first ACKs must not leave only the server connected.
func TestUDPPunchBidiSurvivesLostAcks(t *testing.T) {
	for _, dropout := range []time.Duration{150 * time.Millisecond, 1500 * time.Millisecond} {
		t.Run(dropout.String(), func(t *testing.T) {
			t.Parallel()
			testBidiAckDropout(t, dropout)
		})
	}
}

func testBidiAckDropout(t *testing.T, dropout time.Duration) {
	const uid = "bidi-lost-acks"
	caps := []string{CapUDPBidiPunch}
	serverSess := &P2PSessionContext{LocalCaps: caps, RemoteCaps: caps}
	clientSess := &P2PSessionContext{LocalCaps: caps, RemoteCaps: caps}
	_, pong, ack := makeUDPPunchPackets([]byte(deriveKeyForPayload(uid, true)), true)

	// Each peer talks to its own side of a relay. Roles follow the addresses,
	// so pick ports until the two sides get different roles.
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	var serverSide, clientSide *net.UDPConn
	var serverInfo, clientInfo *P2PAddressInfo
	for try := 0; ; try++ {
		if try == 200 {
			t.Fatal("no address set gave the two sides different roles")
		}
		serverSide, clientSide = listen(), listen()
		a, b := reserveUDPAddrPair(t)
		serverInfo = loopbackUDPP2PInfo(a, serverSide.LocalAddr().String())
		clientInfo = loopbackUDPP2PInfo(b, clientSide.LocalAddr().String())
		if !SelectRole(serverInfo, serverSess) && SelectRole(clientInfo, clientSess) {
			break
		}
	}
	serverAddr, err := net.ResolveUDPAddr("udp4", serverInfo.LocalLAN)
	if err != nil {
		t.Fatal(err)
	}
	clientAddr, err := net.ResolveUDPAddr("udp4", clientInfo.LocalLAN)
	if err != nil {
		t.Fatal(err)
	}

	dropUntil := make(chan time.Time, 1)
	lostAcks := make(chan struct{}, 64)
	relay := func(from, to *net.UDPConn, dst *net.UDPAddr, drop func([]byte) bool) {
		buf := make([]byte, 2048)
		for {
			n, _, err := from.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !drop(buf[:n]) {
				_, _ = to.WriteToUDP(buf[:n], dst)
			}
		}
	}
	started := false
	go relay(clientSide, serverSide, serverAddr, func(p []byte) bool {
		if !started && bytes.Equal(p, pong) {
			started = true
			dropUntil <- time.Now().Add(dropout)
		}
		return false
	})
	var until time.Time
	go relay(serverSide, clientSide, clientAddr, func(p []byte) bool {
		select {
		case until = <-dropUntil:
		default:
		}
		if !time.Now().Before(until) {
			return false
		}
		if bytes.Equal(p, ack) {
			select {
			case lostAcks <- struct{}{}:
			default:
			}
		}
		return true
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	serverRes := make(chan traversalResult, 1)
	ready := newReadyLogWriter()
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", uid, serverInfo, serverSess, 0, nil, ready)
		serverRes <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()
	select {
	case <-ready.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server not ready")
	}
	client, _, _, err := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", uid, clientInfo, clientSess, 0, nil, io.Discard)
	if err != nil {
		t.Fatalf("client did not connect after lost ACKs: %v", err)
	}
	defer client.Close()
	server := <-serverRes
	if server.err != nil {
		t.Fatalf("server did not connect: %v", server.err)
	}
	defer server.conn.Close()
	if len(lostAcks) == 0 {
		t.Fatal("test dropped no ACKs")
	}

	// Late handshake packets must not show up as data in either direction.
	for _, c := range []struct {
		name     string
		from, to net.Conn
	}{{"client to server", client, server.conn}, {"server to client", server.conn, client}} {
		if _, err := c.from.Write([]byte(c.name)); err != nil {
			t.Fatal(err)
		}
		_ = c.to.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, err := c.to.Read(buf)
		if err != nil || string(buf[:n]) != c.name {
			t.Fatalf("%s: Read = %q, %v", c.name, buf[:n], err)
		}
	}
}

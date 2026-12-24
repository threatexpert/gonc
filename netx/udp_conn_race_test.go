package netx

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestBoundUDPConnRejectsRebuildAfterClose(t *testing.T) {
	for _, keepOpen := range []bool{false, true} {
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer sock.Close()
		addr := sock.LocalAddr().(*net.UDPAddr)
		b := NewBoundUDPConn(sock, "", keepOpen)
		b.Close()
		rebuilt, err := b.Rebuild()
		if rebuilt != nil {
			rebuilt.Close()
		}
		if rebuilt != nil || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("keepOpen=%t: Rebuild after Close = (%v, %v), want (nil, net.ErrClosed)", keepOpen, rebuilt, err)
		}
		if keepOpen {
			if err := sock.SetDeadline(time.Time{}); err != nil {
				t.Fatalf("shared socket was closed: %v", err)
			}
		} else {
			check, err := net.ListenUDP("udp4", addr)
			if err != nil {
				t.Fatalf("port still occupied after Close: %v", err)
			}
			check.Close()
		}
	}
}

func TestBoundUDPConnCloseDuringRebuild(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	b := NewBoundUDPConn(sock, "", false)
	started := make(chan struct{})
	b.SetRebuildListener(func(network string, addr *net.UDPAddr) (*net.UDPConn, error) {
		close(started)
		<-b.closeChan // Hold the rebuild until Close has started.
		return net.ListenUDP(network, addr)
	})
	closed := make(chan struct{})
	go func() {
		<-started
		b.Close()
		close(closed)
	}()
	rebuilt, err := b.Rebuild()
	<-closed
	if err != nil {
		t.Fatal(err)
	}
	defer rebuilt.Close()
	if err := rebuilt.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("replacement socket still open after Close: %v", err)
	}
}

func TestBoundUDPConnConcurrentRebuildAndAccess(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	uconn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}

	b := NewBoundUDPConn(uconn, peer.LocalAddr().String(), false)
	b.SetSupportRebuild(true)
	b.SetIdleTimeout(5 * time.Second)
	defer b.Close()

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Peer echoes packets to keep Read active.
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 128)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, addr, err := peer.ReadFromUDP(buf)
			if err == nil && n > 0 {
				_, _ = peer.WriteToUDP(buf[:n], addr)
			}
		}
	}()

	// Concurrent reader
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 128)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_, _ = b.Read(buf)
		}
	}()

	// Concurrent writer + metadata readers/writers
	wg.Add(1)
	go func() {
		defer wg.Done()
		peerStr := peer.LocalAddr().String()
		for i := 0; i < 40; i++ {
			_ = b.SetRemoteAddr(peerStr)
			_ = b.RemoteAddr()
			_ = b.LocalAddr()
			_ = b.GetLastPacketRemoteAddr()
			_, _ = b.Write([]byte("ping"))
			_ = b.SetWriteDeadline(time.Now().Add(time.Second))
			time.Sleep(5 * time.Millisecond)
		}
	}()

	// Concurrent rebuilds
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 3; i++ {
			time.Sleep(40 * time.Millisecond)
			_, _ = b.Rebuild()
		}
	}()

	time.Sleep(300 * time.Millisecond)
	close(stop)
	_ = b.Close()
	wg.Wait()
}

func TestConnFromPacketConnConcurrentReadWriteNameAddr(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()

	c, err := NewConnFromPacketConn(local, true, "example.invalid:9999")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = local.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 64)
		_, _ = c.Read(buf)
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = c.RemoteAddr()
			_, _ = c.Write([]byte("x"))
		}
	}()

	_, _ = peer.WriteToUDP([]byte("reply"), local.LocalAddr().(*net.UDPAddr))
	wg.Wait()
}

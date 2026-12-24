package netx

import (
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type blockingFrameTransport struct {
	writeStarted chan struct{}
	closed       chan struct{}
	startOnce    sync.Once
	closeOnce    sync.Once
}

func newBlockingFrameTransport() *blockingFrameTransport {
	return &blockingFrameTransport{
		writeStarted: make(chan struct{}),
		closed:       make(chan struct{}),
	}
}

func (c *blockingFrameTransport) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.ErrClosedPipe
}

func (c *blockingFrameTransport) Write([]byte) (int, error) {
	c.startOnce.Do(func() { close(c.writeStarted) })
	<-c.closed
	return 0, io.ErrClosedPipe
}

func (c *blockingFrameTransport) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func TestFramedConnCloseWriteKeepsMonotonicTime(t *testing.T) {
	// synctest's virtual clock omits the monotonic reading, so use real time here.
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	conn := NewFramedConn(local, local)
	go io.Copy(io.Discard, peer)
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// Round(0) strips the monotonic reading, just like a UnixNano round trip.
	if ts := conn.writeCloseTime.Load(); ts == nil || *ts == ts.Round(0) {
		t.Fatal("CloseWrite lost the monotonic clock reading")
	}
}

func TestFramedConnConcurrentCloseWaitsForGracePeriod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := net.Pipe()
		defer local.Close()
		defer peer.Close()
		conn := NewFramedConn(local, local)

		start := time.Now()
		writeDone := make(chan error, 1)
		go func() { writeDone <- conn.CloseWrite() }()
		synctest.Wait() // CloseWrite is blocked sending the EOF frame.
		closeDone := make(chan error, 1)
		go func() { closeDone <- conn.Close() }()
		synctest.Wait()

		var frame [2]byte
		if _, err := io.ReadFull(peer, frame[:]); err != nil || frame != [2]byte{} {
			t.Fatalf("EOF frame = %v, err = %v", frame, err)
		}
		if err := <-writeDone; err != nil {
			t.Fatal(err)
		}
		if err := <-closeDone; err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 1500*time.Millisecond {
			t.Fatalf("graceful close took %v, want 1.5s", elapsed)
		}
	})
}

func TestFramedConnCloseSkipsGracefulWaitWhenDisabled(t *testing.T) {
	transport := newBlockingFrameTransport()
	conn := NewFramedConnWithOptions(transport, transport, FramedConnOptions{
		DisableGracefulClose: true,
	})

	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("payload"))
		writeDone <- err
	}()

	select {
	case <-transport.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("write did not reach the blocking transport")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- conn.Close() }()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close() error: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Close() waited for writeMu despite DisableGracefulClose")
	}

	select {
	case err := <-writeDone:
		if !isClosedFrameWriteError(err) {
			t.Fatalf("blocked Write() error = %v, want closed connection error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked Write() did not exit after Close()")
	}
}

func isClosedFrameWriteError(err error) bool {
	return err != nil && (err == io.ErrClosedPipe || err == net.ErrClosed)
}

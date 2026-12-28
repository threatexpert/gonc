package easyp2p

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v2/netx"
)

func TestUDPPunchReadErrorsReturnImmediatelyAndAreCounted(t *testing.T) {
	stats := &udpPunchStats{}
	failures := []error{
		syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EINTR,
		syscall.EAGAIN, syscall.ENOBUFS, syscall.EHOSTUNREACH,
		os.ErrDeadlineExceeded, net.ErrClosed, syscall.EBADF,
		os.ErrPermission, errors.New("unknown read failure"),
		&net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED},
	}
	for _, want := range failures {
		calls, closes := 0, 0
		receiver := newUDPPunchReceiver(stats, func() { closes++ })
		_, err := readUDPPunchPacket(context.Background(), receiver, func([]byte) (int, error) {
			calls++
			return 0, want
		}, make([]byte, 32))
		if err != want || calls != 1 || receiver.active.Load() || closes != 1 {
			t.Fatalf("err=%v want=%v reads=%d active=%v closes=%d", err, want, calls, receiver.active.Load(), closes)
		}
		receiver.finish()
		if closes != 1 {
			t.Fatal("receiver closed twice")
		}
	}
	if stats.readErrors != len(failures) || stats.exits != len(failures) || stats.active != 0 || stats.first != failures[0] {
		t.Fatal(stats.summary())
	}
}

func TestUDPPunchReadSuccessKeepsReceiverActive(t *testing.T) {
	stats := &udpPunchStats{}
	receiver := newUDPPunchReceiver(stats, nil)
	defer receiver.finish()
	buf := make([]byte, 32)
	n, err := readUDPPunchPacket(context.Background(), receiver, func(buf []byte) (int, error) {
		return copy(buf, "punch"), nil
	}, buf)
	if err != nil || string(buf[:n]) != "punch" || !receiver.active.Load() || stats.readErrors != 0 || stats.exits != 0 {
		t.Fatalf("n=%d err=%v stats=%s", n, err, stats.summary())
	}
}

func TestUDPPunchNormalShutdownIsNotReadFailure(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		stats := &udpPunchStats{}
		receiver := newUDPPunchReceiver(stats, nil)
		ctx, cancel := context.WithCancel(context.Background())
		if deadline {
			cancel()
			ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		} else {
			cancel()
		}
		_, err := readUDPPunchPacket(ctx, receiver, func([]byte) (int, error) {
			t.Fatal("read after cancellation")
			return 0, nil
		}, make([]byte, 32))
		cancel()
		receiver.finish()
		if err == nil || !strings.Contains(stats.summary(), "read_exits=0; read_errors=0;") {
			t.Fatal(stats.summary())
		}
	}
}

func TestUDPPunchReadRealClosedSocketRetiresReceiver(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	stats := &udpPunchStats{}
	receiver := newUDPPunchReceiver(stats, func() { conn.Close() })
	conn.Close()
	_, err = readUDPPunchPacket(context.Background(), receiver, conn.Read, make([]byte, 32))
	if !errors.Is(err, net.ErrClosed) || receiver.active.Load() || stats.exits != 1 {
		t.Fatalf("err=%v active=%v stats=%s", err, receiver.active.Load(), stats.summary())
	}
}

func TestUDPPunchSocketDeadlineIsNormal(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	stats := &udpPunchStats{}
	receiver := newUDPPunchReceiver(stats, func() { conn.Close() })
	defer receiver.finish()
	deadline := time.Now().Add(50 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	_, err = readUDPPunchPacket(ctx, receiver, conn.Read, make([]byte, 32))
	if err == nil || stats.readErrors != 0 || stats.exits != 0 {
		t.Fatalf("normal batch deadline treated as failure: %v; %s", err, stats.summary())
	}
}

func TestUDPPunchFailureCounters(t *testing.T) {
	stats := &udpPunchStats{}
	stats.noteSend(nil)
	stats.noteSend(syscall.ENETUNREACH)
	stats.noteBindError(os.ErrPermission)
	if !strings.Contains(stats.summary(), "sent=1; failed=1; bind_failed=1;") || stats.first != syscall.ENETUNREACH {
		t.Fatal(stats.summary())
	}
}

func TestUDPPunchFailureReturnsDiagnosticsWithoutExtraLogs(t *testing.T) {
	t.Setenv("ROLE_DEBUG", "S")
	local, remote := reserveUDPAddrPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	logs := &udpPunchTestLog{batches: make(chan string, 1)}
	conn, _, _, err := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", "failure-diagnostics", loopbackUDPP2PInfo(local, remote), &P2PSessionContext{}, 0, nil, logs)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v", err)
	}
	for _, field := range []string{"P2P UDP hole punching failed:", "sent=", "failed=", "bind_failed=", "receivers=", "read_exits=0", "read_errors=0", "first_error="} {
		if !strings.Contains(err.Error(), field) {
			t.Fatalf("missing %q in %v", field, err)
		}
	}
	logs.mu.Lock()
	defer logs.mu.Unlock()
	if strings.Contains(logs.text.String(), "read_errors=") || strings.Contains(logs.text.String(), "first_error=") {
		t.Fatalf("diagnostics logged separately: %s", logs.text.String())
	}
}

type udpPunchTestLog struct {
	mu      sync.Mutex
	text    strings.Builder
	batches chan string
}

func (l *udpPunchTestLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.text.Write(p)
	l.mu.Unlock()
	if strings.Contains(string(p), "Random Src Ports") {
		select {
		case l.batches <- string(p):
		default:
		}
	}
	return len(p), nil
}

func TestUDPPunchRetainsEarlierBatchAndPreservesLogs(t *testing.T) {
	for _, role := range []string{"C", "S"} {
		t.Run(role, func(t *testing.T) { testUDPPunchRetainsEarlierBatch(t, role) })
	}
}

func testUDPPunchRetainsEarlierBatch(t *testing.T, role string) {
	t.Setenv("ROLE_DEBUG", role)
	oldCount, oldTTL := PunchingRandomPortCount, PunchingShortTTL
	PunchingRandomPortCount, PunchingShortTTL = 2, 5
	t.Cleanup(func() { PunchingRandomPortCount, PunchingShortTTL = oldCount, oldTTL })
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, _ := reserveUDPAddrPair(t)
	info := loopbackUDPP2PInfo(local, peer.LocalAddr().String())
	info.LocalNAT, info.LocalNATType = "198.51.100.1:12345", "symm"
	packets := make(chan *net.UDPAddr, 32)
	go func() {
		buf := make([]byte, 64)
		for {
			_, addr, err := peer.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case packets <- addr:
			default:
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result := make(chan traversalResult, 1)
	logs := &udpPunchTestLog{batches: make(chan string, 4)}
	go runUDPTraversal(ctx, info, logs, result)
	consumed := false
	defer func() {
		cancel()
		if !consumed {
			select {
			case got := <-result:
				if got.conn != nil {
					got.conn.Close()
				}
			case <-time.After(2 * time.Second):
				t.Error("traversal failed to stop")
			}
		}
	}()
	readBatch := func(ttl string) map[int]*net.UDPAddr {
		t.Helper()
		select {
		case line := <-logs.batches:
			if !strings.Contains(line, "TTL="+ttl+"; total=2\n") {
				t.Fatalf("log format/TTL changed: %s", line)
			}
		case <-ctx.Done():
			t.Fatal("missing batch")
		}
		ports := make(map[int]*net.UDPAddr)
		for len(ports) < 2 {
			select {
			case addr := <-packets:
				if addr.String() != local {
					ports[addr.Port] = addr
				}
			case <-ctx.Done():
				t.Fatal("missing packets")
			}
		}
		return ports
	}
	firstTTL, secondTTL := "7", "9"
	if role == "S" {
		firstTTL, secondTTL = "64", "64"
	}
	first := readBatch(firstTTL)
	// The old five-second receive deadline must no longer release these ports.
	time.Sleep(5500 * time.Millisecond)
	for _, addr := range first {
		guard, err := net.ListenUDP("udp4", addr)
		if err == nil {
			guard.Close()
			t.Fatal("source socket closed before the round ended")
		}
	}
	second := readBatch(secondTTL)
	for port := range second {
		if first[port] != nil {
			t.Fatal("old socket reused")
		}
	}
	// Respond only to an earlier batch after the new batch has started.
	var selected *net.UDPAddr
	for _, addr := range first {
		selected = addr
		if _, err := peer.WriteToUDP([]byte(deriveKeyForPayload("udp-context-test", true)), addr); err != nil {
			t.Fatal(err)
		}
		break
	}
	select {
	case got := <-result:
		consumed = true
		if got.err != nil || got.conn == nil {
			t.Fatalf("retained first batch failed: %v", got.err)
		}
		defer got.conn.Close()
		if got.conn.LocalAddr().String() != selected.String() {
			t.Fatalf("selected %s, want earlier port %s", got.conn.LocalAddr(), selected)
		}
		for _, batch := range []map[int]*net.UDPAddr{first, second} {
			for _, addr := range batch {
				if addr.Port == selected.Port {
					continue
				}
				guard, err := net.ListenUDP("udp4", addr)
				if err != nil {
					t.Fatalf("unused source socket leaked after success: %v", err)
				}
				guard.Close()
			}
		}
		// Pool cleanup must not close the replacement business connection.
		if _, err := peer.WriteToUDP([]byte("business-data"), selected); err != nil {
			t.Fatal(err)
		}
		got.conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 64)
		n, err := got.conn.Read(buf)
		if err != nil || string(buf[:n]) != "business-data" {
			t.Fatalf("connection handoff: %q, %v", buf[:n], err)
		}
	case <-ctx.Done():
		t.Fatal("retained source port did not establish connection")
	}
	logs.mu.Lock()
	output := logs.text.String()
	logs.mu.Unlock()
	for _, field := range []string{"fixed=", "refresh=", "receivers=", "read_errors=", "first_error="} {
		if strings.Contains(output, field) {
			t.Fatalf("diagnostics leaked into normal logs: %s", output)
		}
	}
}

func TestUDPPunchReceiverPoolCapsAt900AndEvictsOldest(t *testing.T) {
	pool := &udpPunchReceiverPool{}
	defer pool.close()
	stats := &udpPunchStats{}
	var receivers []*udpPunchReceiver
	closed := make([]int, 1100)
	open, peak := 0, 0
	for i := range closed {
		r, err := pool.add(context.Background(), func() (*udpPunchReceiver, error) {
			open++
			if open > peak {
				peak = open
			}
			return newUDPPunchReceiver(stats, func() { open--; closed[i]++ }), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		receivers = append(receivers, r)
	}
	if open != 900 || peak != 900 || stats.active != 900 || len(pool.receivers) != 900 {
		t.Fatalf("open=%d peak=%d pool=%d stats=%s", open, peak, len(pool.receivers), stats.summary())
	}
	for i, r := range receivers {
		if r.active.Load() != (i >= 200) {
			t.Fatalf("candidate %d has incorrect eviction state", i)
		}
	}
	pool.close()
	pool.close()
	for i, count := range closed {
		if count != 1 {
			t.Fatalf("candidate %d closed %d times", i, count)
		}
	}
	if open != 0 || stats.active != 0 || stats.readErrors != 0 {
		t.Fatal(stats.summary())
	}
}

func TestUDPPunchReceiverPoolReusesFailedSlotsAndProtectsWinner(t *testing.T) {
	pool := &udpPunchReceiverPool{}
	defer pool.close()
	stats := &udpPunchStats{}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	create := func() (*udpPunchReceiver, error) { return newUDPPunchReceiver(stats, nil), nil }
	var receivers []*udpPunchReceiver
	for range 900 {
		r, err := pool.add(ctx, create)
		if err != nil {
			t.Fatal(err)
		}
		receivers = append(receivers, r)
	}
	readErr := errors.New("read failed")
	_, err := readUDPPunchPacket(ctx, receivers[500], func([]byte) (int, error) { return 0, readErr }, nil)
	if err != readErr {
		t.Fatal(err)
	}
	if _, err := pool.add(ctx, create); err != nil {
		t.Fatal(err)
	}
	if !receivers[0].active.Load() || receivers[500].active.Load() || stats.active != 900 {
		t.Fatalf("valid oldest receiver evicted instead of using failed slot: %s", stats.summary())
	}
	if pool.selectReceiver(ctx, receivers[500], stop) || ctx.Err() != nil {
		t.Fatal("failed receiver selected")
	}
	if !pool.selectReceiver(ctx, receivers[0], stop) {
		t.Fatal("valid winner rejected")
	}
	_, err = pool.add(ctx, func() (*udpPunchReceiver, error) {
		t.Fatal("created a new socket after selecting the winner")
		return nil, nil
	})
	if !errors.Is(err, context.Canceled) || !receivers[0].active.Load() {
		t.Fatal("winner closed before its acknowledgement completed")
	}
	pool.close()
	_, err = pool.add(context.Background(), create)
	if !errors.Is(err, context.Canceled) || stats.active != 0 || stats.readErrors != 1 {
		t.Fatalf("err=%v stats=%s", err, stats.summary())
	}
}

func TestUDPPunchReceiverPoolEvictionUnblocksReadWithoutErrorCount(t *testing.T) {
	pool := &udpPunchReceiverPool{}
	defer pool.close()
	stats := &udpPunchStats{}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r, err := pool.add(context.Background(), func() (*udpPunchReceiver, error) {
		return newUDPPunchReceiver(stats, func() { conn.Close() }), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readUDPPunchPacket(context.Background(), r, conn.Read, make([]byte, 32))
		done <- err
	}()
	for range 900 {
		if _, err := pool.add(context.Background(), func() (*udpPunchReceiver, error) {
			return newUDPPunchReceiver(stats, nil), nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("evicted read error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("evicted receiver is still reading")
	}
	if stats.readErrors != 0 || stats.exits != 0 {
		t.Fatal(stats.summary())
	}
}

func TestUDPPunchRetainedSocketsCloseOnCancellation(t *testing.T) {
	for _, reason := range []string{"cancel", "deadline"} {
		t.Run(reason, func(t *testing.T) { testUDPPunchRetainedSocketsClose(t, reason) })
	}
}

func testUDPPunchRetainedSocketsClose(t *testing.T, reason string) {
	t.Setenv("ROLE_DEBUG", "C")
	oldCount := PunchingRandomPortCount
	PunchingRandomPortCount = 2
	t.Cleanup(func() { PunchingRandomPortCount = oldCount })
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, _ := reserveUDPAddrPair(t)
	info := loopbackUDPP2PInfo(local, peer.LocalAddr().String())
	info.LocalNAT, info.LocalNATType = "198.51.100.1:12345", "symm"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan traversalResult, 1)
	go runUDPTraversal(ctx, info, &udpPunchTestLog{}, result)
	peer.SetReadDeadline(time.Now().Add(6 * time.Second))
	ports := make(map[int]*net.UDPAddr)
	for len(ports) < 2 {
		_, addr, err := peer.ReadFromUDP(make([]byte, 64))
		if err != nil {
			t.Fatal(err)
		}
		if addr.String() != local {
			ports[addr.Port] = addr
		}
	}
	wantErr := context.DeadlineExceeded
	if reason == "cancel" {
		cancel()
		wantErr = context.Canceled
	}
	select {
	case got := <-result:
		if got.conn != nil {
			got.conn.Close()
		}
		if !errors.Is(got.err, wantErr) {
			t.Fatalf("traversal error = %v", got.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("traversal did not stop")
	}
	for _, addr := range ports {
		guard, err := net.ListenUDP("udp4", addr)
		if err != nil {
			t.Fatalf("retained socket leaked on cancellation: %v", err)
		}
		guard.Close()
	}
}

func TestCreateUDPConnFromAddrRetriesTransientAddrInUse(t *testing.T) {
	holder, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	laddr := holder.LocalAddr().(*net.UDPAddr)

	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		holder.Close()
		t.Fatal(err)
	}
	defer peer.Close()

	// Release the occupied local UDP port mid-backoff to simulate transient OS port release delay.
	releaseDone := make(chan struct{})
	go func() {
		defer close(releaseDone)
		time.Sleep(45 * time.Millisecond)
		_ = holder.Close()
	}()
	defer func() {
		_ = holder.Close()
		<-releaseDone
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var logs bytes.Buffer
	conn, err := createUDPConnFromAddr(ctx, laddr, peer.LocalAddr(), false, nil, &logs)
	if err != nil {
		t.Fatalf("createUDPConnFromAddr failed after transient addr-in-use: %v", err)
	}
	defer conn.Close()

	if !strings.Contains(logs.String(), "UDP rebind") || !strings.Contains(logs.String(), "succeeded after") {
		t.Fatalf("expected rebind retry diagnostic log, got: %q", logs.String())
	}

	if conn.LocalAddr().String() != laddr.String() {
		t.Fatalf("local addr = %s, want %s", conn.LocalAddr(), laddr)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write rebound UDP conn: %v", err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	n, from, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("peer read failed: %v", err)
	}
	if string(buf[:n]) != "ping" || from.String() != laddr.String() {
		t.Fatalf("peer got %q from %s, want %q from %s", string(buf[:n]), from, "ping", laddr)
	}
}

func TestCreateUDPConnFromAddrStopsRetryOnContextCancel(t *testing.T) {
	holder, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	laddr := holder.LocalAddr().(*net.UDPAddr)

	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	conn, err := createUDPConnFromAddr(ctx, laddr, peer.LocalAddr(), false, nil, nil)
	if conn != nil {
		conn.Close()
		t.Fatalf("expected bind failure on canceled context, got conn %s", conn.LocalAddr())
	}
	if !netx.IsAddrInUseError(err) {
		t.Fatalf("expected addr-in-use error, got: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("canceled context still waited %v", elapsed)
	}
}

func TestCreateUDPConnFromAddrReuseFallbackDiagnostics(t *testing.T) {
	oldDelays := udpRebindRetryDelays
	udpRebindRetryDelays = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { udpRebindRetryDelays = oldDelays })

	holder, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	laddr := holder.LocalAddr().(*net.UDPAddr)
	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}

	// Capture a real OS addr-in-use error so this test exercises netx.IsAddrInUseError on both Windows and Unix.
	_, addrInUseErr := dialUDPConnFromAddr(laddr, raddr, false, false, nil)
	if !netx.IsAddrInUseError(addrInUseErr) {
		t.Fatalf("expected real addr-in-use error, got: %v", addrInUseErr)
	}

	t.Run("fallback_succeeds", func(t *testing.T) {
		var logs bytes.Buffer
		c1, c2 := net.Pipe()
		defer c2.Close()

		conn, err := createUDPConnFromAddrWithDial(context.Background(), laddr, raddr, false, nil, &logs,
			func(la, ra *net.UDPAddr, forcelyBind, reuseAddr bool, session *P2PSessionContext) (net.Conn, error) {
				if reuseAddr {
					return c1, nil
				}
				return nil, addrInUseErr
			},
		)
		if err != nil {
			t.Fatalf("expected SO_REUSEADDR fallback to succeed, got: %v", err)
		}
		defer conn.Close()
		if !strings.Contains(logs.String(), "succeeded via SO_REUSEADDR fallback") {
			t.Fatalf("missing fallback success log: %q", logs.String())
		}
	})

	t.Run("fallback_failure_preserves_error_and_logs", func(t *testing.T) {
		var logs bytes.Buffer
		fallbackErr := fmt.Errorf("DialUDP failed: %w", syscall.EACCES)

		conn, err := createUDPConnFromAddrWithDial(context.Background(), laddr, raddr, false, nil, &logs,
			func(la, ra *net.UDPAddr, forcelyBind, reuseAddr bool, session *P2PSessionContext) (net.Conn, error) {
				if reuseAddr {
					return nil, fallbackErr
				}
				return nil, addrInUseErr
			},
		)
		if conn != nil {
			conn.Close()
			t.Fatal("expected fallback failure")
		}
		if !netx.IsAddrInUseError(err) || !errors.Is(err, syscall.EACCES) {
			t.Fatalf("returned error must preserve both original and fallback errors, got: %v", err)
		}
		if !strings.Contains(logs.String(), "SO_REUSEADDR fallback failed") {
			t.Fatalf("missing fallback failure log: %q", logs.String())
		}
	})
}

func TestGenerateUniqueRandomPortsDeduplicatesAcrossBatches(t *testing.T) {
	used := map[int]struct{}{52694: {}}
	seen := map[int]struct{}{52694: {}}
	for batch := 0; batch < 4; batch++ {
		ports := generateUniqueRandomPorts(600, used)
		if len(ports) != 600 {
			t.Fatalf("batch %d len = %d, want 600", batch, len(ports))
		}
		for _, p := range ports {
			if p < 1024 || p >= 65535 {
				t.Fatalf("port %d out of range", p)
			}
			if _, dup := seen[p]; dup {
				t.Fatalf("batch %d returned duplicate port %d", batch, p)
			}
			seen[p] = struct{}{}
		}
	}
}

func TestTCPRandomPunchMaxRounds(t *testing.T) {
	if got := tcpRandomPunchMaxRounds(false, "easy", "easy"); got != 2 {
		t.Fatalf("WAN easy-vs-easy max rounds = %d, want 2", got)
	}
	for _, tc := range [][2]string{{"easy", "hard"}, {"hard", "easy"}, {"hard", "hard"}, {"easy", "symm"}} {
		if got := tcpRandomPunchMaxRounds(false, tc[0], tc[1]); got != 3 {
			t.Fatalf("%s vs %s max rounds = %d, want 3", tc[0], tc[1], got)
		}
	}
}

func TestPaceUDPPunchBurstCancelsPromptly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if paceUDPPunchBurst(ctx, udpPunchPaceBatch) {
		t.Fatal("expected canceled context to stop burst pacing")
	}
}

func TestUDPRDPBatchWaitAbsorbsPacingDuration(t *testing.T) {
	if got := udpRDPBatchWait(3*time.Second, 375*time.Millisecond); got != 2625*time.Millisecond {
		t.Fatalf("udpRDPBatchWait(3s, 375ms) = %s, want 2625ms", got)
	}
	if got := udpRDPBatchWait(3*time.Second, 3*time.Second); got != 0 {
		t.Fatalf("udpRDPBatchWait(3s, 3s) = %s, want 0", got)
	}
	if got := udpRDPBatchWait(3*time.Second, 4*time.Second); got != 0 {
		t.Fatalf("udpRDPBatchWait(3s, 4s) = %s, want 0", got)
	}
}

func TestUDPEasyEasyPreOpenAndShiftTTL(t *testing.T) {
	// Default baseTTL=5:
	// Client: 3, 5, 5, 64, 64
	// Server: 3, 5, 64, 64, 64
	wantClient := []int{3, 5, 5, 64, 64}
	wantServer := []int{3, 5, 64, 64, 64}
	for i := range wantClient {
		if got := udpEasyEasyPreOpenTTL(5, i, true); got != wantClient[i] {
			t.Fatalf("client pre-open step %d = %d, want %d", i, got, wantClient[i])
		}
		if got := udpEasyEasyPreOpenTTL(5, i, false); got != wantServer[i] {
			t.Fatalf("server pre-open step %d = %d, want %d", i, got, wantServer[i])
		}
	}

	// Custom smaller baseTTL=2 is not raised above baseTTL on step 0.
	if got := udpEasyEasyPreOpenTTL(2, 0, true); got != 2 {
		t.Fatalf("baseTTL=2 step 0 = %d, want 2", got)
	}
	// Explicit full TTL=64 stays 64 throughout.
	if got := udpEasyEasyPreOpenTTL(64, 0, true); got != 64 {
		t.Fatalf("baseTTL=64 step 0 = %d, want 64", got)
	}

	// Shifted +100 port TTL (steps 4..8):
	// Client: 7, 7, 7, 64, 64
	// Server: 7, 7, 64, 64, 64
	wantShiftClient := []int{7, 7, 7, 64, 64}
	wantShiftServer := []int{7, 7, 64, 64, 64}
	for idx := range wantShiftClient {
		step := 4 + idx
		if got := udpEasyShiftTTL(5, step, true); got != wantShiftClient[idx] {
			t.Fatalf("client shift step %d = %d, want %d", step, got, wantShiftClient[idx])
		}
		if got := udpEasyShiftTTL(5, step, false); got != wantShiftServer[idx] {
			t.Fatalf("server shift step %d = %d, want %d", step, got, wantShiftServer[idx])
		}
	}
	if got := udpEasyShiftTTL(64, 4, true); got != 64 {
		t.Fatalf("shift baseTTL=64 step 4 = %d, want 64", got)
	}

	// A server told not to use short TTLs stays silent until its full-TTL phase.
	for step, want := range []int{0, 0, 64, 64} {
		if got := udpEasyEasyPreOpenTTL(64, step, false); got != want {
			t.Fatalf("server baseTTL=64 step %d = %d, want %d", step, got, want)
		}
		if got := udpEasyShiftTTL(64, 4+step, false); got != want {
			t.Fatalf("server shift baseTTL=64 step %d = %d, want %d", 4+step, got, want)
		}
	}
}

func TestUDPPreOpenBaseTTL(t *testing.T) {
	for _, tc := range []struct {
		clientTTL, shortTTL int
		isClient            bool
		want                int
	}{
		{5, 5, true, 5},
		{10, 5, true, 10}, // multi-exit client
		{64, 64, true, 64},
		{64, 5, false, 5},
		{64, 32, false, udpServerPreOpenMaxTTL},
		{64, 64, false, 64},
	} {
		if got := udpPreOpenBaseTTL(tc.clientTTL, tc.shortTTL, tc.isClient); got != tc.want {
			t.Errorf("udpPreOpenBaseTTL(%d, %d, %v) = %d, want %d", tc.clientTTL, tc.shortTTL, tc.isClient, got, tc.want)
		}
	}
}

func TestAutoP2PUDPEasyPreOpenSchedule(t *testing.T) {
	for _, tc := range []struct {
		name, role       string
		shortTTL, exits  int
		want, wantAbsent string
		firstAfter       time.Duration
	}{
		{"multi_exit_client_keeps_ttl_10", "C", 5, 2, "Sent PING(TTL=10)", "Sent PING(TTL=5)", 0},
		{"server_with_full_ttl_waits_2s", "S", 64, 1, "Sent PING(TTL=64)", "", 1900 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ROLE_DEBUG", tc.role)
			t.Setenv("GONC_NO_LAN_PROBE", "1")
			oldTTL := PunchingShortTTL
			PunchingShortTTL = tc.shortTTL
			t.Cleanup(func() { PunchingShortTTL = oldTTL })

			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			port := strconv.Itoa(reserveFreeShiftedUDPPort(t, "127.0.0.1"))
			info := &P2PAddressInfo{
				Network:  "udp4",
				LocalLAN: net.JoinHostPort("127.0.0.1", port), LocalNAT: net.JoinHostPort("198.51.100.1", port), LocalNATType: "easy",
				RemoteLAN: "192.0.2.1:40000", RemoteNAT: peer.LocalAddr().String(), RemoteNATType: "easy",
			}

			start := time.Now()
			first := make(chan time.Duration, 1)
			go func() {
				if _, _, err := peer.ReadFromUDP(make([]byte, 64)); err == nil {
					first <- time.Since(start)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			defer cancel()
			var logs bytes.Buffer
			conn, _, _, _ := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", tc.name, info, &P2PSessionContext{LocalPublicIPv4Count: tc.exits}, 0, nil, &logs)
			if conn != nil {
				conn.Close()
			}
			if !strings.Contains(logs.String(), tc.want) || (tc.wantAbsent != "" && strings.Contains(logs.String(), tc.wantAbsent)) {
				t.Fatalf("want %q and not %q in logs:\n%s", tc.want, tc.wantAbsent, logs.String())
			}
			select {
			case got := <-first:
				if got < tc.firstAfter {
					t.Fatalf("first packet after %s, want at least %s", got, tc.firstAfter)
				}
			case <-time.After(time.Second):
				t.Fatal("peer received no packet")
			}
		})
	}
}

func TestCanUseEasyUDPPortShift(t *testing.T) {
	caps := []string{CapUDPBidiPunch, CapUDPEasyPortShift}
	sess := &P2PSessionContext{LocalCaps: caps, RemoteCaps: caps}
	portPreserving := &P2PAddressInfo{
		Network:       "udp4",
		LocalLAN:      "10.99.0.200:35825",
		LocalNAT:      "221.232.104.180:35825",
		LocalNATType:  "easy",
		RemoteLAN:     "172.16.88.36:35830",
		RemoteNAT:     "183.34.165.45:35830",
		RemoteNATType: "easy",
	}

	if !canUseEasyUDPPortShift(portPreserving, sess, false, false, false) {
		t.Fatal("expected WAN port-preserving easy-vs-easy with caps to enable port shift")
	}
	if canUseEasyUDPPortShift(portPreserving, sess, true, false, false) {
		t.Fatal("same-LAN should not enable port shift")
	}
	if canUseEasyUDPPortShift(portPreserving, sess, false, true, false) {
		t.Fatal("relay mode should not enable port shift")
	}

	nonPreserving := *portPreserving
	nonPreserving.RemoteNAT = "183.34.165.45:40000"
	if canUseEasyUDPPortShift(&nonPreserving, sess, false, false, false) {
		t.Fatal("non-port-preserving easy NAT should not enable +100 port shift")
	}

	noCapSess := &P2PSessionContext{LocalCaps: caps, RemoteCaps: []string{CapUDPBidiPunch}}
	if canUseEasyUDPPortShift(portPreserving, noCapSess, false, false, false) {
		t.Fatal("peer without CapUDPEasyPortShift should not enable port shift")
	}
}

func reserveFreeShiftedUDPPort(t *testing.T, ip string) int {
	t.Helper()
	for attempt := 0; attempt < 64; attempt++ {
		c1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		p := c1.LocalAddr().(*net.UDPAddr).Port
		sp := incPort(p, 100)
		c2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: sp})
		c1.Close()
		if err != nil {
			continue
		}
		c2.Close()
		return p
	}
	t.Fatalf("failed to reserve free (port, port+100) pair on %s", ip)
	return 0
}

func TestAutoP2PUDPEasyPortShiftRecoversWhenPrimaryBlacklisted(t *testing.T) {
	t.Setenv("GONC_NO_LAN_PROBE", "1")
	oldTTL := PunchingShortTTL
	PunchingShortTTL = 5
	t.Cleanup(func() { PunchingShortTTL = oldTTL })

	// Bind separate 127.0.x.1 loopback subnets so CompareP2PAddresses treats them as WAN easy-vs-easy.
	// Only the shifted (+100) ports have a loopback relay; the primary ports are blackholed.
	pA := reserveFreeShiftedUDPPort(t, "127.0.1.1")
	pB := reserveFreeShiftedUDPPort(t, "127.0.2.1")
	spA := incPort(pA, 100)
	spB := incPort(pB, 100)

	// Verify 127.0.x.1 loopback binding works on this OS (some macOS setups lack extra 127.0.x.y aliases).
	relayToB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 3, 1), Port: spB})
	if err != nil {
		t.Skipf("loopback alias 127.0.3.1 unavailable: %v", err)
	}
	defer relayToB.Close()
	relayToA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 4, 1), Port: spA})
	if err != nil {
		t.Skipf("loopback alias 127.0.4.1 unavailable: %v", err)
	}
	defer relayToA.Close()

	// Forward shifted packets between A (127.0.1.1:spA) and B (127.0.2.1:spB).
	targetA := &net.UDPAddr{IP: net.IPv4(127, 0, 1, 1), Port: spA}
	targetB := &net.UDPAddr{IP: net.IPv4(127, 0, 2, 1), Port: spB}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := relayToB.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = relayToA.WriteToUDP(buf[:n], targetB)
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := relayToA.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = relayToB.WriteToUDP(buf[:n], targetA)
		}
	}()

	caps := []string{CapUDPBidiPunch, CapUDPEasyPortShift}
	sessA := &P2PSessionContext{LocalCaps: caps, RemoteCaps: caps}
	sessB := &P2PSessionContext{LocalCaps: caps, RemoteCaps: caps}
	infoA := &P2PAddressInfo{
		Network:       "udp4",
		LocalLAN:      net.JoinHostPort("127.0.1.1", strconv.Itoa(pA)),
		LocalNAT:      net.JoinHostPort("198.51.100.1", strconv.Itoa(pA)),
		LocalNATType:  "easy",
		RemoteLAN:     net.JoinHostPort("127.0.2.1", strconv.Itoa(pB)),
		RemoteNAT:     net.JoinHostPort("127.0.3.1", strconv.Itoa(pB)),
		RemoteNATType: "easy",
	}
	infoB := &P2PAddressInfo{
		Network:       "udp4",
		LocalLAN:      net.JoinHostPort("127.0.2.1", strconv.Itoa(pB)),
		LocalNAT:      net.JoinHostPort("203.0.113.1", strconv.Itoa(pB)),
		LocalNATType:  "easy",
		RemoteLAN:     net.JoinHostPort("127.0.1.1", strconv.Itoa(pA)),
		RemoteNAT:     net.JoinHostPort("127.0.4.1", strconv.Itoa(pA)),
		RemoteNATType: "easy",
	}
	for oct := 1; oct < 250 && SelectRole(infoA, sessA) == SelectRole(infoB, sessB); oct++ {
		infoB.LocalNAT = net.JoinHostPort(fmt.Sprintf("203.0.113.%d", oct), strconv.Itoa(pB))
	}
	if SelectRole(infoA, sessA) == SelectRole(infoB, sessB) {
		t.Fatal("failed to pick complementary roles for test fixture")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var logsA, logsB bytes.Buffer
	resA := make(chan traversalResult, 1)
	resB := make(chan traversalResult, 1)
	go func() {
		conn, _, _, err := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", "easy-shift-test", infoA, sessA, 0, nil, &logsA)
		resA <- traversalResult{conn: conn, err: err}
	}()
	go func() {
		conn, _, _, err := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", "easy-shift-test", infoB, sessB, 0, nil, &logsB)
		resB <- traversalResult{conn: conn, err: err}
	}()

	gotA := <-resA
	gotB := <-resB
	if gotA.err != nil || gotB.err != nil {
		t.Fatalf("expected shifted port recovery to succeed: A=%v B=%v\nlogsA:\n%s\nlogsB:\n%s", gotA.err, gotB.err, logsA.String(), logsB.String())
	}
	defer gotA.conn.Close()
	defer gotB.conn.Close()

	if !strings.Contains(logsA.String(), "(port-shift)") || !strings.Contains(logsB.String(), "(port-shift)") {
		t.Fatalf("expected port-shift connection logs:\nlogsA:\n%s\nlogsB:\n%s", logsA.String(), logsB.String())
	}

	// Verify application data flows both ways over the recovered shifted ports.
	if _, err := gotA.conn.Write([]byte("ping-shift")); err != nil {
		t.Fatalf("write A->B: %v", err)
	}
	_ = gotB.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, err := gotB.conn.Read(buf)
	if err != nil || string(buf[:n]) != "ping-shift" {
		t.Fatalf("read B got %q err=%v", string(buf[:n]), err)
	}
	if _, err := gotB.conn.Write([]byte("pong-shift")); err != nil {
		t.Fatalf("write B->A: %v", err)
	}
	_ = gotA.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = gotA.conn.Read(buf)
	if err != nil || string(buf[:n]) != "pong-shift" {
		t.Fatalf("read A got %q err=%v", string(buf[:n]), err)
	}
}

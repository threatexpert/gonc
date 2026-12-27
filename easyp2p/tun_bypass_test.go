package easyp2p

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v2/netx"
)

func TestUDPPunchPacketClassification(t *testing.T) {
	base := []byte("abcd1234")
	ping, pong, ack := makeUDPPunchPackets(base, true)
	if classifyUDPPunchPacket(ping, base, true) != udpPunchPacketPing {
		t.Fatalf("ping not classified")
	}
	if classifyUDPPunchPacket(pong, base, true) != udpPunchPacketPong {
		t.Fatalf("pong not classified")
	}
	if classifyUDPPunchPacket(ack, base, true) != udpPunchPacketAck {
		t.Fatalf("ack not classified")
	}
	if classifyUDPPunchPacket(base, base, true) != udpPunchPacketUnknown {
		t.Fatalf("legacy packet should be unknown in bidi mode")
	}
	if classifyUDPPunchPacket(base, base, false) != udpPunchPacketLegacy {
		t.Fatalf("legacy packet not classified in legacy mode")
	}
}

func TestUDPPunchBidiHandshakeSymmetricSuccess(t *testing.T) {
	addrA, addrB := reserveUDPAddrPair(t)
	infoA := loopbackUDPP2PInfo(addrA, addrB)
	infoB := loopbackUDPP2PInfo(addrB, addrA)
	caps := []string{CapUDPBidiPunch}
	sessA := &P2PSessionContext{LocalCaps: caps, RemoteCaps: caps}
	sessB := &P2PSessionContext{LocalCaps: caps, RemoteCaps: caps}

	aIsClient := SelectRole(infoA, sessA)
	bIsClient := SelectRole(infoB, sessB)
	if aIsClient == bIsClient {
		t.Fatal("loopback peers selected the same UDP traversal role")
	}

	serverInfo, serverSess := infoA, sessA
	clientInfo, clientSess := infoB, sessB
	if aIsClient {
		serverInfo, serverSess = infoB, sessB
		clientInfo, clientSess = infoA, sessA
	}

	serverResult := make(chan traversalResult, 1)
	serverReady := newReadyLogWriter()
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(context.Background(), "udp4", "bidi-sym-test", serverInfo, serverSess, 0, nil, serverReady)
		serverResult <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()
	select {
	case <-serverReady.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server UDP traversal socket was not prepared")
	}

	clientResult := make(chan traversalResult, 1)
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(context.Background(), "udp4", "bidi-sym-test", clientInfo, clientSess, 0, nil, io.Discard)
		clientResult <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()

	var sRes, cRes traversalResult
	for range 2 {
		select {
		case sRes = <-serverResult:
			serverResult = nil
		case cRes = <-clientResult:
			clientResult = nil
		case <-time.After(5 * time.Second):
			t.Fatal("paired bidi UDP traversal did not complete")
		}
	}
	if sRes.err != nil || sRes.conn == nil {
		t.Fatalf("server failed: err=%v conn=%v", sRes.err, sRes.conn)
	}
	defer sRes.conn.Close()
	if cRes.err != nil || cRes.conn == nil {
		t.Fatalf("client failed: err=%v conn=%v", cRes.err, cRes.conn)
	}
	defer cRes.conn.Close()

	// Verify bidirectional business data flows on the established connections.
	if _, err := cRes.conn.Write([]byte("hello-from-client")); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	_ = sRes.conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	for {
		n, err := sRes.conn.Read(buf)
		if err != nil {
			t.Fatalf("server read failed: %v", err)
		}
		if string(buf[:n]) == "hello-from-client" {
			break
		}
	}
}

func TestUDPPunchBidiDoesNotCommitOnAsymmetricPingAndRecoversViaRSP(t *testing.T) {
	t.Setenv("ROLE_DEBUG", "C")
	oldCount := PunchingRandomPortCount
	PunchingRandomPortCount = 3
	t.Cleanup(func() { PunchingRandomPortCount = oldCount })

	sessionUID := "bidi-asym-rsp-test"
	base := []byte(deriveKeyForPayload(sessionUID, true))
	pingPkt, pongPkt, ackPkt := makeUDPPunchPackets(base, true)

	// Fake "server" socket that receives Client's packets.
	// It simulates:
	// 1. Asymmetric proxy path on Client's main port: sends PING to Client's main port,
	//    but drops Client's PONG replies (never sends ACK to Client's main port).
	// 2. Symmetric direct path on Client's RSP port: completes PING -> PONG -> ACK.
	serverSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverSock.Close()

	clientMainAddrStr, _ := reserveUDPAddrPair(t)
	clientMainUDP, err := net.ResolveUDPAddr("udp4", clientMainAddrStr)
	if err != nil {
		t.Fatal(err)
	}

	info := loopbackUDPP2PInfo(clientMainAddrStr, serverSock.LocalAddr().String())
	info.LocalNAT = "198.51.100.2:55819"
	info.LocalNATType = "hard"
	info.RemoteNAT = serverSock.LocalAddr().String()
	info.RemoteNATType = "easy"

	sess := &P2PSessionContext{
		LocalCaps:  []string{CapUDPBidiPunch},
		RemoteCaps: []string{CapUDPBidiPunch},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	resultCh := make(chan traversalResult, 1)
	ready := newReadyLogWriter()
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", sessionUID, info, sess, 0, nil, ready)
		resultCh <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()

	select {
	case <-ready.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("client socket not ready")
	}

	// Step 1: Send asymmetric PING to Client's main port (mimicking Full-Cone proxy forwarding).
	if _, err := serverSock.WriteToUDP(pingPkt, clientMainUDP); err != nil {
		t.Fatal(err)
	}

	// Step 2: Observe Client reply PONG on main port (which we "drop" by not ACKing),
	// and verify Client does NOT stop punching and proceeds into RSP.
	gotMainPong := false
	var winningRSP *net.UDPAddr
	buf := make([]byte, 64)
	_ = serverSock.SetReadDeadline(time.Now().Add(10 * time.Second))
	for winningRSP == nil {
		n, from, err := serverSock.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("serverSock read failed before RSP completed: %v (gotMainPong=%v)", err, gotMainPong)
		}
		if from.Port == clientMainUDP.Port {
			if bytes.Equal(buf[:n], pongPkt) {
				gotMainPong = true
				// Intentionally drop (simulate asymmetric NAT dropping direct reply).
			}
			continue
		}
		// Packet from a Client RSP socket!
		if bytes.Equal(buf[:n], pingPkt) {
			// Server replies PING to this RSP socket.
			_, _ = serverSock.WriteToUDP(pingPkt, from)
		} else if bytes.Equal(buf[:n], pongPkt) {
			// Server receives PONG on this symmetric RSP socket -> sends ACK!
			winningRSP = from
			_, _ = serverSock.WriteToUDP(ackPkt, from)
			_, _ = serverSock.WriteToUDP(ackPkt, from)
		}
	}

	if !gotMainPong {
		t.Fatal("expected Client to reply PONG on main socket before continuing to RSP")
	}

	select {
	case got := <-resultCh:
		if got.err != nil || got.conn == nil {
			t.Fatalf("client failed to recover via RSP: err=%v conn=%v", got.err, got.conn)
		}
		defer got.conn.Close()
		if got.conn.LocalAddr().String() != winningRSP.String() {
			t.Fatalf("client committed to %s, want symmetric RSP socket %s (not asymmetric main %s)",
				got.conn.LocalAddr(), winningRSP, clientMainAddrStr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client did not finish after receiving ACK on RSP socket")
	}
}

func TestUDPPunchBidiAsymmetricFailureReportsDiagnostics(t *testing.T) {
	t.Setenv("ROLE_DEBUG", "C")
	sessionUID := "bidi-asym-fail-diag"
	base := []byte(deriveKeyForPayload(sessionUID, true))
	pingPkt, _, _ := makeUDPPunchPackets(base, true)

	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	local, _ := reserveUDPAddrPair(t)
	localUDP, _ := net.ResolveUDPAddr("udp4", local)
	info := loopbackUDPP2PInfo(local, peer.LocalAddr().String())
	sess := &P2PSessionContext{
		LocalCaps:  []string{CapUDPBidiPunch},
		RemoteCaps: []string{CapUDPBidiPunch},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	ready := newReadyLogWriter()
	resultCh := make(chan traversalResult, 1)
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", sessionUID, info, sess, 0, nil, ready)
		resultCh <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()

	select {
	case <-ready.ready:
	case <-time.After(time.Second):
		t.Fatal("client not ready")
	}
	_, _ = peer.WriteToUDP(pingPkt, localUDP)

	got := <-resultCh
	if got.conn != nil {
		got.conn.Close()
		t.Fatal("asymmetric single-PING must not succeed in bidi mode")
	}
	if got.err == nil || !strings.Contains(got.err.Error(), "recv_ping=1") || !strings.Contains(got.err.Error(), "asymmetric_suspect=true") {
		t.Fatalf("expected asymmetric diagnostics in error, got: %v", got.err)
	}
}

func TestValidateNatIPRejectsBenchmarkTUNRange(t *testing.T) {
	for _, bad := range []string{"198.18.0.1", "198.18.0.14", "198.19.255.1"} {
		if err := validateNatIP(net.ParseIP(bad), nil); err == nil {
			t.Fatalf("validateNatIP(%s) unexpectedly succeeded", bad)
		}
	}
	for _, good := range []string{"120.239.67.156", "203.0.113.10"} {
		if err := validateNatIP(net.ParseIP(good), nil); err != nil {
			t.Fatalf("validateNatIP(%s) failed: %v", good, err)
		}
	}
}

func TestMaybeBypassVirtualTUNReplacesTUNAndPreservesIPv6AndRelay(t *testing.T) {
	t.Setenv("GONC_NO_TUN_BYPASS", "")
	origDiscover := discoverPhysicalIPv4Interfaces
	origBuild := buildBypassTunnelNetwork
	origDetect := detectBypassNATAddressInfo
	t.Cleanup(func() {
		discoverPhysicalIPv4Interfaces = origDiscover
		buildBypassTunnelNetwork = origBuild
		detectBypassNATAddressInfo = origDetect
	})

	discoverPhysicalIPv4Interfaces = func() []netx.PhysicalInterface {
		return []netx.PhysicalInterface{{Name: "WLAN", IP: net.IPv4(172, 16, 88, 36), Index: 7}}
	}
	buildBypassTunnelNetwork = func(ctx context.Context, device string, sourceIP net.IP, probeHost string, dnsServers []string) (*netx.TunnelNetwork, string, error) {
		tn, err := netx.NewTunnelNetwork("223.5.5.5:53", sourceIP.String(), func(syscall.RawConn) error { return nil })
		return tn, "223.5.5.5:53", err
	}
	detectBypassNATAddressInfo = func(ctx context.Context, networks []string, bind string, relayConn *RelayPacketConn, logWriter io.Writer) ([]PunchingAddressInfo, []*STUNResult, error) {
		if netx.TunnelNetworkFrom(ctx) == nil {
			t.Error("expected physical TunnelNetwork in context")
		}
		if bind != "172.16.88.36:0" {
			t.Errorf("bind = %q, want 172.16.88.36:0", bind)
		}
		return []PunchingAddressInfo{
			{Network: "tcp4", NatType: "easy", Lan: "172.16.88.36:40000", Nat: "120.239.67.156:40000"},
			{Network: "udp4", NatType: "easy", Lan: "172.16.88.36:40000", Nat: "120.239.67.156:40000"},
		}, nil, nil
	}

	initial := []PunchingAddressInfo{
		{Network: "tcp6", NatType: "easy", Lan: "[240e::1]:55819", Nat: "[240e::1]:55819"},
		{Network: "udp4", NatType: "hard", Lan: "198.18.0.1:55819", Nat: "85.211.181.131:64344"},
		{Network: "udp4", NatType: "hard", Lan: "198.18.0.1:55819", Nat: "120.239.67.156:20562"},
		{Network: "udp4", NatType: "relay", Lan: "198.18.0.1:55819", Nat: "198.51.100.9:9999"},
	}

	var logs bytes.Buffer
	got, dev := maybeBypassVirtualTUN(context.Background(), []string{"tcp6", "tcp4", "udp4"}, "", nil, initial, nil, &logs)
	if dev != "WLAN" {
		t.Fatalf("bypass device = %q, want WLAN (logs=%s)", dev, logs.String())
	}
	if len(got) != 4 {
		t.Fatalf("len(got) = %d, want 4: %+v", len(got), got)
	}
	for _, a := range got {
		if a.NatType != "relay" && isBenchmarkTUNAddr(a.Lan) {
			t.Fatalf("TUN address was not replaced: %+v", a)
		}
	}
}

func TestMaybeBypassVirtualTUNTriggersOnFakeIPSTUNError(t *testing.T) {
	t.Setenv("GONC_NO_TUN_BYPASS", "")
	origDiscover := discoverPhysicalIPv4Interfaces
	origBuild := buildBypassTunnelNetwork
	origDetect := detectBypassNATAddressInfo
	t.Cleanup(func() {
		discoverPhysicalIPv4Interfaces = origDiscover
		buildBypassTunnelNetwork = origBuild
		detectBypassNATAddressInfo = origDetect
	})

	discoverPhysicalIPv4Interfaces = func() []netx.PhysicalInterface {
		return []netx.PhysicalInterface{{Name: "eth0", IP: net.IPv4(192, 168, 1, 10), Index: 2}}
	}
	buildBypassTunnelNetwork = func(ctx context.Context, device string, sourceIP net.IP, probeHost string, dnsServers []string) (*netx.TunnelNetwork, string, error) {
		tn, err := netx.NewTunnelNetwork("223.5.5.5:53", sourceIP.String(), func(syscall.RawConn) error { return nil })
		return tn, "223.5.5.5:53", err
	}
	detectBypassNATAddressInfo = func(ctx context.Context, networks []string, bind string, relayConn *RelayPacketConn, logWriter io.Writer) ([]PunchingAddressInfo, []*STUNResult, error) {
		return []PunchingAddressInfo{
			{Network: "udp4", NatType: "easy", Lan: "192.168.1.10:34567", Nat: "183.34.165.45:34567"},
		}, nil, nil
	}

	// Case 1: silent timeout with resolved Fake-IP in Remote.
	timeoutFakeIP := []*STUNResult{
		{Network: "udp4", Remote: "198.18.0.12:3478", Err: context.DeadlineExceeded},
	}
	got, dev := maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", nil, nil, timeoutFakeIP, io.Discard)
	if dev != "eth0" || len(got) != 1 || got[0].Lan != "192.168.1.10:34567" {
		t.Fatalf("unexpected silent-timeout Fake-IP recovery: dev=%q got=%+v", dev, got)
	}

	// Case 2: immediate dial error carrying *net.OpError with Fake-IP Addr.
	dialFakeIP := []*STUNResult{
		{Network: "udp4", Err: &net.OpError{Op: "dial", Net: "udp4", Addr: &net.UDPAddr{IP: net.IPv4(198, 18, 0, 12), Port: 3478}, Err: errors.New("unreachable host")}},
	}
	got, dev = maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", nil, nil, dialFakeIP, io.Discard)
	if dev != "eth0" || len(got) != 1 {
		t.Fatalf("unexpected dial-error Fake-IP recovery: dev=%q got=%+v", dev, got)
	}
}

func TestMaybeBypassVirtualTUNIgnoresNonBenchmarkIPContaining19818Substring(t *testing.T) {
	t.Setenv("GONC_NO_TUN_BYPASS", "")
	origDiscover := discoverPhysicalIPv4Interfaces
	t.Cleanup(func() { discoverPhysicalIPv4Interfaces = origDiscover })
	discoverPhysicalIPv4Interfaces = func() []netx.PhysicalInterface {
		t.Fatal("non-TUN IP 1.198.18.23 must not trigger physical bypass")
		return nil
	}

	nonTUNResults := []*STUNResult{
		{
			Network: "udp4",
			Remote:  "1.198.18.23:3478",
			Err:     &net.OpError{Op: "dial", Net: "udp4", Addr: &net.UDPAddr{IP: net.IPv4(1, 198, 18, 23), Port: 3478}, Err: errors.New("unreachable")},
		},
	}
	got, dev := maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", nil, nil, nonTUNResults, io.Discard)
	if dev != "" || len(got) != 0 {
		t.Fatalf("unexpected bypass on normal IP 1.198.18.23: dev=%q got=%+v", dev, got)
	}
}

func TestMaybeBypassVirtualTUNRespectsExplicitDNS(t *testing.T) {
	t.Setenv("GONC_NO_TUN_BYPASS", "")
	origResolver := net.DefaultResolver
	origDiscover := discoverPhysicalIPv4Interfaces
	origBuild := buildBypassTunnelNetwork
	origDetect := detectBypassNATAddressInfo
	t.Cleanup(func() {
		net.DefaultResolver = origResolver
		discoverPhysicalIPv4Interfaces = origDiscover
		buildBypassTunnelNetwork = origBuild
		detectBypassNATAddressInfo = origDetect
	})

	explicitResolver, err := netx.NewBoundResolver("10.0.0.53:53", "")
	if err != nil {
		t.Fatal(err)
	}
	net.DefaultResolver = explicitResolver

	discoverPhysicalIPv4Interfaces = func() []netx.PhysicalInterface {
		return []netx.PhysicalInterface{{Name: "WLAN", IP: net.IPv4(172, 16, 88, 36), Index: 7}}
	}
	var gotDNSServers []string
	buildBypassTunnelNetwork = func(ctx context.Context, device string, sourceIP net.IP, probeHost string, dnsServers []string) (*netx.TunnelNetwork, string, error) {
		gotDNSServers = append([]string(nil), dnsServers...)
		tn, err := netx.NewTunnelNetwork("10.0.0.53:53", sourceIP.String(), func(syscall.RawConn) error { return nil })
		return tn, "10.0.0.53:53", err
	}
	detectBypassNATAddressInfo = func(ctx context.Context, networks []string, bind string, relayConn *RelayPacketConn, logWriter io.Writer) ([]PunchingAddressInfo, []*STUNResult, error) {
		return []PunchingAddressInfo{{Network: "udp4", NatType: "easy", Lan: "172.16.88.36:40000", Nat: "183.34.165.45:40000"}}, nil, nil
	}

	tunAddrs := []PunchingAddressInfo{{Network: "udp4", NatType: "hard", Lan: "198.18.0.1:55819", Nat: "120.239.67.156:20562"}}
	_, dev := maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", nil, tunAddrs, nil, io.Discard)
	if dev != "WLAN" {
		t.Fatalf("dev = %q, want WLAN", dev)
	}
	if len(gotDNSServers) != 1 || gotDNSServers[0] != "10.0.0.53:53" {
		t.Fatalf("bypass ignored explicit -dns; got dnsServers=%v, want [10.0.0.53:53]", gotDNSServers)
	}

	// Failing explicit IPv4 -dns should try explicit first, then fall back to default public DNS.
	var attempts [][]string
	buildBypassTunnelNetwork = func(ctx context.Context, device string, sourceIP net.IP, probeHost string, dnsServers []string) (*netx.TunnelNetwork, string, error) {
		attempts = append(attempts, append([]string(nil), dnsServers...))
		if len(dnsServers) > 0 {
			return nil, "", errors.New("explicit DNS unreachable on physical NIC")
		}
		tn, err := netx.NewTunnelNetwork("223.5.5.5:53", sourceIP.String(), func(syscall.RawConn) error { return nil })
		return tn, "223.5.5.5:53", err
	}
	_, dev = maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", nil, tunAddrs, nil, io.Discard)
	if dev != "WLAN" || len(attempts) != 2 || len(attempts[0]) != 1 || attempts[0][0] != "10.0.0.53:53" || len(attempts[1]) != 0 {
		t.Fatalf("expected explicit-then-fallback DNS order; dev=%q attempts=%v", dev, attempts)
	}

	// Loopback and IPv6 -dns cannot be dialed over an IPv4 physical bypass and should use default public DNS directly.
	for _, nonIPv4OrLoopback := range []string{"127.0.0.1:53", "[2001:4860:4860::8888]:53"} {
		r, err := netx.NewBoundResolver(nonIPv4OrLoopback, "")
		if err != nil {
			t.Fatal(err)
		}
		net.DefaultResolver = r
		attempts = nil
		_, dev = maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", nil, tunAddrs, nil, io.Discard)
		if dev != "WLAN" || len(attempts) != 1 || len(attempts[0]) != 0 {
			t.Fatalf("-dns %s broke bypass: dev=%q attempts=%v", nonIPv4OrLoopback, dev, attempts)
		}
	}
}

func TestDialTCPRacePreservesOpErrorForFakeIPDetection(t *testing.T) {
	_, err := netx.DialRace(context.Background(), "tcp4", "stun.example.invalid:80?443", func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, &net.OpError{
			Op:   "dial",
			Net:  network,
			Addr: &net.TCPAddr{IP: net.IPv4(198, 18, 0, 12), Port: 80},
			Err:  errors.New("unreachable host"),
		}
	})
	if err == nil {
		t.Fatal("expected DialRace error")
	}
	res := &STUNResult{Network: "tcp4", Err: err}
	if !stunResultHasBenchmarkTUNIP(res) {
		t.Fatalf("Fake-IP *net.OpError from DialRace was not detected: %v", err)
	}
}

func TestMaybeBypassVirtualTUNSkipsWhenExplicitBindOrNormalLAN(t *testing.T) {
	origDiscover := discoverPhysicalIPv4Interfaces
	t.Cleanup(func() { discoverPhysicalIPv4Interfaces = origDiscover })
	discoverPhysicalIPv4Interfaces = func() []netx.PhysicalInterface {
		t.Fatal("discoverPhysicalIPv4Interfaces should not be called")
		return nil
	}

	tunAddrs := []PunchingAddressInfo{{Network: "udp4", NatType: "hard", Lan: "198.18.0.1:55819", Nat: "120.239.67.156:20562"}}
	if got, dev := maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "192.168.1.5:0", nil, tunAddrs, nil, io.Discard); dev != "" || len(got) != 1 {
		t.Fatalf("explicit bind was not skipped: dev=%q got=%+v", dev, got)
	}

	normalAddrs := []PunchingAddressInfo{{Network: "udp4", NatType: "easy", Lan: "192.168.1.5:55819", Nat: "120.239.67.156:55819"}}
	if got, dev := maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", nil, normalAddrs, nil, io.Discard); dev != "" || len(got) != 1 {
		t.Fatalf("normal LAN was not skipped: dev=%q got=%+v", dev, got)
	}

	t.Setenv("GONC_NO_TUN_BYPASS", "1")
	if got, dev := maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", nil, tunAddrs, nil, io.Discard); dev != "" || len(got) != 1 {
		t.Fatalf("GONC_NO_TUN_BYPASS=1 was not respected: dev=%q got=%+v", dev, got)
	}
}

func TestAutoBypassDevice4AppliesOnlyToIPv4(t *testing.T) {
	s := &P2PSessionContext{autoBypassDevice4: "WLAN"}
	v4 := &net.UDPAddr{IP: net.IPv4(172, 16, 88, 36), Port: 9000}
	v6 := &net.UDPAddr{IP: net.ParseIP("240e::1"), Port: 9000}

	if !s.bindsLocalInterfaceFor(v4) {
		t.Fatal("expected autoBypassDevice4 to apply to IPv4")
	}
	if s.bindsLocalInterfaceFor(v6) {
		t.Fatal("autoBypassDevice4 must not apply to IPv6")
	}
	if s.localControl(v6, nil) != nil {
		t.Fatal("autoBypassDevice4 must not attach socket control to IPv6")
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if s.localControl(v4, nil) == nil {
			t.Fatal("expected autoBypassDevice4 socket control for IPv4")
		}
	}
}

func TestUDPPunchBidiLegacyFallback(t *testing.T) {
	addrA, addrB := reserveUDPAddrPair(t)
	infoA := loopbackUDPP2PInfo(addrA, addrB)
	infoB := loopbackUDPP2PInfo(addrB, addrA)
	newSess := &P2PSessionContext{LocalCaps: []string{CapUDPBidiPunch}, RemoteCaps: nil}
	legacySess := &P2PSessionContext{}

	aIsClient := SelectRole(infoA, newSess)
	serverInfo, serverSess := infoA, newSess
	clientInfo, clientSess := infoB, legacySess
	if aIsClient {
		serverInfo, serverSess = infoB, legacySess
		clientInfo, clientSess = infoA, newSess
	}

	serverRes := make(chan traversalResult, 1)
	ready := newReadyLogWriter()
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(context.Background(), "udp4", "bidi-legacy-fallback", serverInfo, serverSess, 0, nil, ready)
		serverRes <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()
	select {
	case <-ready.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server not ready")
	}

	clientRes := make(chan traversalResult, 1)
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(context.Background(), "udp4", "bidi-legacy-fallback", clientInfo, clientSess, 0, nil, io.Discard)
		clientRes <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()

	var sGot, cGot traversalResult
	for range 2 {
		select {
		case sGot = <-serverRes:
			serverRes = nil
		case cGot = <-clientRes:
			clientRes = nil
		case <-time.After(5 * time.Second):
			t.Fatal("legacy fallback traversal timed out")
		}
	}
	if sGot.err != nil || sGot.conn == nil || cGot.err != nil || cGot.conn == nil {
		t.Fatalf("legacy fallback failed: server=(%v,%v) client=(%v,%v)", sGot.conn, sGot.err, cGot.conn, cGot.err)
	}
	_ = sGot.conn.Close()
	_ = cGot.conn.Close()
}

func TestUDPPunchBidiServerRSPCommitsSingleWinner(t *testing.T) {
	t.Setenv("ROLE_DEBUG", "S")
	oldCount := PunchingRandomPortCount
	PunchingRandomPortCount = 3
	t.Cleanup(func() { PunchingRandomPortCount = oldCount })

	sessionUID := "bidi-server-rsp-test"
	base := []byte(deriveKeyForPayload(sessionUID, true))
	pingPkt, pongPkt, ackPkt := makeUDPPunchPackets(base, true)

	clientSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientSock.Close()

	serverMainAddrStr, _ := reserveUDPAddrPair(t)
	serverMainUDP, _ := net.ResolveUDPAddr("udp4", serverMainAddrStr)
	info := loopbackUDPP2PInfo(serverMainAddrStr, clientSock.LocalAddr().String())
	info.LocalNAT = "198.51.100.3:55820"
	info.LocalNATType = "symm"
	info.RemoteNAT = clientSock.LocalAddr().String()
	info.RemoteNATType = "hard"

	sess := &P2PSessionContext{
		LocalCaps:  []string{CapUDPBidiPunch},
		RemoteCaps: []string{CapUDPBidiPunch},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resultCh := make(chan traversalResult, 1)
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", sessionUID, info, sess, 0, nil, io.Discard)
		resultCh <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()

	var chosenRSP *net.UDPAddr
	gotAck := false
	buf := make([]byte, 64)
	_ = clientSock.SetReadDeadline(time.Now().Add(12 * time.Second))
	for !gotAck {
		n, from, err := clientSock.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("clientSock read failed: %v", err)
		}
		if from.Port == serverMainUDP.Port {
			continue
		}
		if bytes.Equal(buf[:n], pingPkt) && chosenRSP == nil {
			chosenRSP = from
			_, _ = clientSock.WriteToUDP(pongPkt, from)
		} else if bytes.Equal(buf[:n], ackPkt) && chosenRSP != nil && from.Port == chosenRSP.Port {
			gotAck = true
		}
	}

	select {
	case got := <-resultCh:
		if got.err != nil || got.conn == nil {
			t.Fatalf("server RSP failed: err=%v conn=%v", got.err, got.conn)
		}
		defer got.conn.Close()
		if got.conn.LocalAddr().String() != chosenRSP.String() {
			t.Fatalf("server selected %s, want %s", got.conn.LocalAddr(), chosenRSP)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not complete after sending ACK")
	}
}

func TestMaybeBypassVirtualTUNFallsBackWhenPhysicalFails(t *testing.T) {
	t.Setenv("GONC_NO_TUN_BYPASS", "")
	origDiscover := discoverPhysicalIPv4Interfaces
	origBuild := buildBypassTunnelNetwork
	t.Cleanup(func() {
		discoverPhysicalIPv4Interfaces = origDiscover
		buildBypassTunnelNetwork = origBuild
	})

	discoverPhysicalIPv4Interfaces = func() []netx.PhysicalInterface {
		return []netx.PhysicalInterface{{Name: "WLAN", IP: net.IPv4(172, 16, 88, 36), Index: 7}}
	}
	buildBypassTunnelNetwork = func(ctx context.Context, device string, sourceIP net.IP, probeHost string, dnsServers []string) (*netx.TunnelNetwork, string, error) {
		return nil, "", errors.New("physical DNS unreachable")
	}

	tunAddrs := []PunchingAddressInfo{{Network: "udp4", NatType: "hard", Lan: "198.18.0.1:55819", Nat: "85.211.181.131:64344"}}
	got, dev := maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", nil, tunAddrs, nil, io.Discard)
	if dev != "" || len(got) != 1 || got[0].Nat != "85.211.181.131:64344" {
		t.Fatalf("expected fallback to original TUN addresses, got dev=%q addrs=%+v", dev, got)
	}
}

func TestLocalBindIPStillPinsUDPPunchListenSocket(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("desktop interface pinning only")
	}
	s := &P2PSessionContext{LocalBindIP: "192.0.2.10"}
	conn, err := s.listenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 0})
	if conn != nil {
		conn.Close()
		t.Fatal("expected listenUDP on unowned IP to fail")
	}
	if err == nil || !strings.Contains(err.Error(), "no interface owns local IP 192.0.2.10") {
		t.Fatalf("listenUDP did not apply LocalAddrControl interface pinning; got err=%v", err)
	}
}

func TestUDPPunchBidiClientFirstDataNotLost(t *testing.T) {
	addrA, addrB := reserveUDPAddrPair(t)
	infoA := loopbackUDPP2PInfo(addrA, addrB)
	infoB := loopbackUDPP2PInfo(addrB, addrA)
	caps := []string{CapUDPBidiPunch}
	sessA := &P2PSessionContext{LocalCaps: caps, RemoteCaps: caps}
	sessB := &P2PSessionContext{LocalCaps: caps, RemoteCaps: caps}

	serverInfo, serverSess := infoA, sessA
	clientInfo, clientSess := infoB, sessB
	if SelectRole(infoA, sessA) {
		serverInfo, serverSess = infoB, sessB
		clientInfo, clientSess = infoA, sessA
	}

	serverRes := make(chan traversalResult, 1)
	serverReady := newReadyLogWriter()
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(context.Background(), "udp4", "bidi-first-data", serverInfo, serverSess, 0, nil, serverReady)
		serverRes <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()
	select {
	case <-serverReady.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server not ready")
	}

	clientRes := make(chan traversalResult, 1)
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(context.Background(), "udp4", "bidi-first-data", clientInfo, clientSess, 0, nil, io.Discard)
		if err == nil && conn != nil {
			// Immediately send a single packet with zero delay right after handshake returns.
			_, _ = conn.Write([]byte("client-very-first-packet"))
		}
		clientRes <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()

	var cGot, sGot traversalResult
	for range 2 {
		select {
		case cGot = <-clientRes:
			clientRes = nil
		case sGot = <-serverRes:
			serverRes = nil
		case <-time.After(5 * time.Second):
			t.Fatal("paired bidi traversal timed out")
		}
	}
	if cGot.err != nil || cGot.conn == nil || sGot.err != nil || sGot.conn == nil {
		t.Fatalf("traversal failed: client=(%v,%v) server=(%v,%v)", cGot.conn, cGot.err, sGot.conn, sGot.err)
	}
	defer cGot.conn.Close()
	defer sGot.conn.Close()

	_ = sGot.conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 128)
	for {
		n, err := sGot.conn.Read(buf)
		if err != nil {
			t.Fatalf("server lost client's very first post-handshake packet: %v", err)
		}
		if string(buf[:n]) == "client-very-first-packet" {
			return
		}
	}
}

func TestUDPPunchBidiForceRebindClientPongWakesServer(t *testing.T) {
	t.Setenv("ROLE_DEBUG", "S")
	sessionUID := "bidi-force-rebind-test"
	base := []byte(deriveKeyForPayload(sessionUID, true))
	_, pongPkt, ackPkt := makeUDPPunchPackets(base, true)

	clientSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientSock.Close()

	serverAddrStr, _ := reserveUDPAddrPair(t)
	serverUDP, err := net.ResolveUDPAddr("udp4", serverAddrStr)
	if err != nil {
		t.Fatal(err)
	}

	info := loopbackUDPP2PInfo(serverAddrStr, clientSock.LocalAddr().String())
	sess := &P2PSessionContext{
		LocalCaps:  []string{CapUDPBidiPunch},
		RemoteCaps: []string{CapUDPBidiPunch},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	serverReady := newReadyLogWriter()
	serverRes := make(chan traversalResult, 1)
	go func() {
		conn, isClient, _, err := Auto_P2P_UDP_NAT_Traversal(ctx, "udp4", sessionUID, info, sess, 0, nil, serverReady)
		serverRes <- traversalResult{conn: conn, isClient: isClient, err: err}
	}()

	select {
	case <-serverReady.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server not ready")
	}

	// Simulate a forceRebind Client waking Server with PONG (whereas ACK would be ignored).
	if _, err := clientSock.WriteToUDP(pongPkt, serverUDP); err != nil {
		t.Fatal(err)
	}

	_ = clientSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := clientSock.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("server did not send ACK after forceRebind client PONG: %v", err)
	}
	if !bytes.Equal(buf[:n], ackPkt) {
		t.Fatalf("got %q, want ACK %q", buf[:n], ackPkt)
	}

	got := <-serverRes
	if got.err != nil || got.conn == nil {
		t.Fatalf("server failed after forceRebind PONG: err=%v conn=%v", got.err, got.conn)
	}
	_ = got.conn.Close()
}

func TestMaybeBypassVirtualTUNTriggersWithWorkingFallbackRelayAndFakeIPError(t *testing.T) {
	t.Setenv("GONC_NO_TUN_BYPASS", "")
	origDiscover := discoverPhysicalIPv4Interfaces
	origBuild := buildBypassTunnelNetwork
	origDetect := detectBypassNATAddressInfo
	t.Cleanup(func() {
		discoverPhysicalIPv4Interfaces = origDiscover
		buildBypassTunnelNetwork = origBuild
		detectBypassNATAddressInfo = origDetect
	})

	discoverPhysicalIPv4Interfaces = func() []netx.PhysicalInterface {
		return []netx.PhysicalInterface{{Name: "WLAN", IP: net.IPv4(172, 16, 88, 36), Index: 7}}
	}
	buildBypassTunnelNetwork = func(ctx context.Context, device string, sourceIP net.IP, probeHost string, dnsServers []string) (*netx.TunnelNetwork, string, error) {
		tn, err := netx.NewTunnelNetwork("223.5.5.5:53", sourceIP.String(), func(syscall.RawConn) error { return nil })
		return tn, "223.5.5.5:53", err
	}
	detectBypassNATAddressInfo = func(ctx context.Context, networks []string, bind string, relayConn *RelayPacketConn, logWriter io.Writer) ([]PunchingAddressInfo, []*STUNResult, error) {
		return []PunchingAddressInfo{
			{Network: "udp4", NatType: "easy", Lan: "172.16.88.36:40000", Nat: "183.34.165.45:40000"},
		}, nil, nil
	}

	relayOnlyAddrs := []PunchingAddressInfo{
		{Network: "udp4", NatType: "relay", Lan: "198.18.0.1:55819", Nat: "198.51.100.9:9999"},
	}
	mixedResults := []*STUNResult{
		{Network: "udp4", Remote: "198.18.0.12:3478", Err: context.DeadlineExceeded},
		{Network: "udp4", Local: "198.18.0.1:55819", Nat: "198.51.100.9:9999", Err: nil}, // relay STUN succeeded
	}
	fallbackRelay := &RelayPacketConn{FallbackMode: true}

	got, dev := maybeBypassVirtualTUN(context.Background(), []string{"udp4"}, "", fallbackRelay, relayOnlyAddrs, mixedResults, io.Discard)
	if dev != "WLAN" {
		t.Fatalf("expected physical bypass to trigger even when -x2 relay succeeded; got dev=%q addrs=%+v", dev, got)
	}
	hasDirect, hasRelay := false, false
	for _, a := range got {
		if a.NatType == "relay" {
			hasRelay = true
		} else if a.Lan == "172.16.88.36:40000" {
			hasDirect = true
		}
	}
	if !hasDirect || !hasRelay {
		t.Fatalf("expected both recovered direct IPv4 and preserved -x2 relay, got %+v", got)
	}
}

func TestPunchedUDPConnSmallBufferFiltersControlPackets(t *testing.T) {
	base := []byte("abcdefgh")
	_, _, ack := makeUDPPunchPackets(base, true)

	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()

	c := newPunchedUDPConn(p1, base, nil)
	defer c.Close()

	go func() {
		_, _ = p2.Write(ack)
		_, _ = p2.Write([]byte("hello"))
	}()

	small := make([]byte, 4)
	n, err := c.Read(small)
	if err != nil {
		t.Fatalf("Read with small buffer failed: %v", err)
	}
	if string(small[:n]) != "hell" {
		t.Fatalf("got %q, want %q (control packet leaked or corrupted)", string(small[:n]), "hell")
	}
}

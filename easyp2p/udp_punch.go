package easyp2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	mathrand "math/rand"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/threatexpert/gonc/v2/netx"
)

var (
	udpPunchPaceBatch = 25
	udpPunchPaceDelay = 10 * time.Millisecond
)

// udpServerPreOpenMaxTTL keeps a large -punch-short-ttl on the server from
// reaching the client before the client has opened its own NAT.
const udpServerPreOpenMaxTTL = 10

// udpPreOpenBaseTTL picks the pre-open TTL for this side. The client keeps the
// TTL chosen for its role (raised for multi-exit hosts, whose NAT may be further
// away). The server's is capped, unless it is 64 or more, which means "no
// short-TTL packets": such a server stays silent until its full-TTL phase.
func udpPreOpenBaseTTL(clientTTL, shortTTL int, isClient bool) int {
	if isClient {
		return clientTTL
	}
	if shortTTL >= 64 {
		return 64
	}
	return min(shortTTL, udpServerPreOpenMaxTTL)
}

// udpEasyEasyPreOpenTTL computes the dual-sided pre-open TTL for WAN easy-vs-easy
// UDP traversal. Both peers open their own NATs at t=0s (TTL=3) and t=1s (baseTTL,
// default 5) without hitting each other's strict firewalls; Server switches to 64
// at t=2s and Client switches to 64 at t=3s. 0 means "send nothing in this step".
func udpEasyEasyPreOpenTTL(baseTTL, step int, isClient bool) int {
	if baseTTL >= 64 {
		if !isClient && step < 2 {
			return 0
		}
		return 64
	}
	switch step {
	case 0:
		return min(baseTTL, 3)
	case 1:
		return baseTTL
	case 2:
		if isClient {
			return baseTTL
		}
		return 64
	default:
		return 64
	}
}

// udpEasyShiftTTL computes the TTL for the t=4s clean shifted-port (+100) escape
// hatch on WAN easy-vs-easy UDP traversal. Both peers get a full 2-second pre-open
// window (t=4s, 5s) with a slightly higher short TTL (default 7), matching the
// primary port's start-time gap tolerance; Server moves to 64 at t=6s and Client
// moves to 64 at t=7s. 0 means "send nothing in this step".
func udpEasyShiftTTL(baseTTL, step int, isClient bool) int {
	if baseTTL >= 64 {
		if !isClient && step < 6 {
			return 0
		}
		return 64
	}
	shiftTTL := min(max(baseTTL+2, 7), 64)
	switch {
	case step <= 5:
		return shiftTTL
	case step == 6:
		if isClient {
			return shiftTTL
		}
		return 64
	default:
		return 64
	}
}

func addrPortNumber(addr string) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

func canUseEasyUDPPortShift(p2pInfo *P2PAddressInfo, sessCtx *P2PSessionContext, inSameLAN, relayMode, isSharedUDPConn bool) bool {
	if inSameLAN || relayMode || isSharedUDPConn || p2pInfo == nil || sessCtx == nil {
		return false
	}
	if p2pInfo.LocalNATType != "easy" || p2pInfo.RemoteNATType != "easy" {
		return false
	}
	if !hasCap(sessCtx.LocalCaps, CapUDPBidiPunch) || !hasCap(sessCtx.RemoteCaps, CapUDPBidiPunch) {
		return false
	}
	if !hasCap(sessCtx.LocalCaps, CapUDPEasyPortShift) || !hasCap(sessCtx.RemoteCaps, CapUDPEasyPortShift) {
		return false
	}
	localLANPort := addrPortNumber(p2pInfo.LocalLAN)
	localNATPort := addrPortNumber(p2pInfo.LocalNAT)
	remoteLANPort := addrPortNumber(p2pInfo.RemoteLAN)
	remoteNATPort := addrPortNumber(p2pInfo.RemoteNAT)
	return localLANPort > 0 && localLANPort == localNATPort && remoteLANPort > 0 && remoteLANPort == remoteNATPort
}

func udpRDPBatchWait(target, elapsed time.Duration) time.Duration {
	if elapsed >= target {
		return 0
	}
	return target - elapsed
}

func paceUDPPunchBurst(ctx context.Context, sent int) bool {
	if udpPunchPaceBatch <= 0 || udpPunchPaceDelay <= 0 {
		return ctx.Err() == nil
	}
	if sent > 0 && sent%udpPunchPaceBatch == 0 {
		return netx.WaitContext(ctx, udpPunchPaceDelay) == nil
	}
	return ctx.Err() == nil
}

func generateUniqueRandomPorts(count int, used map[int]struct{}) []int {
	const (
		minPort   = 1024
		maxPort   = 65535
		portRange = maxPort - minPort
	)
	if count <= 0 {
		return nil
	}
	if used == nil {
		return generateRandomPorts(count)
	}
	if count > portRange {
		count = portRange
	}
	if len(used)+count > portRange {
		clear(used)
	}
	var seed int64
	if err := binary.Read(rand.Reader, binary.BigEndian, &seed); err != nil {
		seed = time.Now().UnixNano()
	}
	r := mathrand.New(mathrand.NewSource(seed))
	ports := make([]int, 0, count)
	for len(ports) < count {
		port := minPort + r.Intn(portRange)
		if _, exists := used[port]; !exists {
			used[port] = struct{}{}
			ports = append(ports, port)
		}
	}
	return ports
}

func tcpRandomPunchMaxRounds(inSameLAN bool, localNATType, remoteNATType string) int {
	if !inSameLAN && localNATType == "easy" && remoteNATType == "easy" {
		return 2
	}
	return 3
}

type udpPunchPacketKind uint8

const (
	udpPunchPacketUnknown udpPunchPacketKind = iota
	udpPunchPacketLegacy
	udpPunchPacketPing
	udpPunchPacketPong
	udpPunchPacketAck
)

func makeUDPPunchPackets(base []byte, bidi bool) (ping, pong, ack []byte) {
	if !bidi {
		return base, base, base
	}
	ping = append(append([]byte(nil), base...), '1')
	pong = append(append([]byte(nil), base...), '2')
	ack = append(append([]byte(nil), base...), '3')
	return ping, pong, ack
}

func classifyUDPPunchPacket(pkt, base []byte, bidi bool) udpPunchPacketKind {
	if !bidi {
		if bytes.Equal(pkt, base) {
			return udpPunchPacketLegacy
		}
		return udpPunchPacketUnknown
	}
	if len(pkt) != len(base)+1 || !bytes.Equal(pkt[:len(base)], base) {
		return udpPunchPacketUnknown
	}
	switch pkt[len(base)] {
	case '1':
		return udpPunchPacketPing
	case '2':
		return udpPunchPacketPong
	case '3':
		return udpPunchPacketAck
	default:
		return udpPunchPacketUnknown
	}
}

// Diagnostics are collected silently and appended only to traversal failures.
// Send counts measure local writes, not delivery to the peer.
type udpPunchStats struct {
	mu                                     sync.Mutex
	active, exits, readErrors              int
	sent, failed, bindFailed               int
	recvPing, recvPong, recvAck, recvOther int
	first                                  error
}

func (s *udpPunchStats) noteSend(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.sent++
	} else {
		s.failed++
		if s.first == nil {
			s.first = err
		}
	}
}

func (s *udpPunchStats) noteBindError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bindFailed++
	if s.first == nil {
		s.first = err
	}
}

func (s *udpPunchStats) noteRecv(kind udpPunchPacketKind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch kind {
	case udpPunchPacketPing:
		s.recvPing++
	case udpPunchPacketPong:
		s.recvPong++
	case udpPunchPacketAck:
		s.recvAck++
	case udpPunchPacketUnknown:
		s.recvOther++
	}
}

func (s *udpPunchStats) summary() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	first := "none"
	if s.first != nil {
		first = s.first.Error()
	}
	out := fmt.Sprintf("sent=%d; failed=%d; bind_failed=%d; receivers=%d; read_exits=%d; read_errors=%d; first_error=%q; recv_ping=%d; recv_pong=%d; recv_ack=%d; recv_other=%d",
		s.sent, s.failed, s.bindFailed, s.active, s.exits, s.readErrors, first, s.recvPing, s.recvPong, s.recvAck, s.recvOther)
	if s.recvPing > 0 && s.recvPong == 0 && s.recvAck == 0 {
		out += "; asymmetric_suspect=true"
	}
	return out
}

type udpPunchReceiver struct {
	active atomic.Bool
	stats  *udpPunchStats
	close  func()
}

const maxUDPPunchSourceReceivers = 900

// A round owns these receivers; batches only add candidates. Creation and
// eviction are serialized so even a new batch cannot exceed the socket cap.
type udpPunchReceiverPool struct {
	mu        sync.Mutex
	receivers []*udpPunchReceiver
	closed    bool
}

func (p *udpPunchReceiverPool) add(ctx context.Context, create func() (*udpPunchReceiver, error)) (*udpPunchReceiver, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.closed {
		return nil, context.Canceled
	}
	n := 0
	for _, r := range p.receivers {
		if r.active.Load() {
			p.receivers[n] = r
			n++
		}
	}
	clear(p.receivers[n:])
	p.receivers = p.receivers[:n]
	if len(p.receivers) == maxUDPPunchSourceReceivers {
		p.receivers[0].finish()
		copy(p.receivers, p.receivers[1:])
		p.receivers[len(p.receivers)-1] = nil
		p.receivers = p.receivers[:len(p.receivers)-1]
	}
	r, err := create()
	if err != nil {
		return nil, err
	}
	p.receivers = append(p.receivers, r)
	return r, nil
}

// Stop new batches under the eviction lock before acknowledging a winning
// candidate. Round cancellation, not this stop, closes the retained sockets.
func (p *udpPunchReceiverPool) selectReceiver(ctx context.Context, r *udpPunchReceiver, stop context.CancelFunc) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || ctx.Err() != nil || !r.active.Load() {
		return false
	}
	stop()
	return true
}

func (p *udpPunchReceiverPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, r := range p.receivers {
		r.finish()
	}
	p.receivers = nil
}

func newUDPPunchReceiver(stats *udpPunchStats, close func()) *udpPunchReceiver {
	r := &udpPunchReceiver{stats: stats, close: close}
	r.active.Store(true)
	stats.mu.Lock()
	stats.active++
	stats.mu.Unlock()
	return r
}

func (r *udpPunchReceiver) finish() {
	if !r.active.Swap(false) {
		return
	}
	r.stats.mu.Lock()
	r.stats.active--
	r.stats.mu.Unlock()
	if r.close != nil {
		r.close()
	}
}

func readUDPPunchPacket(ctx context.Context, receiver *udpPunchReceiver, read func([]byte) (int, error), buf []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	n, err := read(buf)
	if err == nil {
		return n, nil
	}
	// Expected cancellation and receive expiry are not abnormal read failures.
	if ctx.Err() != nil || !receiver.active.Load() {
		return 0, err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return 0, err
	}
	receiver.stats.mu.Lock()
	receiver.stats.readErrors++
	receiver.stats.exits++
	if receiver.stats.first == nil {
		receiver.stats.first = err
	}
	receiver.stats.mu.Unlock()
	receiver.finish()
	return 0, err
}

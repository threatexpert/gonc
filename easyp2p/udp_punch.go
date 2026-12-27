package easyp2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	mathrand "math/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/threatexpert/gonc/v2/netx"
)

var (
	udpPunchPaceBatch = 25
	udpPunchPaceDelay = 10 * time.Millisecond
)

// udpPunchClientTTL computes the Client-side IP_TTL for step i (0-indexed).
// Short TTL is only useful before the Server wakes up at t=2s (and during the
// first RSP/RDP batch at t=3s to open local CGNAT before the peer opens its
// random ports at t=5s). Once the peer's ports are open, full TTL=64 is used
// so packets survive deep cross-ISP / multi-hop paths.
func udpPunchClientTTL(baseTTL, step int, randomSrcPort, randomDstPort, inSameLAN, relayMode bool) int {
	if inSameLAN || relayMode || baseTTL >= 64 {
		return 64
	}
	switch step {
	case 0:
		return baseTTL
	case 1:
		return max(baseTTL, 8)
	case 2:
		return max(baseTTL, 12)
	case 3:
		if randomSrcPort || randomDstPort {
			return max(baseTTL, 10)
		}
		// Direct easy-vs-easy probes must reach the peer end-to-end once Server opens at t=2s.
		return 64
	default:
		return 64
	}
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

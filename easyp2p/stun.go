package easyp2p

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pion/stun/v3"
	"github.com/threatexpert/gonc/v2/misc"
	"github.com/threatexpert/gonc/v2/netx"
)

var (
	STUNServers []string = []string{
		"tcp://turn.cloudflare.com:80",
		"udp://turn.cloudflare.com:53?3478",
		"udp://stun.l.google.com:19302",
		"stun.gonc.cc:3478",
		"global.turn.twilio.com:3478",
		"stun.nextcloud.com:443",
	}
)

func NetworksForStun(network string) ([]string, error) {
	switch network {
	case "any":
		return []string{"tcp6", "tcp4", "udp4"}, nil
	case "any6":
		return []string{"tcp6"}, nil
	case "any4":
		return []string{"tcp4", "udp4"}, nil
	case "tcp":
		return []string{"tcp6", "tcp4"}, nil
	case "udp":
		return []string{"udp6", "udp4"}, nil
	case "tcp6", "tcp4", "udp6", "udp4":
		return []string{network}, nil
	default:
		return nil, fmt.Errorf("unsupported network type: '%s'", network)
	}
}

// STUNResult struct holds the outcome of a single STUN request.
// It's used both internally and as the return type for the function.
type STUNResult struct {
	Index   int // Original index of the STUN server in the input slice
	Network string
	Local   string // Local IP address and port used for the STUN request
	Nat     string // NAT IP address and port returned by the STUN server
	Remote  string // Stun Server address used
	Elapsed time.Duration
	Err     error // Error, if any, encountered during the STUN request
}

// validateNatIP checks that the NAT IP returned by a STUN server is valid:
// it must not be a private/reserved IP, and must not be the STUN server's own IP.
func validateNatIP(natIP net.IP, remoteAddr net.Addr) error {
	if natIP == nil {
		return fmt.Errorf("NAT IP is nil")
	}

	// Check private/reserved ranges (including RFC 2544 198.18.0.0/15 Fake-IP/TUN range)
	if natIP.IsPrivate() || natIP.IsLoopback() || natIP.IsLinkLocalUnicast() || natIP.IsLinkLocalMulticast() || natIP.IsUnspecified() || netx.IsBenchmarkTUNIP(natIP) {
		return fmt.Errorf("NAT IP %s is a private/reserved address", natIP)
	}

	// Check if NAT IP equals the STUN server's IP
	if remoteAddr != nil {
		remoteHost, _, err := net.SplitHostPort(remoteAddr.String())
		if err == nil {
			remoteIP := net.ParseIP(remoteHost)
			if remoteIP != nil && remoteIP.Equal(natIP) {
				return fmt.Errorf("NAT IP %s is the same as STUN server IP", natIP)
			}
		}
	}

	return nil
}

// validateNatIPFamily rejects an address the peer could not use on network.
// A TUN proxy can carry IPv6 STUN out over IPv4, giving udp6 an IPv4 address;
// the peer then fails that round at once while this side waits to sync it.
func validateNatIPFamily(network string, natIP net.IP) error {
	if strings.HasSuffix(network, "6") == (natIP.To4() != nil) {
		return fmt.Errorf("NAT IP %s does not match network %s", natIP, network)
	}
	return nil
}

// GetPublicIPs attempts to discover public IP addresses using STUN servers.
// It collects as many unique NAT IP addresses (by IP address only, ignoring port)
// as possible within the specified timeout, and returns all results (unique successful ones and errors).
func GetPublicIPs(network, bind string, timeout time.Duration, natIPUniq bool, shPktCon net.PacketConn) ([]*STUNResult, error) {
	return GetPublicIPsContext(context.Background(), network, bind, timeout, natIPUniq, shPktCon)
}

func GetPublicIPsContext(parentCtx context.Context, network, bind string, timeout time.Duration, natIPUniq bool, shPktCon net.PacketConn) ([]*STUNResult, error) {
	binding, err := netx.ParseLocalBinding(bind)
	if err != nil {
		return nil, err
	}
	return getPublicIPs(parentCtx, network, binding, timeout, natIPUniq, shPktCon)
}

func getPublicIPs(parentCtx context.Context, network string, binding netx.LocalBinding, timeout time.Duration, natIPUniq bool, shPktCon net.PacketConn) ([]*STUNResult, error) {
	bind := binding.Endpoint
	if binding.Device != "" {
		ip, err := netx.InterfaceIP(binding.Device, !strings.HasSuffix(network, "6"))
		if err != nil {
			return nil, err
		}
		_, port, _ := net.SplitHostPort(bind)
		if port == "" {
			port = "0"
		}
		bind = net.JoinHostPort(ip.String(), port)
	}

	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel() // Ensure cancel is called to release context resources

	resultsChan := make(chan STUNResult, len(STUNServers)) // Channel to collect results from goroutines
	var wg sync.WaitGroup                                  // WaitGroup to wait for all goroutines to finish

	netLower := strings.ToLower(network)
	isIPv6 := strings.HasSuffix(netLower, "6")
	netProto := "udp"
	var UDPDialer *netx.UDPSessionDialer
	if strings.HasPrefix(netLower, "tcp") {
		netProto = "tcp"
	} else {
		listenNetwork := "udp4"
		if isIPv6 {
			listenNetwork = "udp6"
		}
		localAddr, err := net.ResolveUDPAddr(listenNetwork, bind)
		if err != nil {
			return nil, err
		}
		basedUDPConn := shPktCon
		if basedUDPConn == nil {
			var sharedUDPConn *net.UDPConn
			if s := netx.TunnelNetworkFrom(ctx); s != nil {
				sharedUDPConn, err = s.ListenUDP(ctx, listenNetwork, localAddr)
			} else if binding.Device != "" {
				sharedUDPConn, err = netx.ListenInterfaceUDP(ctx, listenNetwork, localAddr, binding.Device)
			} else {
				sharedUDPConn, err = netx.ListenUDP(listenNetwork, localAddr)
			}
			if err != nil {
				return nil, err
			}
			defer sharedUDPConn.Close()
			basedUDPConn = sharedUDPConn
		}

		logDiscard := misc.NewLog(io.Discard, "[UDPSession] ", log.LstdFlags|log.Lmsgprefix|log.Lshortfile)
		UDPDialer, err = netx.NewUDPSessionDialer(basedUDPConn, false, 4096, logDiscard)
		if err != nil {
			return nil, err
		}
		defer UDPDialer.Close()
	}

	resolveAddr := func(proto string) (string, net.Addr, error) {
		var network string
		if proto == "tcp" {
			network = "tcp4"
			if isIPv6 {
				network = "tcp6"
			}
			addr, err := net.ResolveTCPAddr(network, bind)
			return network, addr, err
		}
		network = "udp4"
		if isIPv6 {
			network = "udp6"
		}
		addr, err := net.ResolveUDPAddr(network, bind)
		return network, addr, err
	}

	resultNetwork := "udp4"
	if netProto == "tcp" {
		resultNetwork = "tcp4"
	}
	if isIPv6 {
		resultNetwork = strings.TrimSuffix(resultNetwork, "4") + "6"
	}
	pendingResults := make(map[int]struct{})
	type dialedEndpoints struct {
		local  string
		remote string
	}
	var dialedMu sync.Mutex
	dialedAddrs := make(map[int]dialedEndpoints)

	for i, rawAddr := range STUNServers {
		scheme := ""
		addr := rawAddr

		// Parse STUN server address scheme
		if strings.HasPrefix(rawAddr, "udp://") {
			scheme = "udp"
			addr = strings.TrimPrefix(rawAddr, "udp://")
		} else if strings.HasPrefix(rawAddr, "tcp://") {
			scheme = "tcp"
			addr = strings.TrimPrefix(rawAddr, "tcp://")
		}

		// Skip STUN servers that don't match the desired network protocol
		if scheme != "" && scheme != netProto {
			continue
		}

		pendingResults[i] = struct{}{}
		wg.Add(1)
		go func(index int, stunAddr string) {
			defer wg.Done()
			startedAt := time.Now()
			sendResult := func(result STUNResult) {
				result.Elapsed = time.Since(startedAt).Truncate(time.Millisecond)
				resultsChan <- result
			}

			// Check if context is already canceled to avoid unnecessary dialing
			if ctx.Err() != nil {
				return
			}
			var err error

			// Get the network type (e.g., "udp4", "tcp6")
			useNetwork, laddr, err := resolveAddr(netProto)
			if err != nil {
				//logSTUN("stun resolve local addr: %s://%s err: %v\n", useNetwork, stunAddr, err)
				sendResult(STUNResult{Index: index, Network: useNetwork, Err: fmt.Errorf("resolveAddr failed: %v", err)})
				return
			}
			var conn net.Conn
			dialer := &net.Dialer{LocalAddr: laddr}
			if strings.HasPrefix(useNetwork, "tcp") {
				if s := netx.TunnelNetworkFrom(ctx); s != nil {
					dialer = s.Dialer(laddr, netx.ControlTCP)
				} else if binding.Device != "" {
					dialer.Control = netx.InterfaceControl(binding.Device, netx.ControlTCP)
				} else {
					dialer.Control = netx.LocalAddrControl(laddr, netx.ControlTCP)
				}
				if strings.Contains(stunAddr, "?") {
					conn, err = netx.DialRace(ctx, useNetwork, stunAddr, dialer.DialContext)
				} else {
					conn, err = dialer.DialContext(ctx, useNetwork, stunAddr)
				}
			} else {
				if strings.Contains(stunAddr, "?") {
					conn, err = netx.DialRace(ctx, useNetwork, stunAddr, UDPDialer.DialContext)
				} else {
					conn, err = UDPDialer.DialContext(ctx, useNetwork, stunAddr)
				}
			}

			if err != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Err: fmt.Errorf("STUN dial failed: %w", err)})
				return
			}
			defer conn.Close() // Ensure connection is closed when the goroutine finishes

			localStr := ""
			if conn.LocalAddr() != nil {
				localStr = conn.LocalAddr().String()
			}
			remoteStr := ""
			if conn.RemoteAddr() != nil {
				remoteStr = conn.RemoteAddr().String()
			}
			dialedMu.Lock()
			dialedAddrs[index] = dialedEndpoints{local: localStr, remote: remoteStr}
			dialedMu.Unlock()

			// For TCP connections, set linger to 0 for immediate close
			if tcpConn, ok := conn.(*net.TCPConn); ok {
				tcpConn.SetLinger(0)
			}

			client, err := stun.NewClient(conn, stun.WithRTO(120*time.Millisecond))
			if err != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Local: localStr, Remote: remoteStr, Err: fmt.Errorf("STUN NewClient failed: %w", err)})
				return
			}
			defer client.Close() // Ensure client is closed when the goroutine finishes
			cancelCloseDone := make(chan struct{})
			stopCancelClose := context.AfterFunc(ctx, func() {
				_ = client.Close()
				close(cancelCloseDone)
			})
			defer func() {
				if !stopCancelClose() {
					<-cancelCloseDone
				}
			}()

			var xorAddr stun.XORMappedAddress
			var noneXorAddr stun.MappedAddress
			var callErr error

			req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)

			err = client.Do(req, func(e stun.Event) {
				if e.Error != nil {
					callErr = e.Error
				} else if err := xorAddr.GetFrom(e.Message); err != nil {
					// 尝试使用非 XOR-MAPPED-ADDRESS 获取地址（某些 STUN 服务器可能只返回 MAPPED-ADDRESS）
					if err2 := noneXorAddr.GetFrom(e.Message); err2 != nil {
						callErr = err
					} else {
						xorAddr.IP = noneXorAddr.IP
						xorAddr.Port = noneXorAddr.Port
					}
				}
			})

			if err != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Local: localStr, Remote: remoteStr, Err: fmt.Errorf("STUN Do failed: %w", err)})
				return
			}
			if callErr != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Local: localStr, Remote: remoteStr, Err: fmt.Errorf("STUN response error: %w", callErr)})
				return
			}

			// Validate the returned NAT IP: reject private IPs, IPs matching the STUN server itself,
			// and IPs of the wrong address family
			err = validateNatIP(xorAddr.IP, conn.RemoteAddr())
			if err == nil {
				err = validateNatIPFamily(useNetwork, xorAddr.IP)
			}
			if err != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Local: localStr, Remote: remoteStr, Err: fmt.Errorf("STUN result invalid from %s: %w", stunAddr, err)})
				return
			}

			// Send the successful result to the channel
			sendResult(STUNResult{
				Index:   index,
				Network: useNetwork,
				Local:   conn.LocalAddr().String(),
				Nat:     xorAddr.String(),
				Remote:  conn.RemoteAddr().String(),
				Err:     nil,
			})

		}(i, addr)

		// The UDP SO_REUSEADDR optimization is no longer necessary as we are not binding to a fixed port.
		// Each dial will get a new random ephemeral port.
	}

	// Goroutine to close the results channel once all workers are done
	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	// --- Collect and filter results ---
	collectedResults := make([]*STUNResult, 0)
	// Use a map to track unique NAT IP addresses (excluding port)
	uniqueNatIPs := make(map[string]bool)

	for {
		select {
		case <-ctx.Done():
			// Timeout or cancelled. Process collected results and exit.
			dialedMu.Lock()
			for index := range pendingResults {
				ep := dialedAddrs[index]
				collectedResults = append(collectedResults, &STUNResult{
					Index:   index,
					Network: resultNetwork,
					Local:   ep.local,
					Remote:  ep.remote,
					Elapsed: timeout.Truncate(time.Millisecond),
					Err:     ctx.Err(),
				})
			}
			dialedMu.Unlock()
			// Drain the channel to ensure all goroutines can finish (and their defers run).
			go func() {
				for range resultsChan {
					// Simply drain; defers in goroutines handle connection/client closure
				}
			}()
			if cause := context.Cause(parentCtx); cause != nil {
				return collectedResults, cause
			}
			if len(collectedResults) > 0 {
				return collectedResults, nil
			} else {
				return nil, ctx.Err() // Return collected results and the context error
			}

		case r, ok := <-resultsChan:
			if !ok {
				// Channel closed, all goroutines finished.
				// Return the collected unique results.
				if cause := context.Cause(parentCtx); cause != nil {
					return collectedResults, cause
				}
				return collectedResults, nil
			}
			delete(pendingResults, r.Index)

			if r.Err == nil {
				// Successfully got a STUN result.
				// Extract the NAT IP address without the port for uniqueness check.
				natIP, _, err := net.SplitHostPort(r.Nat)
				if err != nil {
					// Handle cases where nat string might not be a valid host:port
					// If SplitHostPort fails, assume the whole string is the IP for uniqueness.
					natIP = r.Nat
				}
				_, found := uniqueNatIPs[natIP]
				if !natIPUniq || !found {
					// This NAT IP is unique, add it to our collection.
					uniqueNatIPs[natIP] = true
					collectedResults = append(collectedResults, &STUNResult{
						Index:   r.Index,
						Network: r.Network,
						Local:   r.Local,
						Nat:     r.Nat,
						Remote:  r.Remote,
						Elapsed: r.Elapsed,
						Err:     nil, // No error for successful results
					})
				}
			} else {
				_, found := uniqueNatIPs[""]
				if !natIPUniq || !found {
					// If there's an error, still create one STUNResult for it.
					collectedResults = append(collectedResults, &STUNResult{
						Index:   r.Index,
						Network: r.Network,
						Local:   r.Local,
						Nat:     r.Nat, // Might be empty or partial if error occurred early
						Remote:  r.Remote,
						Elapsed: r.Elapsed,
						Err:     r.Err,
					})
				}
			}
		}
	}
}

// GetFreePort 尝试找到一个可同时绑定 TCP 和 UDP 的端口
func GetFreePort() (int, error) {
	const maxTry = 100

	for i := 0; i < maxTry; i++ {
		// 绑定 TCP 端口
		tcpListener, err := net.Listen("tcp", ":0")
		if err != nil {
			return 0, fmt.Errorf("TCP listen failed: %v", err)
		}

		// 获取系统分配的端口
		addr := tcpListener.Addr().(*net.TCPAddr)
		port := addr.Port

		// 尝试绑定相同端口的 UDP
		udpAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf(":%d", port))
		if err != nil {
			tcpListener.Close()
			return 0, fmt.Errorf("ResolveUDPAddr failed: %v", err)
		}
		udpConn, err := net.ListenUDP("udp", udpAddr)
		if err == nil {
			// 成功，关闭后返回端口
			udpConn.Close()
			tcpListener.Close()
			return port, nil
		}

		// UDP 绑定失败，关闭 TCP 后继续尝试
		tcpListener.Close()
	}

	return 0, fmt.Errorf("no free TCP/UDP ports available")
}

func GetNetworksPublicIPs(networkList []string, bind string, timeout time.Duration, shPktCon net.PacketConn) ([]*STUNResult, error) {
	return GetNetworksPublicIPsContext(context.Background(), networkList, bind, timeout, shPktCon)
}

func GetNetworksPublicIPsContext(ctx context.Context, networkList []string, bind string, timeout time.Duration, shPktCon net.PacketConn) ([]*STUNResult, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	var wg sync.WaitGroup
	resultsChan := make(chan []*STUNResult, len(networkList))
	errorsChan := make(chan error, len(networkList))
	binding, err := netx.ParseLocalBinding(bind)
	if err != nil {
		return nil, err
	}
	bind = binding.Endpoint
	bindUnspecified := false
	if bind == "" {
		bindUnspecified = binding.Device == ""
		port, err := GetFreePort()
		if err != nil {
			return nil, err
		}
		bind = fmt.Sprintf(":%d", port)
	} else if strings.HasSuffix(bind, ":0") {
		host, _, err := net.SplitHostPort(bind)
		if err != nil {
			return nil, fmt.Errorf("invalid bind address: %v", err)
		}
		port, err := GetFreePort()
		if err != nil {
			return nil, err
		}
		bind = net.JoinHostPort(host, fmt.Sprintf("%d", port))
	}

	udpAttemptNumber := 0
	for _, network := range networkList {
		bindAddrCandidate := bind
		if shPktCon != nil {
			if !strings.HasPrefix(network, "udp") {
				continue
			}
			// PacketConn 只支持 UDP
		} else {
			if udpAttemptNumber > 0 && bindUnspecified {
				//并发的时候，除非第一个的udp需要调整端口，
				//例如第一个GetPublicIPs(udp6，5555)成功接着GetPublicIPs(udp4, 5555)就无法绑定这个端口了
				port, err := GetFreePort()
				if err == nil {
					bindAddrCandidate = fmt.Sprintf(":%d", port)
				}
			}
		}
		if strings.HasPrefix(network, "udp") {
			udpAttemptNumber += 1
		}
		wg.Add(1)
		go func(network string) {
			defer wg.Done()
			candidate := binding
			candidate.Endpoint = bindAddrCandidate
			results, err := getPublicIPs(ctx, network, candidate, timeout, false, shPktCon)
			if err != nil {
				errorsChan <- fmt.Errorf("network %s: %v", network, err)
				return
			}
			resultsChan <- results
		}(network)
	}

	wg.Wait()
	close(resultsChan)
	close(errorsChan)

	// Collect and display results
	var allResults []*STUNResult
	for results := range resultsChan {
		allResults = append(allResults, results...)
	}
	if cause := context.Cause(ctx); cause != nil {
		return allResults, cause
	}

	if len(allResults) == 0 {
		return nil, fmt.Errorf("no public IP addresses found or all attempts failed")
	} else {
		return allResults, nil
	}
}

type AnalyzedStunResult struct {
	NATType string `json:"nattype"` // "easy", "hard", "symm"
	Network string `json:"network"`
	LAN     string `json:"lan"`
	NAT     string `json:"nat"`
}

// NatIPLocalKey serves as a key to group results by NAT IP and local address,
// to check port consistency for 'hard' vs 'symm' behavior within a specific NAT IP.
type NatIPLocalKey struct {
	Network string
	Local   string
	NATIP   string // Only NAT IP part
}

func succeededSTUNResults(allResults []*STUNResult) int {
	succeed := 0
	for _, r := range allResults {
		if r.Err != nil {
			continue // Only analyze successful results
		}
		succeed += 1
	}
	return succeed
}

// analyzeSTUNResults analyzes the collected STUN results to determine NAT types
// based on the user's specific logic (primarily port consistency).
func analyzeSTUNResults(allResults []*STUNResult) []*AnalyzedStunResult {
	// Group all successful results by (Network, Local IP:Port)
	groupedByNetworkLocal := make(map[NatIPLocalKey][]*STUNResult)
	for _, r := range allResults {
		if r.Err != nil {
			continue // Only analyze successful results
		}
		natIP, _, _ := net.SplitHostPort(r.Nat)

		key := NatIPLocalKey{Network: r.Network, Local: r.Local, NATIP: natIP}
		groupedByNetworkLocal[key] = append(groupedByNetworkLocal[key], r)
	}

	var analyzedOutputs []*AnalyzedStunResult

	for key, results := range groupedByNetworkLocal {
		if len(results) == 0 {
			continue
		}
		_, lanPortStr, _ := net.SplitHostPort(key.Local)
		_, natPortStr, _ := net.SplitHostPort(results[0].Nat)
		seenPorts := make(map[string]struct{})

		for _, r := range results {
			_, portStr, _ := net.SplitHostPort(r.Nat)
			seenPorts[portStr] = struct{}{}
		}

		if len(results) == 1 {
			if lanPortStr == natPortStr {
				analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
					NATType: "easy",
					Network: key.Network,
					LAN:     key.Local,
					NAT:     results[0].Nat,
				})
			} else {
				analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
					NATType: "hard",
					Network: key.Network,
					LAN:     key.Local,
					NAT:     results[0].Nat,
				})
			}

		} else {
			if len(seenPorts) == 1 {
				if lanPortStr == natPortStr {
					analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
						NATType: "easy",
						Network: key.Network,
						LAN:     key.Local,
						NAT:     results[0].Nat,
					})
				} else {
					analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
						NATType: "hard",
						Network: key.Network,
						LAN:     key.Local,
						NAT:     results[0].Nat,
					})
				}
			} else {
				analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
					NATType: "symm",
					Network: key.Network,
					LAN:     key.Local,
					NAT:     results[0].Nat,
				})
			}
		}
	}

	return analyzedOutputs
}

// func logSTUN(format string, v ...interface{}) {
// 	now := time.Now()
// 	ts := now.Format("15:04:05.000")
// 	args := append([]interface{}{ts}, v...)
// 	fmt.Fprintf(os.Stderr, "[%s] [STUN] "+format+"\n", args...)
// }

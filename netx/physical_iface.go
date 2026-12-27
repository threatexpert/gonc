package netx

import (
	"context"
	"fmt"
	"net"
	"sort"
	"syscall"
	"time"
)

// PhysicalInterface describes an active non-TUN IPv4 network interface.
type PhysicalInterface struct {
	Name  string
	IP    net.IP
	Index int
}

// DefaultBypassDNSServers are public IPv4 DNS servers used when bypassing
// a virtual TUN / Fake-IP resolver (e.g. RFC 2544 198.18.0.0/15).
var DefaultBypassDNSServers = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"1.1.1.1:53",
	"8.8.8.8:53",
}

// IsBenchmarkTUNIP reports whether ip falls in RFC 2544 (198.18.0.0/15),
// commonly used by virtual TUN interfaces and Fake-IP pools.
func IsBenchmarkTUNIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)
}

// isSharedCGNATIP reports whether ip falls in RFC 6598 (100.64.0.0/10).
// It is not hard-rejected (some ISPs assign CGNAT directly), only ranked below
// ordinary RFC1918/public IPv4 addresses.
func isSharedCGNATIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

func hasNonZeroHardwareAddr(hw net.HardwareAddr) bool {
	if len(hw) < 6 {
		return false
	}
	for _, b := range hw {
		if b != 0 {
			return true
		}
	}
	return false
}

func selectUsableIPv4(addrs []net.Addr) net.IP {
	var cgnatFallback net.IP
	for _, addr := range addrs {
		var ip net.IP
		switch a := addr.(type) {
		case *net.IPNet:
			ip = a.IP
		case *net.IPAddr:
			ip = a.IP
		}
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		if ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() || ip4.IsUnspecified() || IsBenchmarkTUNIP(ip4) {
			continue
		}
		if isSharedCGNATIP(ip4) {
			if cgnatFallback == nil {
				cgnatFallback = append(net.IP(nil), ip4...)
			}
			continue
		}
		return append(net.IP(nil), ip4...)
	}
	return cgnatFallback
}

// usablePhysicalIPv4 filters by OS-level link properties only:
// interface must be UP, non-loopback, non-point-to-point (excludes L3 TUN/utun),
// and carry a non-zero hardware MAC address.
func usablePhysicalIPv4(iface net.Interface) net.IP {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
		return nil
	}
	if !hasNonZeroHardwareAddr(iface.HardwareAddr) {
		return nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	return selectUsableIPv4(addrs)
}

func fallbackPhysicalIPv4Interfaces() []PhysicalInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	type ranked struct {
		iface PhysicalInterface
		tier  int
	}
	var candidates []ranked
	for _, iface := range ifaces {
		ip := usablePhysicalIPv4(iface)
		if ip == nil {
			continue
		}
		tier := 2
		if iface.Flags&net.FlagBroadcast != 0 {
			if isSharedCGNATIP(ip) {
				tier = 1
			} else {
				tier = 0
			}
		}
		candidates = append(candidates, ranked{
			iface: PhysicalInterface{Name: iface.Name, IP: ip, Index: iface.Index},
			tier:  tier,
		})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].tier != candidates[j].tier {
			return candidates[i].tier < candidates[j].tier
		}
		return candidates[i].iface.Index < candidates[j].iface.Index
	})
	out := make([]PhysicalInterface, 0, len(candidates))
	for _, c := range candidates {
		out = append(out, c.iface)
	}
	return out
}

// DiscoverPhysicalIPv4Interfaces returns candidate non-TUN IPv4 interfaces
// ordered by routing and link-layer physical preference.
func DiscoverPhysicalIPv4Interfaces() []PhysicalInterface {
	return discoverPhysicalIPv4Interfaces()
}

// InterfaceIPv4Binder returns a socket control callback that binds IPv4 sockets
// directly to the named network interface.
func InterfaceIPv4Binder(device string) (func(syscall.RawConn) error, error) {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, err
	}
	name := iface.Name
	return func(raw syscall.RawConn) error {
		cur, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		return bindNamedInterface(raw, cur, "udp4", "")
	}, nil
}

// NewInterfaceBypassTunnelNetwork builds a TunnelNetwork pinned to the given
// IPv4 physical interface and selects the fastest reachable public DNS server
// (bypassing any Fake-IP system resolver).
func NewInterfaceBypassTunnelNetwork(ctx context.Context, device string, sourceIP net.IP, probeHost string, dnsServers []string) (*TunnelNetwork, string, error) {
	if device == "" {
		return nil, "", fmt.Errorf("missing physical interface name")
	}
	if len(dnsServers) == 0 {
		dnsServers = DefaultBypassDNSServers
	}
	if probeHost == "" {
		probeHost = "stun.gonc.cc"
	}
	binder, err := InterfaceIPv4Binder(device)
	if err != nil {
		return nil, "", err
	}
	source := device
	if sourceIP != nil && sourceIP.To4() != nil {
		source = sourceIP.To4().String()
	}

	probeCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()

	type probeResult struct {
		net    *TunnelNetwork
		server string
		err    error
	}
	results := make(chan probeResult, len(dnsServers))
	for _, srv := range dnsServers {
		srv := srv
		go func() {
			tn, err := NewTunnelNetwork(srv, source, binder)
			if err != nil {
				results <- probeResult{server: srv, err: err}
				return
			}
			ips, err := tn.resolver.LookupNetIP(probeCtx, "ip4", probeHost)
			if err != nil {
				results <- probeResult{server: srv, err: err}
				return
			}
			for _, addr := range ips {
				ip := net.IP(addr.AsSlice())
				if !IsBenchmarkTUNIP(ip) && !ip.IsLoopback() && !ip.IsUnspecified() {
					results <- probeResult{net: tn, server: srv}
					return
				}
			}
			results <- probeResult{server: srv, err: fmt.Errorf("DNS %s returned only non-public/TUN IPs for %s", srv, probeHost)}
		}()
	}

	var firstErr error
	for range dnsServers {
		select {
		case res := <-results:
			if res.err == nil && res.net != nil {
				cancel()
				return res.net, res.server, nil
			}
			if firstErr == nil {
				firstErr = res.err
			}
		case <-probeCtx.Done():
			if firstErr == nil {
				firstErr = probeCtx.Err()
			}
			return nil, "", firstErr
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no reachable bypass DNS server on %s", device)
	}
	return nil, "", firstErr
}

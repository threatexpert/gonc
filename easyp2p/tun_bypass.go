package easyp2p

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"

	"github.com/threatexpert/gonc/v2/netx"
)

var (
	discoverPhysicalIPv4Interfaces = netx.DiscoverPhysicalIPv4Interfaces
	buildBypassTunnelNetwork       = netx.NewInterfaceBypassTunnelNetwork
	detectBypassNATAddressInfo     = DetectNATAddressInfoContext
)

func isUsableBypassIPv4DNS(server string) bool {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		host = strings.Trim(server, "[]")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	return ip4 != nil && !ip4.IsLoopback() && !ip4.IsUnspecified() && !netx.IsBenchmarkTUNIP(ip4)
}

func isBenchmarkTUNAddr(addr string) bool {
	ipStr := extractIP(addr)
	if ipStr == "" {
		return false
	}
	return netx.IsBenchmarkTUNIP(net.ParseIP(ipStr))
}

func hasBenchmarkTUNAddress(addrs []PunchingAddressInfo) bool {
	for _, a := range addrs {
		if a.NatType == "relay" || !strings.HasSuffix(a.Network, "4") {
			continue
		}
		if isBenchmarkTUNAddr(a.Lan) {
			return true
		}
	}
	return false
}

func hasDirectIPv4Address(addrs []PunchingAddressInfo) bool {
	for _, a := range addrs {
		if a.NatType == "relay" || !strings.HasSuffix(a.Network, "4") {
			continue
		}
		return true
	}
	return false
}

func isBenchmarkTUNNetAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		return netx.IsBenchmarkTUNIP(a.IP)
	case *net.TCPAddr:
		return netx.IsBenchmarkTUNIP(a.IP)
	case *net.IPAddr:
		return netx.IsBenchmarkTUNIP(a.IP)
	default:
		return isBenchmarkTUNAddr(addr.String())
	}
}

func stunResultHasBenchmarkTUNIP(r *STUNResult) bool {
	if r == nil {
		return false
	}
	if isBenchmarkTUNAddr(r.Local) || isBenchmarkTUNAddr(r.Remote) {
		return true
	}
	var opErr *net.OpError
	if errors.As(r.Err, &opErr) {
		if isBenchmarkTUNNetAddr(opErr.Addr) || isBenchmarkTUNNetAddr(opErr.Source) {
			return true
		}
	}
	return false
}

func hasBenchmarkTUNSTUNError(addresses []PunchingAddressInfo, results []*STUNResult) bool {
	if hasDirectIPv4Address(addresses) {
		return false
	}
	for _, r := range results {
		if r == nil || r.Err == nil || !strings.HasSuffix(r.Network, "4") {
			continue
		}
		if stunResultHasBenchmarkTUNIP(r) {
			return true
		}
	}
	return false
}

func ipv4NetworksFrom(networks []string) []string {
	var out []string
	for _, n := range networks {
		if strings.HasSuffix(strings.ToLower(n), "4") {
			out = append(out, n)
		}
	}
	return out
}

func selectBypassDNSProbeHost(stunServers []string) (host string, needDNS bool) {
	for _, raw := range stunServers {
		s := strings.TrimPrefix(strings.TrimPrefix(raw, "udp://"), "tcp://")
		if idx := strings.IndexByte(s, '?'); idx >= 0 {
			s = s[:idx]
		}
		h, _, err := net.SplitHostPort(s)
		if err != nil {
			h = s
		}
		h = strings.Trim(h, "[]")
		if h == "" || net.ParseIP(h) != nil {
			continue
		}
		needDNS = true
		if h == "stun.gonc.cc" {
			return h, true
		}
		if host == "" {
			host = h
		}
	}
	return host, needDNS
}

func mergePhysicalBypassAddresses(orig, phys []PunchingAddressInfo) []PunchingAddressInfo {
	merged := make([]PunchingAddressInfo, 0, len(orig)+len(phys))
	for _, a := range orig {
		if a.NatType == "relay" || !strings.HasSuffix(a.Network, "4") {
			merged = append(merged, a)
		}
	}
	for _, a := range phys {
		if a.NatType == "relay" || !strings.HasSuffix(a.Network, "4") {
			continue
		}
		if isBenchmarkTUNAddr(a.Lan) {
			continue
		}
		merged = append(merged, a)
	}
	return merged
}

// maybeBypassVirtualTUN detects when default-route STUN fell into a proxy virtual TUN
// (198.18.0.0/15, e.g. FlClash/Clash/mihomo/sing-box) or Fake-IP DNS, and automatically
// re-probes IPv4 STUN directly over the host's physical default-gateway interface.
func maybeBypassVirtualTUN(
	ctx context.Context,
	networks []string,
	bind string,
	relayConn *RelayPacketConn,
	addresses []PunchingAddressInfo,
	stunResults []*STUNResult,
	logWriter io.Writer,
) ([]PunchingAddressInfo, string) {
	if os.Getenv("GONC_NO_TUN_BYPASS") == "1" {
		return addresses, ""
	}
	if bind != "" || netx.TunnelNetworkFrom(ctx) != nil {
		return addresses, ""
	}
	if relayConn != nil && !relayConn.FallbackMode {
		return addresses, ""
	}
	ipv4Nets := ipv4NetworksFrom(networks)
	if len(ipv4Nets) == 0 {
		return addresses, ""
	}
	if !hasBenchmarkTUNAddress(addresses) && !hasBenchmarkTUNSTUNError(addresses, stunResults) {
		return addresses, ""
	}

	p2pLogf(logWriter, "    Detected virtual TUN/Fake-IP network (198.18.0.0/15); probing physical IPv4 interface to bypass TUN...\n")

	ifaces := discoverPhysicalIPv4Interfaces()
	if len(ifaces) == 0 {
		p2pLogf(logWriter, "    No usable physical IPv4 interface found; continuing with default TUN interface\n")
		return addresses, ""
	}

	probeHost, needDNS := selectBypassDNSProbeHost(STUNServers)
	maxTries := min(len(ifaces), 2)

	for i := 0; i < maxTries; i++ {
		if ctx.Err() != nil {
			return addresses, ""
		}
		iface := ifaces[i]
		if iface.IP == nil || iface.IP.To4() == nil || netx.IsBenchmarkTUNIP(iface.IP) {
			continue
		}

		var physNet *netx.TunnelNetwork
		var dnsUsed string
		var err error
		var explicitIPv4DNS string
		if explicitDNS, ok := netx.BoundResolverServer(net.DefaultResolver); ok && isUsableBypassIPv4DNS(explicitDNS) {
			explicitIPv4DNS = explicitDNS
		}
		if needDNS {
			if explicitIPv4DNS != "" {
				physNet, dnsUsed, err = buildBypassTunnelNetwork(ctx, iface.Name, iface.IP, probeHost, []string{explicitIPv4DNS})
			}
			if physNet == nil && ctx.Err() == nil {
				physNet, dnsUsed, err = buildBypassTunnelNetwork(ctx, iface.Name, iface.IP, probeHost, nil)
			}
		} else {
			b, bErr := netx.InterfaceIPv4Binder(iface.Name)
			if bErr != nil {
				err = bErr
			} else {
				defaultDNS := netx.DefaultBypassDNSServers[0]
				if explicitIPv4DNS != "" {
					defaultDNS = explicitIPv4DNS
				}
				physNet, err = netx.NewTunnelNetwork(defaultDNS, iface.IP.To4().String(), b)
			}
		}
		if err != nil {
			p2pLogf(logWriter, "    Bypass probe skipped on %s (%s): %v\n", iface.Name, iface.IP, err)
			continue
		}

		if dnsUsed != "" {
			p2pLogf(logWriter, "    Probing physical interface %s (%s) via DNS %s...\n", iface.Name, iface.IP, dnsUsed)
		} else {
			p2pLogf(logWriter, "    Probing physical interface %s (%s)...\n", iface.Name, iface.IP)
		}

		physCtx := netx.WithTunnelNetwork(ctx, physNet)
		physBind := net.JoinHostPort(iface.IP.To4().String(), "0")
		physAddrs, _, _ := detectBypassNATAddressInfo(physCtx, ipv4Nets, physBind, nil, logWriter)
		if ctx.Err() != nil {
			return addresses, ""
		}

		var validPhys []PunchingAddressInfo
		for _, a := range physAddrs {
			if a.NatType != "relay" && strings.HasSuffix(a.Network, "4") && !isBenchmarkTUNAddr(a.Lan) {
				validPhys = append(validPhys, a)
			}
		}
		if len(validPhys) > 0 {
			p2pLogf(logWriter, "    Using physical interface %s (%s) for IPv4 P2P (bypassing TUN; set GONC_NO_TUN_BYPASS=1 or -local to keep TUN)\n", iface.Name, iface.IP)
			return mergePhysicalBypassAddresses(addresses, validPhys), iface.Name
		}
	}

	p2pLogf(logWriter, "    Physical interface bypass unavailable; continuing with default TUN interface\n")
	return addresses, ""
}

package easyp2p

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"github.com/threatexpert/gonc/v2/netx"
)

func isIPv4Addr(addr net.Addr) bool {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a != nil && a.IP != nil && a.IP.To4() != nil
	case *net.UDPAddr:
		return a != nil && a.IP != nil && a.IP.To4() != nil
	default:
		return false
	}
}

// STUN-derived addresses are not an explicit -local request. Preserve normal
// routing and Linux privilege requirements when no source IP was requested.
func (s *P2PSessionContext) bindsLocalInterface() bool {
	if s == nil {
		return false
	}
	if s.localDevice != "" {
		return true
	}
	ip, err := netip.ParseAddr(s.LocalBindIP)
	return err == nil && !ip.IsUnspecified() && !ip.IsLoopback()
}

func (s *P2PSessionContext) bindsLocalInterfaceFor(local net.Addr) bool {
	if s == nil {
		return false
	}
	if s.bindsLocalInterface() {
		return true
	}
	return s.autoBypassDevice4 != "" && isIPv4Addr(local)
}

func (s *P2PSessionContext) localControl(local net.Addr, previous func(string, string, syscall.RawConn) error) func(string, string, syscall.RawConn) error {
	if s != nil && s.tunnelNetwork != nil {
		return s.tunnelNetwork.Control(previous)
	}
	if s.bindsLocalInterface() {
		if s.localDevice != "" {
			return netx.InterfaceControl(s.localDevice, previous)
		}
		return netx.LocalAddrControl(local, previous)
	}
	if s != nil && s.autoBypassDevice4 != "" && isIPv4Addr(local) {
		return netx.InterfaceControl(s.autoBypassDevice4, previous)
	}
	return previous
}

func (s *P2PSessionContext) listenUDP(network string, local *net.UDPAddr) (*net.UDPConn, error) {
	if s != nil && s.tunnelNetwork != nil {
		return s.tunnelNetwork.ListenUDP(context.Background(), network, local)
	}
	if s.bindsLocalInterface() {
		if s.localDevice != "" {
			return netx.ListenInterfaceUDP(context.Background(), network, local, s.localDevice)
		}
		return netx.ListenUDP(network, local)
	}
	if s != nil && s.autoBypassDevice4 != "" && (strings.HasSuffix(network, "4") || isIPv4Addr(local)) {
		return netx.ListenInterfaceUDP(context.Background(), network, local, s.autoBypassDevice4)
	}
	return net.ListenUDP(network, local)
}

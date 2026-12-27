package netx

import (
	"net"
	"testing"
)

func TestIsBenchmarkTUNIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"198.18.0.1", true},
		{"198.18.0.14", true},
		{"198.19.255.254", true},
		{"198.17.255.255", false},
		{"198.20.0.1", false},
		{"192.168.1.1", false},
		{"172.16.88.36", false},
		{"100.64.0.1", false},
		{"8.8.8.8", false},
		{"2001:db8::1", false},
	}
	for _, tc := range cases {
		if got := IsBenchmarkTUNIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("IsBenchmarkTUNIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if IsBenchmarkTUNIP(nil) {
		t.Error("IsBenchmarkTUNIP(nil) = true, want false")
	}
}

func TestIsSharedCGNATIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"100.64.0.1", true},
		{"100.127.255.254", true},
		{"100.63.255.255", false},
		{"100.128.0.1", false},
		{"192.168.1.1", false},
	}
	for _, tc := range cases {
		if got := isSharedCGNATIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("isSharedCGNATIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestHasNonZeroHardwareAddr(t *testing.T) {
	if hasNonZeroHardwareAddr(nil) {
		t.Error("nil MAC must be rejected")
	}
	if hasNonZeroHardwareAddr(net.HardwareAddr{0, 0, 0, 0, 0, 0}) {
		t.Error("all-zero MAC must be rejected")
	}
	if hasNonZeroHardwareAddr(net.HardwareAddr{1, 2, 3, 4}) {
		t.Error("short MAC must be rejected")
	}
	if !hasNonZeroHardwareAddr(net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}) {
		t.Error("valid 6-byte MAC must be accepted")
	}
}

func TestSelectUsableIPv4PrefersNonCGNATAndRejectsTUN(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.IPv4(198, 18, 0, 1), Mask: net.CIDRMask(16, 32)},
		&net.IPNet{IP: net.IPv4(169, 254, 1, 2), Mask: net.CIDRMask(16, 32)},
		&net.IPNet{IP: net.IPv4(100, 64, 1, 5), Mask: net.CIDRMask(10, 32)},
		&net.IPNet{IP: net.IPv4(192, 168, 50, 124), Mask: net.CIDRMask(24, 32)},
	}
	got := selectUsableIPv4(addrs)
	if !got.Equal(net.IPv4(192, 168, 50, 124)) {
		t.Fatalf("selectUsableIPv4 = %v, want 192.168.50.124", got)
	}

	cgnatOnly := []net.Addr{
		&net.IPNet{IP: net.IPv4(198, 18, 0, 1), Mask: net.CIDRMask(16, 32)},
		&net.IPNet{IP: net.IPv4(100, 64, 1, 5), Mask: net.CIDRMask(10, 32)},
	}
	if got := selectUsableIPv4(cgnatOnly); !got.Equal(net.IPv4(100, 64, 1, 5)) {
		t.Fatalf("selectUsableIPv4(cgnatOnly) = %v, want 100.64.1.5", got)
	}
}

func TestUsablePhysicalIPv4RejectsPointToPointAndMissingMAC(t *testing.T) {
	p2p := net.Interface{
		Flags:        net.FlagUp | net.FlagPointToPoint,
		HardwareAddr: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
	}
	if ip := usablePhysicalIPv4(p2p); ip != nil {
		t.Fatalf("point-to-point interface must be rejected, got %v", ip)
	}
	noMAC := net.Interface{
		Flags: net.FlagUp | net.FlagBroadcast,
	}
	if ip := usablePhysicalIPv4(noMAC); ip != nil {
		t.Fatalf("interface without MAC must be rejected, got %v", ip)
	}
}

func TestDiscoverPhysicalIPv4InterfacesReturnsValidNonTUN(t *testing.T) {
	ifaces := DiscoverPhysicalIPv4Interfaces()
	for _, iface := range ifaces {
		if iface.Name == "" {
			t.Fatalf("empty interface name in %+v", iface)
		}
		if iface.IP == nil || iface.IP.To4() == nil {
			t.Fatalf("non-IPv4 address in %+v", iface)
		}
		if IsBenchmarkTUNIP(iface.IP) || iface.IP.IsLoopback() || iface.IP.IsLinkLocalUnicast() {
			t.Fatalf("invalid physical IP returned: %+v", iface)
		}
		osIface, err := net.InterfaceByIndex(iface.Index)
		if err != nil {
			t.Fatalf("InterfaceByIndex(%d): %v", iface.Index, err)
		}
		if osIface.Flags&net.FlagPointToPoint != 0 || !hasNonZeroHardwareAddr(osIface.HardwareAddr) {
			t.Fatalf("returned non-physical interface: %+v (flags=%v mac=%v)", iface, osIface.Flags, osIface.HardwareAddr)
		}
	}
}

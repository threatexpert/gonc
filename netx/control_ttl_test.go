package netx

import (
	"net"
	"testing"
)

func TestSetUDPTTLSupportsIPv4AndIPv6(t *testing.T) {
	c4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer c4.Close()
	if err := SetUDPTTL(c4, 3); err != nil {
		t.Fatalf("SetUDPTTL(udp4, 3) failed: %v", err)
	}
	if err := SetUDPTTL(c4, 64); err != nil {
		t.Fatalf("SetUDPTTL(udp4, 64) failed: %v", err)
	}

	c6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("udp6 loopback unavailable: %v", err)
	}
	defer c6.Close()
	if err := SetUDPTTL(c6, 3); err != nil {
		t.Fatalf("SetUDPTTL(udp6, 3) failed: %v", err)
	}
	if err := SetUDPTTL(c6, 64); err != nil {
		t.Fatalf("SetUDPTTL(udp6, 64) failed: %v", err)
	}
}

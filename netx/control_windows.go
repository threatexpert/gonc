package netx

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

func ControlUDP(network, address string, c syscall.RawConn) (err error) {
	c.Control(func(fd uintptr) {
		if err = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1); err != nil {
			return
		}
	})

	return
}

var ControlTCP = ControlUDP

func SetUDPTTL(pconn net.PacketConn, ttl int) error {
	conn, ok := pconn.(*net.UDPConn)
	if !ok {
		return fmt.Errorf("expected *net.UDPConn, got %T", pconn)
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("get rawconn error: %v", err)
	}

	isIPv6 := false
	if laddr, ok := conn.LocalAddr().(*net.UDPAddr); ok && laddr.IP != nil && laddr.IP.To4() == nil {
		isIPv6 = true
	}

	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		if isIPv6 {
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, ttl)
			return
		}
		sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_TTL, ttl)
	})
	if sockErr != nil {
		return sockErr
	}
	if err != nil {
		return err
	}
	return nil
}

// isMessageSizeError checks for the "message too long" error on Windows.
func isMessageSizeError(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		var sysErr *os.SyscallError
		if errors.As(opErr.Err, &sysErr) {
			// On Windows, the error is WSAEMSGSIZE
			return sysErr.Err == windows.WSAEMSGSIZE
		}
	}
	return false
}

// IsAddrInUseError reports whether err is a socket address-in-use bind error.
func IsAddrInUseError(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE)
}

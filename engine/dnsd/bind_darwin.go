//go:build darwin

package main

import (
	"fmt"
	"net"
	"syscall"
	"time"
)

// Darwin netinet/in.h socket options for forcing egress on a specific interface.
const (
	ipBoundIf   = 0x19 // IP_BOUND_IF
	ipv6BoundIf = 0x7d // IPV6_BOUND_IF
)

func controlBindInterface(ifIndex int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if ifIndex <= 0 {
			return nil
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			switch network {
			case "udp6", "tcp6", "ip6":
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6BoundIf, ifIndex)
			default:
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIf, ifIndex)
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

func dialOnInterface(network, ifaceName string, localIP net.IP, target string, timeout time.Duration) (net.Conn, error) {
	var ifIndex int
	if ifaceName != "" {
		ifi, err := net.InterfaceByName(ifaceName)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceName, err)
		}
		ifIndex = ifi.Index
	}

	d := &net.Dialer{
		Timeout: timeout,
		Control: controlBindInterface(ifIndex),
	}
	if localIP != nil {
		switch network {
		case "udp", "udp4", "udp6":
			d.LocalAddr = &net.UDPAddr{IP: localIP}
		case "tcp", "tcp4", "tcp6":
			d.LocalAddr = &net.TCPAddr{IP: localIP}
		}
	}
	return d.Dial(network, target)
}

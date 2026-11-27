//go:build !darwin

package main

import (
	"net"
	"time"
)

func dialOnInterface(network, ifaceName string, localIP net.IP, target string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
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

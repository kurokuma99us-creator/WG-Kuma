package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

type ResolveResult struct {
	Host   string   `json:"host"`
	IP     string   `json:"ip"`
	AllIPs []string `json:"all_ips"`
	TTL    uint32   `json:"ttl"`
	Server string   `json:"server"`
	Iface  string   `json:"iface"`
}

func randomQueryID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano() & 0xffff)
	}
	return binary.BigEndian.Uint16(b[:])
}

func normalizeServerAddr(server string) string {
	s := strings.TrimSpace(server)
	if s == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "53")
}

func exchangeUDP(ifaceName string, localIP net.IP, server string, query []byte, timeout time.Duration) ([]byte, error) {
	network := "udp4"
	if host, _, err := net.SplitHostPort(server); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			network = "udp6"
		}
	}
	conn, err := dialOnInterface(network, ifaceName, localIP, server, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	return resp[:n], nil
}

func exchangeTCP(ifaceName string, localIP net.IP, server string, query []byte, timeout time.Duration) ([]byte, error) {
	network := "tcp4"
	if host, _, err := net.SplitHostPort(server); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			network = "tcp6"
		}
	}
	conn, err := dialOnInterface(network, ifaceName, localIP, server, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 || respLen > 65535 {
		return nil, errMalformedDNS
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// ResolveOnInterface resolves host strictly using the specified interface and DNS servers.
func ResolveOnInterface(host, ifaceName string, dnsServers []string, timeout time.Duration) (ResolveResult, error) {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return ResolveResult{}, errors.New("empty host")
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		return ResolveResult{
			Host:   trimmed,
			IP:     ip.String(),
			AllIPs: []string{ip.String()},
			TTL:    0,
			Server: "literal",
			Iface:  ifaceName,
		}, nil
	}

	var servers []string
	for _, s := range dnsServers {
		if norm := normalizeServerAddr(s); norm != "" {
			servers = append(servers, norm)
		}
	}
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "8.8.8.8:53", "223.5.5.5:53"}
	}

	var lastErr error
	for _, srv := range servers {
		id := randomQueryID()
		query, err := buildQuery(id, trimmed, dnsTypeA)
		if err != nil {
			return ResolveResult{}, err
		}

		resp, err := exchangeUDP(ifaceName, nil, srv, query, timeout)
		if err == nil {
			ips, ttl, perr := parseIPAnswers(resp, id, dnsTypeA)
			if errors.Is(perr, errTruncatedDNS) {
				resp, err = exchangeTCP(ifaceName, nil, srv, query, timeout)
				if err == nil {
					ips, ttl, perr = parseIPAnswers(resp, id, dnsTypeA)
				}
			}
			if err == nil && perr == nil && len(ips) > 0 {
				all := make([]string, len(ips))
				for i, ip := range ips {
					all[i] = ip.String()
				}
				return ResolveResult{
					Host:   trimmed,
					IP:     all[0],
					AllIPs: all,
					TTL:    ttl,
					Server: srv,
					Iface:  ifaceName,
				}, nil
			}
			if perr != nil {
				lastErr = fmt.Errorf("%s: %w", srv, perr)
				continue
			}
			lastErr = fmt.Errorf("%s: no A records for %s", srv, trimmed)
			continue
		}
		lastErr = fmt.Errorf("%s: %w", srv, err)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("failed to resolve %s", trimmed)
	}
	return ResolveResult{}, lastErr
}

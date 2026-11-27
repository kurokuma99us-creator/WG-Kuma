package main

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func startMockDNS(t *testing.T, answerIP net.IP) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			id := binary.BigEndian.Uint16(buf[0:2])
			name, err := extractQuestionName(buf[:n])
			if err != nil {
				continue
			}
			resp := buildAResponse(id, name, answerIP, 60)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func TestProxySplitBypassVsTunnel(t *testing.T) {
	physSrv, stopPhys := startMockDNS(t, net.IPv4(198, 51, 100, 10))
	defer stopPhys()
	tunSrv, stopTun := startMockDNS(t, net.IPv4(10, 88, 0, 5))
	defer stopTun()

	// Find a free port on 127.0.0.1 for test listener
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := probe.LocalAddr().String()
	_ = probe.Close()

	proxy := NewDNSProxy(ProxyConfig{
		ListenAddr:    listenAddr,
		TunnelDNS:     []string{tunSrv},
		PhysDNS:       []string{physSrv},
		BypassDomains: []string{"ddns.myserver.org"},
		TimeoutMs:     2000,
	}, "")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- proxy.Start(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	time.Sleep(80 * time.Millisecond)

	// 1. Bypass domain (WireGuard Endpoint DDNS) must hit physical DNS
	resBypass, err := ResolveOnInterface("ddns.myserver.org", "", []string{listenAddr}, 2*time.Second)
	if err != nil {
		t.Fatalf("bypass resolve failed: %v", err)
	}
	if resBypass.IP != "198.51.100.10" {
		t.Fatalf("bypass domain got %s want 198.51.100.10", resBypass.IP)
	}

	// 2. Normal/internal domain must hit tunnel DNS
	resTun, err := ResolveOnInterface("nas.internal", "", []string{listenAddr}, 2*time.Second)
	if err != nil {
		t.Fatalf("tunnel resolve failed: %v", err)
	}
	if resTun.IP != "10.88.0.5" {
		t.Fatalf("tunnel domain got %s want 10.88.0.5", resTun.IP)
	}
}

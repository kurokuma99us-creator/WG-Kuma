package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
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

func startMockTCPDNS(t *testing.T, answerIP net.IP) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				qlen := int(binary.BigEndian.Uint16(lb[:]))
				q := make([]byte, qlen)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				id := binary.BigEndian.Uint16(q[0:2])
				name, err := extractQuestionName(q)
				if err != nil {
					return
				}
				resp := buildAResponse(id, name, answerIP, 90)
				frame := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
				copy(frame[2:], resp)
				_, _ = c.Write(frame)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func allocFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.LocalAddr().String()
	_ = probe.Close()
	return addr
}

func startTestProxy(t *testing.T, proxy *DNSProxy) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- proxy.Start(ctx)
	}()
	select {
	case <-proxy.Ready():
	case err := <-done:
		t.Fatalf("proxy exited before ready: %v", err)
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for proxy ready")
	}
	return func() {
		cancel()
		<-done
	}
}

func TestProxySplitBypassVsTunnel(t *testing.T) {
	physSrv, stopPhys := startMockDNS(t, net.IPv4(198, 51, 100, 10))
	defer stopPhys()
	tunSrv, stopTun := startMockDNS(t, net.IPv4(10, 88, 0, 5))
	defer stopTun()

	listenAddr := allocFreeLoopbackAddr(t)
	proxy := NewDNSProxy(ProxyConfig{
		ListenAddr:    listenAddr,
		TunnelDNS:     []string{tunSrv},
		PhysDNS:       []string{physSrv},
		BypassDomains: []string{"ddns.myserver.org"},
		TimeoutMs:     2000,
	}, "")
	defer startTestProxy(t, proxy)()

	resBypass, err := ResolveOnInterface("ddns.myserver.org", "", []string{listenAddr}, 2*time.Second)
	if err != nil {
		t.Fatalf("bypass resolve failed: %v", err)
	}
	if resBypass.IP != "198.51.100.10" {
		t.Fatalf("bypass domain got %s want 198.51.100.10", resBypass.IP)
	}

	resTun, err := ResolveOnInterface("nas.internal", "", []string{listenAddr}, 2*time.Second)
	if err != nil {
		t.Fatalf("tunnel resolve failed: %v", err)
	}
	if resTun.IP != "10.88.0.5" {
		t.Fatalf("tunnel domain got %s want 10.88.0.5", resTun.IP)
	}
}

func TestProxyTCPForwarding(t *testing.T) {
	tunTCP, stopTun := startMockTCPDNS(t, net.IPv4(10, 99, 0, 7))
	defer stopTun()

	listenAddr := allocFreeLoopbackAddr(t)
	proxy := NewDNSProxy(ProxyConfig{
		ListenAddr: listenAddr,
		TunnelDNS:  []string{tunTCP},
		TimeoutMs:  2000,
	}, "")
	defer startTestProxy(t, proxy)()

	query, err := buildQuery(0x4321, "tcp.internal", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := exchangeTCP("", nil, proxy.TCPAddr().String(), query, 2*time.Second)
	if err != nil {
		t.Fatalf("TCP proxy exchange failed: %v", err)
	}
	ips, ttl, err := parseIPAnswers(resp, 0x4321, dnsTypeA)
	if err != nil || len(ips) != 1 || ips[0].String() != "10.99.0.7" || ttl != 90 {
		t.Fatalf("unexpected TCP answer: ips=%v ttl=%d err=%v", ips, ttl, err)
	}
}

func TestProxyReloadFromFile(t *testing.T) {
	srv1, stop1 := startMockDNS(t, net.IPv4(10, 1, 1, 1))
	defer stop1()
	srv2, stop2 := startMockDNS(t, net.IPv4(10, 2, 2, 2))
	defer stop2()

	listenAddr := allocFreeLoopbackAddr(t)
	cfgPath := filepath.Join(t.TempDir(), "dnsd.json")

	writeCfg := func(tun string) {
		raw, err := json.Marshal(ProxyConfig{
			ListenAddr: listenAddr,
			TunnelDNS:  []string{tun},
			TimeoutMs:  2000,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeCfg(srv1)
	cfg, err := LoadProxyConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	proxy := NewDNSProxy(cfg, cfgPath)
	defer startTestProxy(t, proxy)()

	r1, err := ResolveOnInterface("svc.lan", "", []string{listenAddr}, 2*time.Second)
	if err != nil || r1.IP != "10.1.1.1" {
		t.Fatalf("before reload got ip=%s err=%v", r1.IP, err)
	}

	writeCfg(srv2)
	if err := proxy.ReloadFromFile(); err != nil {
		t.Fatalf("ReloadFromFile failed: %v", err)
	}

	r2, err := ResolveOnInterface("svc.lan", "", []string{listenAddr}, 2*time.Second)
	if err != nil || r2.IP != "10.2.2.2" {
		t.Fatalf("after reload got ip=%s err=%v", r2.IP, err)
	}
}

func TestProxyServFailWhenNoUpstream(t *testing.T) {
	listenAddr := allocFreeLoopbackAddr(t)
	proxy := NewDNSProxy(ProxyConfig{
		ListenAddr: listenAddr,
		TunnelDNS:  nil,
		TimeoutMs:  300,
	}, "")
	defer startTestProxy(t, proxy)()

	q, err := buildQuery(0x55aa, "dead.internal", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := exchangeUDP("", nil, listenAddr, q, 2*time.Second)
	if err != nil {
		t.Fatalf("expected SERVFAIL reply, got transport error: %v", err)
	}
	if len(resp) < 12 {
		t.Fatalf("short SERVFAIL reply: %d bytes", len(resp))
	}
	rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x000f
	if rcode != 2 {
		t.Fatalf("got rcode=%d want 2 (SERVFAIL)", rcode)
	}
}

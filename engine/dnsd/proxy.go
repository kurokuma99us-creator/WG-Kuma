package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

type ProxyConfig struct {
	ListenAddr      string   `json:"listen_addr"`
	TunnelInterface string   `json:"tunnel_interface"`
	TunnelIP        string   `json:"tunnel_ip"`
	TunnelDNS       []string `json:"tunnel_dns"`
	PhysInterface   string   `json:"phys_interface"`
	PhysDNS         []string `json:"phys_dns"`
	BypassDomains   []string `json:"bypass_domains"`
	TimeoutMs       int      `json:"timeout_ms"`
}

type DNSProxy struct {
	mu          sync.RWMutex
	cfg         ProxyConfig
	configPath  string
	udpConn     net.PacketConn
	tcpListener net.Listener
	readyOnce   sync.Once
	readyCh     chan struct{}
}

func NewDNSProxy(cfg ProxyConfig, configPath string) *DNSProxy {
	if cfg.TimeoutMs <= 0 {
		cfg.TimeoutMs = 3500
	}
	return &DNSProxy{
		cfg:        cfg,
		configPath: configPath,
		readyCh:    make(chan struct{}),
	}
}

// Ready is closed once both UDP and TCP sockets are bound and accepting traffic.
func (p *DNSProxy) Ready() <-chan struct{} {
	return p.readyCh
}

func LoadProxyConfig(path string) (ProxyConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ProxyConfig{}, err
	}
	var cfg ProxyConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return ProxyConfig{}, err
	}
	if cfg.TimeoutMs <= 0 {
		cfg.TimeoutMs = 3500
	}
	return cfg, nil
}

func (p *DNSProxy) ReloadFromFile() error {
	if p.configPath == "" {
		return nil
	}
	cfg, err := LoadProxyConfig(p.configPath)
	if err != nil {
		return err
	}
	p.mu.Lock()
	// Keep original ListenAddr; update upstream routing targets live.
	cfg.ListenAddr = p.cfg.ListenAddr
	p.cfg = cfg
	p.mu.Unlock()
	log.Printf("reloaded DNS proxy config: tunnel=%s phys=%s bypass=%v",
		cfg.TunnelInterface, cfg.PhysInterface, cfg.BypassDomains)
	return nil
}

func (p *DNSProxy) UpdateConfig(cfg ProxyConfig) {
	if cfg.TimeoutMs <= 0 {
		cfg.TimeoutMs = 3500
	}
	p.mu.Lock()
	p.cfg = cfg
	p.mu.Unlock()
}

func (p *DNSProxy) snapshotConfig() ProxyConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cfg
}

func (p *DNSProxy) Start(ctx context.Context) error {
	cfg := p.snapshotConfig()
	if cfg.ListenAddr == "" {
		return errors.New("listen_addr is required")
	}
	udpConn, err := net.ListenPacket("udp4", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", cfg.ListenAddr, err)
	}
	tcpListener, err := net.Listen("tcp4", cfg.ListenAddr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("listen tcp %s: %w", cfg.ListenAddr, err)
	}
	p.mu.Lock()
	p.udpConn = udpConn
	p.tcpListener = tcpListener
	p.mu.Unlock()

	p.readyOnce.Do(func() { close(p.readyCh) })

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		p.serveUDP(udpConn)
	}()
	go func() {
		defer wg.Done()
		p.serveTCP(tcpListener)
	}()

	<-ctx.Done()
	_ = udpConn.Close()
	_ = tcpListener.Close()
	wg.Wait()
	return nil
}

func (p *DNSProxy) UDPAddr() net.Addr {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.udpConn == nil {
		return nil
	}
	return p.udpConn.LocalAddr()
}

func (p *DNSProxy) TCPAddr() net.Addr {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.tcpListener == nil {
		return nil
	}
	return p.tcpListener.Addr()
}

func (p *DNSProxy) serveUDP(udpConn net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go func(query []byte, clientAddr net.Addr) {
			resp, err := p.forward(query, false)
			if err != nil {
				resp = buildServFail(query)
			}
			if len(resp) > 0 {
				_, _ = udpConn.WriteTo(resp, clientAddr)
			}
		}(pkt, addr)
	}
}

func (p *DNSProxy) serveTCP(tcpListener net.Listener) {
	for {
		conn, err := tcpListener.Accept()
		if err != nil {
			return
		}
		go p.handleTCPConn(conn)
	}
}

func (p *DNSProxy) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qlen < 12 || qlen > 65535 {
		return
	}
	query := make([]byte, qlen)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}
	resp, err := p.forward(query, true)
	if err != nil {
		resp = buildServFail(query)
	}
	if len(resp) == 0 {
		return
	}
	frame := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
	copy(frame[2:], resp)
	_, _ = conn.Write(frame)
}

func (p *DNSProxy) forward(query []byte, useTCP bool) ([]byte, error) {
	cfg := p.snapshotConfig()
	qname, err := extractQuestionName(query)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond

	usePhys := domainMatchesList(qname, cfg.BypassDomains)
	var (
		iface   string
		localIP net.IP
		servers []string
	)
	if usePhys {
		iface = cfg.PhysInterface
		servers = cfg.PhysDNS
		if len(servers) == 0 {
			servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
		}
	} else {
		iface = cfg.TunnelInterface
		if cfg.TunnelIP != "" {
			localIP = net.ParseIP(cfg.TunnelIP)
		}
		servers = cfg.TunnelDNS
	}

	var lastErr error
	for _, rawSrv := range servers {
		srv := normalizeServerAddr(rawSrv)
		if srv == "" {
			continue
		}
		var resp []byte
		if useTCP {
			resp, err = exchangeTCP(iface, localIP, srv, query, timeout)
		} else {
			resp, err = exchangeUDP(iface, localIP, srv, query, timeout)
		}
		if err == nil && len(resp) >= 12 {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		return nil, errors.New("no upstream DNS servers configured")
	}
	return nil, lastErr
}

func buildServFail(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	resp := make([]byte, len(query))
	copy(resp, query)
	// Set QR=1, keep OPCODE/RD, set RA=1, RCODE=2 (SERVFAIL)
	flags := binary.BigEndian.Uint16(query[2:4])
	respFlags := (flags & 0x7900) | 0x8082
	binary.BigEndian.PutUint16(resp[2:4], respFlags)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

package main

import (
	"encoding/binary"
	"net"
	"testing"
)

func buildAResponse(id uint16, qname string, ip net.IP, ttl uint32) []byte {
	q, err := buildQuery(id, qname, dnsTypeA)
	if err != nil {
		panic(err)
	}
	resp := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1, RD=1, RA=1, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1

	// Answer RR using compression pointer to offset 12 (0xC00C)
	var ans [16]byte
	binary.BigEndian.PutUint16(ans[0:2], 0xc00c)
	binary.BigEndian.PutUint16(ans[2:4], dnsTypeA)
	binary.BigEndian.PutUint16(ans[4:6], dnsClassIN)
	binary.BigEndian.PutUint32(ans[6:10], ttl)
	binary.BigEndian.PutUint16(ans[10:12], 4)
	copy(ans[12:16], ip.To4())
	return append(resp, ans[:]...)
}

func TestDNSWireBuildAndParse(t *testing.T) {
	q, err := buildQuery(0x1234, "vpn.example.com", dnsTypeA)
	if err != nil {
		t.Fatalf("buildQuery failed: %v", err)
	}
	name, err := extractQuestionName(q)
	if err != nil {
		t.Fatalf("extractQuestionName failed: %v", err)
	}
	if name != "vpn.example.com" {
		t.Fatalf("got qname %q want %q", name, "vpn.example.com")
	}

	resp := buildAResponse(0x1234, "vpn.example.com", net.IPv4(203, 0, 113, 42), 120)
	ips, ttl, err := parseIPAnswers(resp, 0x1234, dnsTypeA)
	if err != nil {
		t.Fatalf("parseIPAnswers failed: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "203.0.113.42" {
		t.Fatalf("unexpected ips: %v", ips)
	}
	if ttl != 120 {
		t.Fatalf("got ttl %d want 120", ttl)
	}
}

func TestDomainMatchesList(t *testing.T) {
	patterns := []string{"vpn.home.example", "*.local", "corp.internal."}
	cases := []struct {
		domain string
		want   bool
	}{
		{"vpn.home.example", true},
		{"sub.vpn.home.example", true},
		{"VPN.HOME.EXAMPLE.", true},
		{"notvpn.home.example", false},
		{"printer.local", true},
		{"local", true},
		{"nas.corp.internal", true},
		{"example.com", false},
	}
	for _, tc := range cases {
		if got := domainMatchesList(tc.domain, patterns); got != tc.want {
			t.Errorf("domainMatchesList(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}

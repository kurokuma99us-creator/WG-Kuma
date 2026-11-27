package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	dnsTypeA    uint16 = 1
	dnsTypeAAAA uint16 = 28
	dnsClassIN  uint16 = 1
)

var (
	errMalformedDNS = errors.New("malformed DNS packet")
	errTruncatedDNS = errors.New("DNS response truncated")
)

// buildQuery encodes a standard recursive DNS query for name and qtype.
func buildQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	clean := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if clean == "" || len(clean) > 253 {
		return nil, fmt.Errorf("invalid DNS name: %q", name)
	}
	labels := strings.Split(clean, ".")
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD = 1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT = 1

	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q in %q", label, name)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0) // root terminator

	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], dnsClassIN)
	buf = append(buf, tail[:]...)
	return buf, nil
}

// decodeName reads a DNS domain name (supporting RFC 1035 compression pointers)
// starting at offset and returns the normalized lowercase name and next offset.
func decodeName(msg []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, errMalformedDNS
	}
	var labels []string
	cur := offset
	nextOffset := -1
	jumps := 0

	for {
		if cur >= len(msg) {
			return "", 0, errMalformedDNS
		}
		length := int(msg[cur])
		if length == 0 {
			if nextOffset < 0 {
				nextOffset = cur + 1
			}
			break
		}
		// Compression pointer: top two bits are 11
		if length&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				return "", 0, errMalformedDNS
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3fff)
			if ptr >= len(msg) {
				return "", 0, errMalformedDNS
			}
			if nextOffset < 0 {
				nextOffset = cur + 2
			}
			cur = ptr
			jumps++
			if jumps > 32 {
				return "", 0, errMalformedDNS
			}
			continue
		}
		if length&0xc0 != 0 {
			return "", 0, errMalformedDNS
		}
		cur++
		if cur+length > len(msg) {
			return "", 0, errMalformedDNS
		}
		labels = append(labels, strings.ToLower(string(msg[cur:cur+length])))
		cur += length
		if len(labels) > 128 {
			return "", 0, errMalformedDNS
		}
	}
	return strings.Join(labels, "."), nextOffset, nil
}

// extractQuestionName returns the first QNAME from a raw DNS wire message.
func extractQuestionName(msg []byte) (string, error) {
	if len(msg) < 12 {
		return "", errMalformedDNS
	}
	qdcount := binary.BigEndian.Uint16(msg[4:6])
	if qdcount == 0 {
		return "", errMalformedDNS
	}
	name, next, err := decodeName(msg, 12)
	if err != nil {
		return "", err
	}
	if next+4 > len(msg) {
		return "", errMalformedDNS
	}
	return name, nil
}

// parseIPAnswers extracts matching A or AAAA records and minimum TTL from a DNS response.
func parseIPAnswers(msg []byte, expectedID uint16, wantType uint16) ([]net.IP, uint32, error) {
	if len(msg) < 12 {
		return nil, 0, errMalformedDNS
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	if id != expectedID {
		return nil, 0, fmt.Errorf("DNS response ID mismatch: got %d want %d", id, expectedID)
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, 0, errMalformedDNS
	}
	if flags&0x0200 != 0 {
		return nil, 0, errTruncatedDNS
	}
	rcode := flags & 0x000f
	if rcode != 0 {
		return nil, 0, fmt.Errorf("DNS error rcode=%d", rcode)
	}

	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))

	offset := 12
	for i := 0; i < qdcount; i++ {
		_, next, err := decodeName(msg, offset)
		if err != nil {
			return nil, 0, err
		}
		offset = next + 4
		if offset > len(msg) {
			return nil, 0, errMalformedDNS
		}
	}

	var ips []net.IP
	var minTTL uint32
	for i := 0; i < ancount; i++ {
		_, next, err := decodeName(msg, offset)
		if err != nil {
			return nil, 0, err
		}
		if next+10 > len(msg) {
			return nil, 0, errMalformedDNS
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rrClass := binary.BigEndian.Uint16(msg[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdlen
		if rdataEnd > len(msg) {
			return nil, 0, errMalformedDNS
		}
		offset = rdataEnd

		if rrClass != dnsClassIN || rrType != wantType {
			continue
		}
		if wantType == dnsTypeA && rdlen == 4 {
			ip := make(net.IP, 4)
			copy(ip, msg[rdataStart:rdataEnd])
			ips = append(ips, ip)
		} else if wantType == dnsTypeAAAA && rdlen == 16 {
			ip := make(net.IP, 16)
			copy(ip, msg[rdataStart:rdataEnd])
			ips = append(ips, ip)
		} else {
			continue
		}
		if len(ips) == 1 || ttl < minTTL {
			minTTL = ttl
		}
	}
	return ips, minTTL, nil
}

// domainMatchesList reports whether qname equals or is a subdomain of any pattern.
func domainMatchesList(qname string, patterns []string) bool {
	q := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if q == "" {
		return false
	}
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(raw), "."), "*."))
		if p == "" {
			continue
		}
		if q == p || strings.HasSuffix(q, "."+p) {
			return true
		}
	}
	return false
}

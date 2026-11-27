package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// ── reference checksums, computed from scratch (not the code under test) ──
func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}
func sum(b []byte, s uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}
func ipCk(hdr []byte) uint16 {
	h := append([]byte(nil), hdr...)
	h[10], h[11] = 0, 0
	return ^fold(sum(h, 0))
}
func l4Ck(proto byte, src, dst, seg []byte) uint16 {
	s := sum(src, 0)
	s = sum(dst, s)
	s += uint32(proto) + uint32(len(seg))
	c := append([]byte(nil), seg...)
	off := map[byte]int{6: 16, 17: 6}[proto]
	c[off], c[off+1] = 0, 0
	return ^fold(sum(c, s))
}

// pkt builds ip(+l4) with correct checksums.
func pkt(proto byte, src, dst [4]byte, sport, dport uint16, fragOff uint16) []byte {
	l4len := 20
	if proto == 17 {
		l4len = 8
	}
	if proto == 1 {
		l4len = 8
	}
	p := make([]byte, 20+l4len)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[6:8], fragOff)
	p[8] = 64
	p[9] = proto
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	l4 := p[20:]
	switch proto {
	case 6, 17:
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
		if proto == 6 {
			l4[12] = 5 << 4
		} else {
			binary.BigEndian.PutUint16(l4[4:6], uint16(l4len))
		}
		if fragOff&0x1fff == 0 {
			off := map[byte]int{6: 16, 17: 6}[proto]
			binary.BigEndian.PutUint16(l4[off:off+2], l4Ck(proto, src[:], dst[:], l4))
		}
	case 1:
		l4[0] = byte(sport >> 8) // type smuggled via sport high byte for tests
		binary.BigEndian.PutUint16(l4[4:6], dport)
		binary.BigEndian.PutUint16(l4[2:4], ^fold(sum(l4, 0)))
	}
	binary.BigEndian.PutUint16(p[10:12], ipCk(p[:20]))
	return p
}

// ── minimal fake device ──
type fake struct {
	in  [][]byte
	out [][]byte
	ev  chan tun.Event
	mtu int // 0 means the engine's usual 1420
}

func (f *fake) File() *os.File { return nil }
func (f *fake) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	p := f.in[0]
	f.in = f.in[1:]
	copy(bufs[0][offset:], p)
	sizes[0] = len(p)
	return 1, nil
}
func (f *fake) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		f.out = append(f.out, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}
func (f *fake) MTU() (int, error) {
	if f.mtu != 0 {
		return f.mtu, nil
	}
	return 1420, nil
}
func (f *fake) Name() (string, error)    { return "utun9", nil }
func (f *fake) Events() <-chan tun.Event { return f.ev }
func (f *fake) Close() error             { return nil }
func (f *fake) BatchSize() int           { return 1 }

var (
	lan    = [4]byte{192, 168, 1, 13}
	tunIP  = [4]byte{10, 69, 46, 118}
	remote = [4]byte{1, 1, 1, 1}
)

func natted(f *fake) *natDevice { return newNATDevice(f, tunIP) }

func egress1(t *testing.T, d *natDevice, p []byte) []byte {
	bufs := [][]byte{make([]byte, 2048)}
	sizes := []int{0}
	d.Device.(*fake).in = append(d.Device.(*fake).in, p)
	n, err := d.Read(bufs, sizes, 16)
	if n != 1 || err != nil {
		t.Fatalf("read: %v %v", n, err)
	}
	return bufs[0][16 : 16+sizes[0]]
}

func TestTCPEgressAndReply(t *testing.T) {
	f := &fake{}
	d := natted(f)
	out := egress1(t, d, pkt(6, lan, remote, 52000, 443, 0))
	if !bytes.Equal(out[12:16], tunIP[:]) {
		t.Fatalf("src not rewritten: %v", out[12:16])
	}
	if got, want := binary.BigEndian.Uint16(out[10:12]), ipCk(out[:20]); got != want {
		t.Fatalf("ip cksum: got %04x want %04x", got, want)
	}
	if got, want := binary.BigEndian.Uint16(out[36:38]), l4Ck(6, tunIP[:], remote[:], out[20:]); got != want {
		t.Fatalf("tcp cksum: got %04x want %04x", got, want)
	}
	// reply comes back addressed to the tunnel; must be reversed to the LAN addr
	reply := pkt(6, remote, tunIP, 443, 52000, 0)
	if _, err := d.Write([][]byte{reply}, 0); err != nil {
		t.Fatal(err)
	}
	got := f.out[0]
	if !bytes.Equal(got[16:20], lan[:]) {
		t.Fatalf("reply dst not reversed: %v", got[16:20])
	}
	if w := ipCk(got[:20]); binary.BigEndian.Uint16(got[10:12]) != w {
		t.Fatal("reply ip cksum wrong")
	}
	if w := l4Ck(6, remote[:], lan[:], got[20:]); binary.BigEndian.Uint16(got[36:38]) != w {
		t.Fatal("reply tcp cksum wrong")
	}
}

func TestUDPZeroChecksumStaysZero(t *testing.T) {
	d := natted(&fake{})
	p := pkt(17, lan, remote, 5353, 53, 0)
	p[26], p[27] = 0, 0 // zero UDP checksum = "none"
	binary.BigEndian.PutUint16(p[10:12], ipCk(p[:20]))
	out := egress1(t, d, p)
	if out[26] != 0 || out[27] != 0 {
		t.Fatalf("zero udp cksum was touched: %x%x", out[26], out[27])
	}
	if w := ipCk(out[:20]); binary.BigEndian.Uint16(out[10:12]) != w {
		t.Fatal("ip cksum wrong")
	}
}

func TestFragmentRewritesIPOnly(t *testing.T) {
	d := natted(&fake{})
	p := pkt(6, lan, remote, 52001, 443, 0x00c8) // frag offset 200: payload bytes, no L4 header
	before := append([]byte(nil), p[20:]...)
	out := egress1(t, d, p)
	if !bytes.Equal(out[12:16], tunIP[:]) {
		t.Fatal("frag src not rewritten")
	}
	if !bytes.Equal(out[20:], before) {
		t.Fatal("frag payload was modified")
	}
	if w := ipCk(out[:20]); binary.BigEndian.Uint16(out[10:12]) != w {
		t.Fatal("frag ip cksum wrong")
	}
}

func TestICMPEcho(t *testing.T) {
	f := &fake{}
	d := natted(f)
	out := egress1(t, d, pkt(1, lan, remote, 8<<8, 0xBEEF, 0)) // type 8 echo request
	if !bytes.Equal(out[12:16], tunIP[:]) {
		t.Fatal("icmp src not rewritten")
	}
	reply := pkt(1, remote, tunIP, 0<<8, 0xBEEF, 0) // type 0 echo reply
	icmpCk := append([]byte(nil), reply[22:24]...)
	d.Write([][]byte{reply}, 0)
	got := f.out[0]
	if !bytes.Equal(got[16:20], lan[:]) {
		t.Fatal("icmp reply not reversed")
	}
	if !bytes.Equal(got[22:24], icmpCk) {
		t.Fatal("icmp cksum should be untouched")
	}
}

func TestPassthroughs(t *testing.T) {
	f := &fake{}
	d := natted(f)
	v6 := make([]byte, 48)
	v6[0] = 0x60
	if out := egress1(t, d, v6); out[0] != 0x60 {
		t.Fatal("v6 touched")
	}
	own := pkt(6, tunIP, remote, 52002, 443, 0)
	want := append([]byte(nil), own...)
	if out := egress1(t, d, own); !bytes.Equal(out, want) {
		t.Fatal("already-correct source was modified")
	}
	// inbound for an unknown flow (e.g. traffic to the tunnel IP itself)
	unknown := pkt(6, remote, tunIP, 9999, 52003, 0)
	want = append([]byte(nil), unknown...)
	d.Write([][]byte{unknown}, 0)
	if !bytes.Equal(f.out[len(f.out)-1], want) {
		t.Fatal("unknown inbound flow was modified")
	}
}

func TestSweep(t *testing.T) {
	d := natted(&fake{})
	k := flowKey{proto: 6, localPort: 1, remotePort: 2, remoteIP: remote}
	d.flows[k] = lan
	d.seen[k] = 1 // long ago
	d.mu.Lock()
	d.sweepLocked(false)
	d.mu.Unlock()
	if len(d.flows) != 0 {
		t.Fatal("idle flow not swept")
	}
}

func TestFragmentedReplyReversed(t *testing.T) {
	f := &fake{}
	d := natted(f)
	egress1(t, d, pkt(17, lan, remote, 40000, 5000, 0)) // establish the flow

	first := pkt(17, remote, tunIP, 5000, 40000, 0)
	binary.BigEndian.PutUint16(first[4:6], 0x1234)
	first[6] |= 0x20 // more fragments
	binary.BigEndian.PutUint16(first[10:12], ipCk(first[:20]))

	second := make([]byte, 20+32)
	second[0] = 0x45
	binary.BigEndian.PutUint16(second[2:4], uint16(len(second)))
	binary.BigEndian.PutUint16(second[4:6], 0x1234)
	binary.BigEndian.PutUint16(second[6:8], 185) // offset 1480 bytes
	second[8], second[9] = 64, 17
	copy(second[12:16], remote[:])
	copy(second[16:20], tunIP[:])
	for i := 20; i < len(second); i++ {
		second[i] = byte(i)
	}
	binary.BigEndian.PutUint16(second[10:12], ipCk(second[:20]))
	payload := append([]byte(nil), second[20:]...)

	stray := append([]byte(nil), second...) // same shape, unknown id
	binary.BigEndian.PutUint16(stray[4:6], 0x9999)
	binary.BigEndian.PutUint16(stray[10:12], ipCk(stray[:20]))

	d.Write([][]byte{first}, 0)
	d.Write([][]byte{second}, 0)
	d.Write([][]byte{stray}, 0)

	for i, want := range [][4]byte{lan, lan, tunIP} {
		got := f.out[i]
		if !bytes.Equal(got[16:20], want[:]) {
			t.Fatalf("fragment %d dst = %v, want %v", i, got[16:20], want)
		}
		if w := ipCk(got[:20]); binary.BigEndian.Uint16(got[10:12]) != w {
			t.Fatalf("fragment %d ip cksum wrong", i)
		}
	}
	if !bytes.Equal(f.out[1][20:], payload) {
		t.Fatal("later fragment payload was modified")
	}
	if w := l4Ck(17, remote[:], lan[:], f.out[0][20:]); binary.BigEndian.Uint16(f.out[0][26:28]) != w {
		t.Fatal("first fragment udp cksum wrong after reversal")
	}
}

func TestExistingFlowDoesNotTriggerTableSweep(t *testing.T) {
	d := natted(&fake{})
	// Keep a stale sentinel to detect a full-table sweep during established traffic.
	stale := flowKey{proto: 6, localPort: 1, remotePort: 443, remoteIP: remote}
	d.flows[stale], d.seen[stale] = lan, 1
	p := pkt(6, lan, remote, 52000, 443, 0)
	for i := 0; i < sweepEvery; i++ {
		copy(p[12:16], lan[:])
		d.egress(p)
	}
	if _, present := d.flows[stale]; !present {
		t.Fatal("established-flow packets triggered a full-table sweep")
	}
}

func TestReceivingFlowSurvivesIdleSweep(t *testing.T) {
	d := natted(&fake{})
	d.egress(pkt(17, lan, remote, 52000, 443, 0))
	key := flowKey{proto: 17, localPort: 52000, remotePort: 443, remoteIP: remote}
	d.seen[key] = time.Now().Unix() - flowIdle - 1
	reply := pkt(17, remote, tunIP, 443, 52000, 0)
	d.ingress(reply)
	d.sweepLocked(false)
	if _, present := d.flows[key]; !present {
		t.Fatal("actively receiving flow was deleted as idle")
	}
}

// A router's minimum-length ICMP error quotes an IPv4 header and 8 transport bytes.
func tooBig(quoted []byte, n int) []byte {
	p := make([]byte, 28+n)
	p[0], p[8], p[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	copy(p[12:16], []byte{192, 0, 2, 1})
	copy(p[16:20], tunIP[:])
	p[20], p[21] = 3, 4
	binary.BigEndian.PutUint16(p[26:28], 1280)
	copy(p[28:], quoted[:n])
	binary.BigEndian.PutUint16(p[22:24], ^fold(sum(p[20:], 0)))
	binary.BigEndian.PutUint16(p[10:12], ipCk(p[:20]))
	return p
}

func TestPathMTUErrorReachesOriginalFlow(t *testing.T) {
	d := natted(&fake{})
	outbound := pkt(6, lan, remote, 52000, 443, 0)
	d.egress(outbound)
	p := tooBig(outbound, 28)
	d.ingress(p)
	if !bytes.Equal(p[16:20], lan[:]) || !bytes.Equal(p[40:44], lan[:]) {
		t.Fatal("ICMP too-big retains tunnel destination and quoted source; original TCP socket cannot match it")
	}
	if binary.BigEndian.Uint16(p[26:28]) != 1280 || fold(sum(p[20:], 0)) != 0xffff || ipCk(p[:20]) != binary.BigEndian.Uint16(p[10:12]) || ipCk(p[28:48]) != binary.BigEndian.Uint16(p[38:40]) {
		t.Fatal("MTU or checksums not preserved")
	}
}

func TestNewFlowsStillSweepIdleEntries(t *testing.T) {
	d := natted(&fake{})
	stale := flowKey{proto: 6, localPort: 60000, remotePort: 443, remoteIP: remote}
	d.flows[stale], d.seen[stale] = lan, 1
	for i := 0; i < sweepEvery; i++ {
		d.egress(pkt(6, lan, remote, uint16(i), 443, 0))
	}
	if _, present := d.flows[stale]; present || len(d.flows) != sweepEvery {
		t.Fatal("new-flow cleanup failed or removed live flows")
	}
}

func repairErrorChecksums(p []byte) {
	ihl := int(p[0]&15) * 4
	p[ihl+2], p[ihl+3] = 0, 0
	binary.BigEndian.PutUint16(p[ihl+2:ihl+4], ^fold(sum(p[ihl:], 0)))
	binary.BigEndian.PutUint16(p[10:12], ipCk(p[:ihl]))
}

func TestICMPErrorVariants(t *testing.T) {
	for _, proto := range []byte{6, 17} {
		for _, kind := range []byte{3, 11, 12} {
			t.Run(fmt.Sprintf("proto%d/type%d", proto, kind), func(t *testing.T) {
				d := natted(&fake{})
				outbound := pkt(proto, lan, remote, 52000, 443, 0)
				d.egress(outbound)
				p := tooBig(outbound, len(outbound))
				p[20], p[21] = kind, 0
				repairErrorChecksums(p)
				d.ingress(p)
				if !bytes.Equal(p[16:20], lan[:]) || !bytes.Equal(p[40:44], lan[:]) || fold(sum(p[20:], 0)) != 0xffff {
					t.Fatal("error translation failed")
				}
				q := p[28:]
				off := map[byte]int{6: 36, 17: 26}[proto]
				if binary.BigEndian.Uint16(q[off:off+2]) != l4Ck(proto, lan[:], remote[:], q[20:]) {
					t.Fatal("quoted transport checksum invalid")
				}
			})
		}
	}
}

func TestICMPErrorWithOptionsAndExtensions(t *testing.T) {
	d := natted(&fake{})
	base := pkt(6, lan, remote, 52000, 443, 0)
	q := append(append(append([]byte{}, base[:20]...), 1, 1, 1, 1), base[20:]...)
	q[0] = 0x46
	binary.BigEndian.PutUint16(q[2:4], uint16(len(q)))
	binary.BigEndian.PutUint16(q[10:12], ipCk(q[:24]))
	d.egress(q)
	p := tooBig(q, len(q))
	// Pad quoted datagram to RFC 4884's minimum, then add opaque extension bytes.
	p = append(p, make([]byte, 128-len(q))...)
	extension := []byte{0x20, 0, 0xaa, 0xbb, 0, 4, 1, 1}
	p = append(p, extension...)
	p[25] = 32
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	repairErrorChecksums(p)
	d.ingress(p)
	if !bytes.Equal(p[16:20], lan[:]) || !bytes.Equal(p[40:44], lan[:]) || !bytes.Equal(p[len(p)-len(extension):], extension) || fold(sum(p[20:], 0)) != 0xffff {
		t.Fatal("options/extension translation corrupted packet")
	}
	if binary.BigEndian.Uint16(p[38:40]) != ipCk(p[28:52]) || binary.BigEndian.Uint16(p[68:70]) != l4Ck(6, lan[:], remote[:], p[52:72]) {
		t.Fatal("quoted option-header checksums invalid")
	}
}

func TestICMPInvalidAndUnmatchedRemainUntouched(t *testing.T) {
	mutations := map[string]func([]byte){
		"outer-length-overrun":     func(p []byte) { binary.BigEndian.PutUint16(p[2:4], 65535) },
		"outer-length-short":       func(p []byte) { binary.BigEndian.PutUint16(p[2:4], 28) },
		"fragmented-error":         func(p []byte) { p[6] |= 0x20 },
		"quoted-fragment":          func(p []byte) { p[35] = 1; binary.BigEndian.PutUint16(p[38:40], ipCk(p[28:48])) },
		"quoted-length-short":      func(p []byte) { p[31] = 20; binary.BigEndian.PutUint16(p[38:40], ipCk(p[28:48])) },
		"unknown-port":             func(p []byte) { p[49] ^= 1 },
		"unknown-remote":           func(p []byte) { p[47] ^= 1; binary.BigEndian.PutUint16(p[38:40], ipCk(p[28:48])) },
		"wrong-quoted-source":      func(p []byte) { p[43] ^= 1; binary.BigEndian.PutUint16(p[38:40], ipCk(p[28:48])) },
		"bad-quoted-checksum":      func(p []byte) { p[38] ^= 1 },
		"bad-quoted-header":        func(p []byte) { p[28] = 0x4f },
		"extension-length-overrun": func(p []byte) { p[25] = 255 },
		"extension-length-short":   func(p []byte) { p[25] = 1 },
		"redirect":                 func(p []byte) { p[20] = 5 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			d := natted(&fake{})
			outbound := pkt(6, lan, remote, 52000, 443, 0)
			d.egress(outbound)
			p := tooBig(outbound, 28)
			mutate(p)
			repairErrorChecksums(p)
			before := append([]byte{}, p...)
			d.ingress(p)
			if !bytes.Equal(p, before) {
				t.Fatal("malformed/unmatched packet changed")
			}
		})
	}
	for _, offset := range []int{10, 22} {
		d := natted(&fake{})
		outbound := pkt(6, lan, remote, 52000, 443, 0)
		d.egress(outbound)
		p := tooBig(outbound, 28)
		p[offset] ^= 1
		before := append([]byte{}, p...)
		d.ingress(p)
		if !bytes.Equal(p, before) {
			t.Fatal("bad outer checksum was repaired and admitted")
		}
	}
	// Every truncated prefix must remain byte-for-byte unchanged without panicking.
	d := natted(&fake{})
	outbound := pkt(6, lan, remote, 52000, 443, 0)
	d.egress(outbound)
	p := tooBig(outbound, 28)
	for size := 0; size < len(p); size++ {
		prefix := append([]byte{}, p[:size]...)
		d.ingress(prefix)
		if !bytes.Equal(prefix, p[:size]) {
			t.Fatalf("truncated prefix %d changed", size)
		}
	}
}

func TestBidirectionalConcurrentNAT(t *testing.T) {
	d := natted(&fake{})
	d.egress(pkt(6, lan, remote, 52000, 443, 0))
	done := make(chan bool)
	go func() {
		for i := 0; i < 2000; i++ {
			d.egress(pkt(6, lan, remote, 52000, 443, 0))
		}
		done <- true
	}()
	for i := 0; i < 2000; i++ {
		p := pkt(6, remote, tunIP, 443, 52000, 0)
		d.ingress(p)
		if !bytes.Equal(p[16:20], lan[:]) {
			t.Fatal("reply mapping lost")
		}
	}
	<-done
}

func BenchmarkEstablishedNAT(b *testing.B) {
	for _, flows := range []int{64, 4096, flowLimit} {
		b.Run(fmt.Sprint(flows), func(b *testing.B) {
			d := natted(&fake{})
			now := time.Now().Unix()
			for i := 0; i < flows; i++ {
				key := flowKey{proto: 6, localPort: uint16(i), remotePort: 443, remoteIP: remote}
				d.flows[key], d.seen[key] = lan, now
			}
			template := pkt(6, lan, remote, 52000, 443, 0)
			p := make([]byte, len(template))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				copy(p, template)
				d.egress(p)
			}
		})
	}
}

// ── TCP MSS clamping ──

const (
	synFlag = 0x02
	ackFlag = 0x10
)

// macOS's usual SYN options: MSS 1460, NOP, window scale, NOP, NOP,
// timestamps, SACK permitted, end of options.
var macSYN = []byte{2, 4, 0x05, 0xb4, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2, 0, 0}

// tcpSeg builds a TCP segment with flags and options (a multiple of four
// bytes long) and correct checksums.
func tcpSeg(src, dst [4]byte, sport, dport uint16, flags byte, opts []byte) []byte {
	hl := 20 + len(opts)
	p := make([]byte, 20+hl)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8] = 64
	p[9] = 6
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	l4 := p[20:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	l4[12] = byte(hl/4) << 4
	l4[13] = flags
	copy(l4[20:], opts)
	binary.BigEndian.PutUint16(l4[16:18], l4Ck(6, src[:], dst[:], l4))
	binary.BigEndian.PutUint16(p[10:12], ipCk(p[:20]))
	return p
}

func checkTCP(t *testing.T, p []byte, src, dst [4]byte) {
	t.Helper()
	if w := ipCk(p[:20]); binary.BigEndian.Uint16(p[10:12]) != w {
		t.Fatal("ip cksum wrong")
	}
	if got, w := binary.BigEndian.Uint16(p[36:38]), l4Ck(6, src[:], dst[:], p[20:]); got != w {
		t.Fatalf("tcp cksum: got %04x want %04x", got, w)
	}
}

func TestSYNEgressClampsMSSToTunnel(t *testing.T) {
	d := natted(&fake{})
	in := tcpSeg(lan, remote, 52100, 443, synFlag, macSYN)
	out := egress1(t, d, append([]byte(nil), in...))
	if got := binary.BigEndian.Uint16(out[42:44]); got != 1380 {
		t.Fatalf("mss: got %d want 1380", got)
	}
	if !bytes.Equal(out[44:], in[44:]) {
		t.Fatal("other options changed")
	}
	checkTCP(t, out, tunIP, remote)
}

func TestSYNACKIngressClampsMSS(t *testing.T) {
	f := &fake{}
	d := natted(f)
	egress1(t, d, tcpSeg(lan, remote, 52101, 443, synFlag, macSYN))
	reply := tcpSeg(remote, tunIP, 443, 52101, synFlag|ackFlag, []byte{2, 4, 0x05, 0xb4, 1, 1, 4, 2})
	if _, err := d.Write([][]byte{reply}, 0); err != nil {
		t.Fatal(err)
	}
	got := f.out[0]
	if !bytes.Equal(got[16:20], lan[:]) {
		t.Fatal("reply dst not reversed")
	}
	if mss := binary.BigEndian.Uint16(got[42:44]); mss != 1380 {
		t.Fatalf("mss: got %d want 1380", mss)
	}
	checkTCP(t, got, remote, lan)
}

func TestClampFollowsTunnelMTU(t *testing.T) {
	d := natted(&fake{mtu: 1280})
	out := egress1(t, d, tcpSeg(lan, remote, 52102, 443, synFlag, macSYN))
	if got := binary.BigEndian.Uint16(out[42:44]); got != 1240 {
		t.Fatalf("mss: got %d want 1240", got)
	}
	checkTCP(t, out, tunIP, remote)
}

// The MSS value lands at every offset parity, so the incremental checksum
// has to be right whichever way its bytes fall.
func TestClampChecksumAtEveryOffset(t *testing.T) {
	d := natted(&fake{})
	for nops := 0; nops < 4; nops++ {
		for _, mss := range []uint16{1381, 1400, 1460, 8960, 65535} {
			var opts []byte
			for i := 0; i < nops; i++ {
				opts = append(opts, 1)
			}
			opts = append(opts, 2, 4, byte(mss>>8), byte(mss))
			for len(opts)%4 != 0 {
				opts = append(opts, 0)
			}
			out := egress1(t, d, tcpSeg(lan, remote, 52103, 443, synFlag, opts))
			if got := binary.BigEndian.Uint16(out[42+nops : 44+nops]); got != 1380 {
				t.Fatalf("%d no-ops, mss %d: got %d", nops, mss, got)
			}
			checkTCP(t, out, tunIP, remote)
		}
	}
}

func TestMSSLeftAloneWhenSmallOrNotSYN(t *testing.T) {
	d := natted(&fake{})
	small := []byte{2, 4, 0x04, 0xb0, 1, 1, 4, 2} // 1200
	out := egress1(t, d, tcpSeg(lan, remote, 52104, 443, synFlag, small))
	if got := binary.BigEndian.Uint16(out[42:44]); got != 1200 {
		t.Fatalf("small mss changed to %d", got)
	}
	checkTCP(t, out, tunIP, remote)
	// MSS-shaped bytes on a segment that isn't a SYN are not an MSS option.
	out = egress1(t, d, tcpSeg(lan, remote, 52104, 443, ackFlag, macSYN))
	if got := binary.BigEndian.Uint16(out[42:44]); got != 1460 {
		t.Fatalf("non-SYN mss changed to %d", got)
	}
	checkTCP(t, out, tunIP, remote)
}

func TestMalformedTCPOptionsUntouched(t *testing.T) {
	d := natted(&fake{})
	for _, opts := range [][]byte{
		{2, 0, 0x05, 0xb4},             // zero length would never advance
		{3, 9, 2, 4},                   // length runs past the header
		{2, 3, 0x05, 0xb4},             // MSS with the wrong length
		{0, 0, 0, 0, 2, 4, 0x05, 0xb4}, // after the end of options
	} {
		in := tcpSeg(lan, remote, 52105, 443, synFlag, opts)
		out := egress1(t, d, append([]byte(nil), in...))
		if !bytes.Equal(out[40:], in[40:]) {
			t.Fatalf("options %v were modified", opts)
		}
		checkTCP(t, out, tunIP, remote)
	}
}

func TestDNSDNATUDPAndReply(t *testing.T) {
	dnsTarget := [4]byte{10, 69, 0, 1}
	origDNS := [4]byte{8, 8, 8, 8}
	f := &fake{}
	d := newNATDeviceWithDNS(f, tunIP, dnsTarget, true)

	out := egress1(t, d, pkt(17, lan, origDNS, 54321, 53, 0))
	if !bytes.Equal(out[12:16], tunIP[:]) {
		t.Fatalf("src not rewritten: %v", out[12:16])
	}
	if !bytes.Equal(out[16:20], dnsTarget[:]) {
		t.Fatalf("dns dst not rewritten: %v", out[16:20])
	}
	if ipCk(out[:20]) != binary.BigEndian.Uint16(out[10:12]) {
		t.Fatalf("bad IPv4 checksum after UDP DNS DNAT")
	}
	if l4Ck(17, out[12:16], out[16:20], out[20:]) != binary.BigEndian.Uint16(out[26:28]) {
		t.Fatalf("bad UDP checksum after UDP DNS DNAT")
	}

	reply := pkt(17, dnsTarget, tunIP, 53, 54321, 0)
	buf := append(make([]byte, 16), reply...)
	if _, err := d.Write([][]byte{buf}, 16); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := f.out[0]
	if !bytes.Equal(got[12:16], origDNS[:]) {
		t.Fatalf("reply src not restored: got %v want %v", got[12:16], origDNS)
	}
	if !bytes.Equal(got[16:20], lan[:]) {
		t.Fatalf("reply dst not restored: got %v want %v", got[16:20], lan)
	}
	if ipCk(got[:20]) != binary.BigEndian.Uint16(got[10:12]) {
		t.Fatalf("bad IPv4 checksum after UDP DNS reply restore")
	}
	if l4Ck(17, got[12:16], got[16:20], got[20:]) != binary.BigEndian.Uint16(got[26:28]) {
		t.Fatalf("bad UDP checksum after UDP DNS reply restore")
	}
}

func TestDNSDNATTCPAndBoundSocket(t *testing.T) {
	dnsTarget := [4]byte{10, 69, 0, 1}
	origDNS := [4]byte{1, 1, 1, 1}
	f := &fake{}
	d := newNATDeviceWithDNS(f, tunIP, dnsTarget, true)

	// Even when src is already tunIP (bound socket), port 53 to another IP is DNATed.
	out := egress1(t, d, pkt(6, tunIP, origDNS, 51234, 53, 0))
	if !bytes.Equal(out[12:16], tunIP[:]) || !bytes.Equal(out[16:20], dnsTarget[:]) {
		t.Fatalf("unexpected TCP DNS egress endpoints: src=%v dst=%v", out[12:16], out[16:20])
	}
	if ipCk(out[:20]) != binary.BigEndian.Uint16(out[10:12]) {
		t.Fatalf("bad IPv4 checksum after TCP DNS DNAT")
	}
	if l4Ck(6, out[12:16], out[16:20], out[20:]) != binary.BigEndian.Uint16(out[36:38]) {
		t.Fatalf("bad TCP checksum after TCP DNS DNAT")
	}

	reply := pkt(6, dnsTarget, tunIP, 53, 51234, 0)
	buf := append(make([]byte, 16), reply...)
	if _, err := d.Write([][]byte{buf}, 16); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := f.out[0]
	if !bytes.Equal(got[12:16], origDNS[:]) || !bytes.Equal(got[16:20], tunIP[:]) {
		t.Fatalf("unexpected TCP DNS reply endpoints: src=%v dst=%v", got[12:16], got[16:20])
	}
	if l4Ck(6, got[12:16], got[16:20], got[20:]) != binary.BigEndian.Uint16(got[36:38]) {
		t.Fatalf("bad TCP checksum after TCP DNS reply restore")
	}
}

func TestDNSDNATPassthroughWhenAlreadyTarget(t *testing.T) {
	dnsTarget := [4]byte{10, 69, 0, 1}
	f := &fake{}
	d := newNATDeviceWithDNS(f, tunIP, dnsTarget, true)

	out := egress1(t, d, pkt(17, lan, dnsTarget, 55555, 53, 0))
	if !bytes.Equal(out[12:16], tunIP[:]) || !bytes.Equal(out[16:20], dnsTarget[:]) {
		t.Fatalf("unexpected endpoints: src=%v dst=%v", out[12:16], out[16:20])
	}

	reply := pkt(17, dnsTarget, tunIP, 53, 55555, 0)
	buf := append(make([]byte, 16), reply...)
	if _, err := d.Write([][]byte{buf}, 16); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := f.out[0]
	if !bytes.Equal(got[12:16], dnsTarget[:]) || !bytes.Equal(got[16:20], lan[:]) {
		t.Fatalf("unexpected reply: src=%v dst=%v", got[12:16], got[16:20])
	}
}

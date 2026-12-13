package libv2ray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
)

// A userspace WireGuard device dials a socket and separately resolves each peer.
// Record both destinations entirely in memory, including the first actual packet.
type wireguardProbe struct {
	dialed chan string
	sent   chan string
	fail   atomic.Bool
	opened atomic.Int32
	closed atomic.Int32
	wait   chan struct{}
}

type wireguardPacketConn struct {
	net.PacketConn
	probe     *wireguardProbe
	done      chan struct{}
	closeOnce sync.Once
}

func (p *wireguardProbe) DestIpAddress() net.IP { return nil }

func (p *wireguardProbe) Dial(ctx context.Context, _ xnet.Address, dst xnet.Destination, _ *internet.SocketConfig) (net.Conn, error) {
	select {
	case p.dialed <- dst.NetAddr():
	default:
	}
	if p.fail.Load() {
		return nil, net.ErrClosed
	}
	if p.wait != nil {
		select {
		case <-p.wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.opened.Add(1)
	packet := &wireguardPacketConn{probe: p, done: make(chan struct{})}
	return &internet.PacketConnWrapper{PacketConn: packet, Dest: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}}, nil
}

func (p *wireguardPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51821}
}

func (p *wireguardPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-p.done
	return 0, nil, net.ErrClosed
}

func (p *wireguardPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case p.probe.sent <- addr.String():
	default:
	}
	return len(b), nil
}

func (p *wireguardPacketConn) Close() error {
	p.probe.closed.Add(1)
	p.closeOnce.Do(func() { close(p.done) })
	return nil
}

func newWireguardProbe(t *testing.T) *wireguardProbe {
	t.Helper()
	isolateDialerControllers(t)
	p := &wireguardProbe{dialed: make(chan string, 8), sent: make(chan string, 4)}
	internet.UseAlternativeSystemDialer(p)
	t.Cleanup(func() {
		internet.UseAlternativeSystemDialer(nil)
		if p.opened.Load() != p.closed.Load() {
			t.Errorf("WireGuard sockets opened %d, closed %d", p.opened.Load(), p.closed.Load())
		}
	})
	return p
}

func wireguardTestOutbound(t *testing.T, endpoint string) string {
	t.Helper()
	generate := func() *ecdh.PrivateKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	return fmt.Sprintf(`{"protocol":"wireguard","settings":{"noKernelTun":true,"secretKey":"%x","peers":[{"endpoint":"%s","publicKey":"%x"}]},"streamSettings":{"sockopt":{"domainStrategy":"UseIP"}}}`, generate().Bytes(), endpoint, generate().PublicKey().Bytes())
}

func TestWireGuardMeasurementPinsBothSocketAndPeer(t *testing.T) {
	probe := newWireguardProbe(t)
	startTestCore(t, `{"log":{"loglevel":"none"},"dns":{"hosts":{"overlap.invalid":"127.0.0.3"}},"outbounds":[{"protocol":"freedom"}]}`)
	inst := openDNSMeasurement(t, "127.0.0.2", wireguardTestOutbound(t, "overlap.invalid:51820"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, inst, xnet.TCPDestination(xnet.ParseAddress("10.0.0.2"), 80))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for name, observed := range map[string]chan string{"dial": probe.dialed, "peer": probe.sent} {
		select {
		case received := <-observed:
			if received != "127.0.0.2:51820" {
				t.Errorf("%s used %s instead of the measurement address", name, received)
			}
		case <-ctx.Done():
			t.Fatalf("no %s observed", name)
		}
	}
}

func wireguardTestDial(t *testing.T, inst *core.Instance) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	conn, err := core.Dial(ctx, inst, xnet.TCPDestination(xnet.ParseAddress("10.0.0.2"), 80))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func expectWireguardFailure(t *testing.T, inst *core.Instance) {
	t.Helper()
	conn := wireguardTestDial(t, inst)
	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("unexpected data on failed dial")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("failed WireGuard start did not return")
	}
}

func TestWireGuardNetworkFailureThenRetry(t *testing.T) {
	probe := newWireguardProbe(t)
	inst := openDNSMeasurement(t, "127.0.0.2", wireguardTestOutbound(t, "overlap.invalid:51820"))
	probe.fail.Store(true)
	for range 2 {
		// Let each failed request's context expire before the next attempt.
		t.Run("offline", func(t *testing.T) { expectWireguardFailure(t, inst) })
	}
	probe.fail.Store(false)
	wireguardTestDial(t, inst)
	select {
	case peer := <-probe.sent:
		if peer != "127.0.0.2:51820" || probe.opened.Load() != 1 {
			t.Errorf("unexpected retry destination %s or sockets %d", peer, probe.opened.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("retry failed to use the live request's context")
	}
}

func TestWireGuardConfigFailureReleasesDevice(t *testing.T) {
	probe := newWireguardProbe(t)
	invalid := strings.Replace(wireguardTestOutbound(t, "127.0.0.1:51820"), `"endpoint":`, `"allowedIPs":["invalid"],"endpoint":`, 1)
	inst := openDNSMeasurement(t, "127.0.0.2", invalid)
	for range 3 {
		expectWireguardFailure(t, inst)
		if probe.opened.Load() != probe.closed.Load() {
			t.Fatal("failed device left a socket open")
		}
	}
}

func TestWireGuardCloseDuringStartup(t *testing.T) {
	probe := newWireguardProbe(t)
	probe.wait = make(chan struct{})
	inst := openDNSMeasurement(t, "127.0.0.2", wireguardTestOutbound(t, "overlap.invalid:51820"))
	manager := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	handler := manager.GetDefaultHandler().(proxy.GetOutbound).GetOutbound().(*wireguard.Handler)
	wireguardTestDial(t, inst)
	select {
	case <-probe.dialed:
	case <-time.After(2 * time.Second):
		t.Fatal("WireGuard did not start")
	}
	done := make(chan struct{}, 4)
	for range cap(done) {
		go func() {
			handler.Close()
			done <- struct{}{}
		}()
	}
	close(probe.wait)
	for range cap(done) {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("concurrent close blocked")
		}
	}
	before := probe.opened.Load()
	expectWireguardFailure(t, inst)
	if before != probe.opened.Load() || before != probe.closed.Load() {
		t.Fatal("closed WireGuard handler opened or retained a socket")
	}
}

func TestWireGuardCloseWithPendingTunPacket(t *testing.T) {
	dev, stack, _, err := wireguard.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1420, true)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := stack.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("10.0.0.2:443"))
	if err != nil {
		dev.Close()
		t.Fatal(err)
	}
	defer conn.Close()
	// There is deliberately no TUN reader. Shutdown must release the blocked
	// notification without racing the sender or closing its channel.
	written := make(chan struct{})
	go func() {
		conn.Write([]byte{1})
		close(written)
	}()
	select {
	case <-written:
		dev.Close()
		t.Fatal("write returned without a TUN reader")
	case <-time.After(10 * time.Millisecond):
	}
	closed := make(chan struct{}, 2)
	for range cap(closed) {
		go func() {
			dev.Close()
			closed <- struct{}{}
		}()
	}
	for _, ch := range []chan struct{}{written, closed, closed} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("TUN shutdown did not release the blocked packet")
		}
	}
}

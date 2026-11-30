package internet

import (
	"context"
	stdnet "net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

func isolateControllers(t *testing.T) {
	t.Helper()
	ControllersLock.Lock()
	previous := Controllers
	Controllers = nil
	ControllersLock.Unlock()
	t.Cleanup(func() {
		ControllersLock.Lock()
		Controllers = previous
		ControllersLock.Unlock()
	})
}

// A canceled context prevents outbound traffic but exercises the real TCP
// dialer's controller selection while another entry point registers protection.
func TestRegisterControllerConcurrentDial(t *testing.T) {
	isolateControllers(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	destination := net.TCPDestination(net.LocalHostIP, net.Port(9))
	var wg sync.WaitGroup
	gate := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-gate
		for range 500 {
			if err := RegisterDialerController(func(string, string, syscall.RawConn) error { return nil }); err != nil {
				t.Error(err)
			}
			runtime.Gosched()
		}
	}()
	go func() {
		defer wg.Done()
		<-gate
		dialer := new(DefaultSystemDialer)
		for range 500 {
			connection, err := dialer.Dial(ctx, nil, destination, nil)
			if connection != nil {
				connection.Close()
			}
			if err == nil {
				t.Error("canceled dial succeeded")
			}
			runtime.Gosched()
		}
	}()
	close(gate)
	wg.Wait()
}

// The callback may register another controller. It must not hold the registry
// lock, and new entries apply to the next dial, not midway through this one.
func TestUDPControllerCanRegisterDuringCallback(t *testing.T) {
	isolateControllers(t)
	var added sync.Once
	var addedCalls atomic.Int32
	if err := RegisterDialerController(func(string, string, syscall.RawConn) error {
		added.Do(func() {
			if err := RegisterDialerController(func(string, string, syscall.RawConn) error {
				addedCalls.Add(1)
				return nil
			}); err != nil {
				t.Error(err)
			}
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dialer := new(DefaultSystemDialer)
	destination := net.UDPDestination(net.LocalHostIP, net.Port(9))
	for attempt := int32(0); attempt < 2; attempt++ {
		connection, err := dialer.Dial(ctx, net.LocalHostIP, destination, nil)
		if err != nil {
			t.Fatal(err)
		}
		connection.Close() // Binding is local; no datagram is sent.
		if got := addedCalls.Load(); got != attempt {
			t.Fatalf("new controller calls after dial %d: got %d, want %d", attempt, got, attempt)
		}
	}
}

func TestControllerRegisteredDuringDNSProtectsPendingSocket(t *testing.T) {
	for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
		t.Run(network.String(), func(t *testing.T) {
			isolateControllers(t)
			dnsSocket, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer dnsSocket.Close()
			dnsStarted := make(chan struct{})
			releaseDNS := make(chan struct{})
			var started, released sync.Once
			defer released.Do(func() { close(releaseDNS) })
			go func() {
				buffer := make([]byte, 1500)
				for {
					n, peer, err := dnsSocket.ReadFrom(buffer)
					if err != nil {
						return
					}
					var request dnsmessage.Message
					if err := request.Unpack(buffer[:n]); err != nil {
						t.Error(err)
						return
					}
					started.Do(func() { close(dnsStarted) })
					<-releaseDNS
					response := dnsmessage.Message{
						Header:    dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: true},
						Questions: request.Questions,
					}
					for _, question := range request.Questions {
						if question.Type == dnsmessage.TypeA {
							response.Answers = append(response.Answers, dnsmessage.Resource{
								Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
								Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
							})
						}
					}
					encoded, err := response.Pack()
					if err != nil {
						t.Error(err)
						return
					}
					dnsSocket.WriteTo(encoded, peer)
				}
			}()
			previousResolver := stdnet.DefaultResolver
			stdnet.DefaultResolver = &stdnet.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (stdnet.Conn, error) {
				return (&stdnet.Dialer{}).DialContext(ctx, "udp", dnsSocket.LocalAddr().String())
			}}
			defer func() { stdnet.DefaultResolver = previousResolver }()
			listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			destination := net.Destination{
				Network: network, Address: net.DomainAddress("delayed-registration.invalid"),
				Port: net.Port(listener.Addr().(*stdnet.TCPAddr).Port),
			}
			result := make(chan error, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			go func() {
				connection, err := new(DefaultSystemDialer).Dial(ctx, nil, destination, nil)
				if connection != nil {
					connection.Close()
				}
				result <- err
			}()
			select {
			case <-dnsStarted:
			case <-ctx.Done():
				t.Fatal("DNS resolution never started")
			}
			var protected atomic.Int32
			if err := RegisterDialerController(func(string, string, syscall.RawConn) error {
				protected.Add(1)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			released.Do(func() { close(releaseDNS) })
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			if protected.Load() == 0 {
				t.Fatal("socket missed protection registered during DNS resolution")
			}
		})
	}
}

package libv2ray

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	xgrpc "github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	"google.golang.org/grpc"
	"google.golang.org/grpc/stats"
)

const grpcReleaseConfig = `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"test"}}}]}`

// Count physical transports, not just the HTTP requests or gRPC streams.
type grpcTransportCounts struct {
	opened, closed atomic.Int32
}

func (*grpcTransportCounts) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}
func (*grpcTransportCounts) HandleRPC(context.Context, stats.RPCStats) {}
func (*grpcTransportCounts) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}
func (c *grpcTransportCounts) HandleConn(_ context.Context, event stats.ConnStats) {
	switch event.(type) {
	case *stats.ConnBegin:
		c.opened.Add(1)
	case *stats.ConnEnd:
		c.closed.Add(1)
	}
}

func (c *grpcTransportCounts) wait(t *testing.T, opened, closed int32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for c.opened.Load() != opened || c.closed.Load() != closed {
		if time.Now().After(deadline) {
			t.Fatalf("gRPC connections opened/closed = %d/%d, want %d/%d",
				c.opened.Load(), c.closed.Load(), opened, closed)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func localGRPCTarget(t *testing.T, handler grpc.StreamHandler) (string, *grpcTransportCounts) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	counts := new(grpcTransportCounts)
	options := []grpc.ServerOption{grpc.StatsHandler(counts)}
	if handler != nil {
		options = append(options, grpc.UnknownServiceHandler(handler))
	}
	server := grpc.NewServer(options...)
	t.Cleanup(server.Stop)
	go server.Serve(ln)
	return "http://" + ln.Addr().String() + "/", counts
}

func grpcNoContent(_ any, stream grpc.ServerStream) error {
	var request encoding.Hunk
	if err := stream.RecvMsg(&request); err != nil {
		return err
	}
	return stream.SendMsg(&encoding.Hunk{Data: []byte("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")})
}

func TestGRPCMeasurementRelease(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name, handler := "success", grpc.StreamHandler(grpcNoContent)
		if fail {
			name, handler = "missing service", nil
		}
		t.Run(name, func(t *testing.T) {
			isolateDialerControllers(t)
			url, counts := localGRPCTarget(t, handler)
			for i := int32(1); i <= 4; i++ {
				_, err := MeasureOutboundDelay(grpcReleaseConfig, url)
				if (err != nil) != fail {
					t.Fatalf("measurement %d: error %v, want failure %v", i, err, fail)
				}
				// Two HTTP probes in a measurement share one transport. The next
				// measurement must not inherit it, even after a failed RPC.
				counts.wait(t, i, i)
			}
		})
	}
}

func TestGRPCMeasurementsKeepRunningCoreConnected(t *testing.T) {
	isolateDialerControllers(t)
	url, counts := localGRPCTarget(t, grpcNoContent)
	otherURL, otherCounts := localGRPCTarget(t, grpcNoContent)
	controller := startTestCore(t, grpcReleaseConfig)
	if _, err := controller.MeasureDelay(url); err != nil {
		t.Fatal(err)
	}
	counts.wait(t, 1, 0)
	const n = 6
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Go(func() {
			if _, err := MeasureOutboundDelay(grpcReleaseConfig, url); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if _, err := controller.MeasureDelay(otherURL); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	counts.wait(t, n+1, n)
	otherCounts.wait(t, 1, 0)
	if _, err := controller.MeasureDelay(url); err != nil {
		t.Fatal(err)
	}
	counts.wait(t, n+1, n)
	if err := controller.StopLoop(); err != nil {
		t.Fatal(err)
	}
	counts.wait(t, n+1, n+1)
	otherCounts.wait(t, 1, 1)
}

func TestGRPCStopWhileRequestBlocked(t *testing.T) {
	isolateDialerControllers(t)
	started := make(chan struct{}, 1)
	url, counts := localGRPCTarget(t, func(_ any, stream grpc.ServerStream) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-stream.Context().Done()
		return stream.Context().Err()
	})
	controller := startTestCore(t, grpcReleaseConfig)
	done := make(chan error, 1)
	go func() { _, err := controller.MeasureDelay(url); done <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing RPC")
	}
	if err := controller.StopLoop(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("blocked request unexpectedly succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request outlived its outbound")
	}
	counts.wait(t, 1, 1)
}

func TestGRPCClosedOutboundRejectsLateDials(t *testing.T) {
	isolateDialerControllers(t)
	for _, multi := range []bool{false, true} {
		settings := &internet.MemoryStreamConfig{ProtocolName: "grpc", ProtocolSettings: &xgrpc.Config{MultiMode: multi}}
		settings.CloseDialerClients()
		settings.CloseDialerClients()
		dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(1))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		conn, err := xgrpc.Dial(ctx, dest, settings)
		cancel()
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("post-close dial: %v", err)
		}
	}
}

func TestGRPCRemovedOutboundReleasesClient(t *testing.T) {
	isolateDialerControllers(t)
	url, counts := localGRPCTarget(t, grpcNoContent)
	const tagged = `{"log":{"loglevel":"none"},"outbounds":[{"tag":"dynamic","protocol":"freedom","streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"test"}}}]}`
	controller := startTestCore(t, tagged)
	if _, err := controller.MeasureDelay(url); err != nil {
		t.Fatal(err)
	}
	counts.wait(t, 1, 0)
	manager := controller.coreInstance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	removed := manager.GetHandler("dynamic")
	if removed == nil {
		t.Fatal("missing tagged outbound")
	}
	defer removed.Close()
	if err := manager.RemoveHandler(context.Background(), "dynamic"); err != nil {
		t.Fatal(err)
	}
	if manager.GetHandler("dynamic") != nil {
		t.Fatal("outbound still registered")
	}
	counts.wait(t, 1, 1)
}

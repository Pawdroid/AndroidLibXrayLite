package observatory

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	vnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/tagged"
)

func TestProbeErrorReportsRemainImmutable(t *testing.T) {
	collector := newErrorCollector()
	ctx := session.TrackedConnectionError(context.Background(), collector)
	first := errors.New("first")
	session.SubmitOutboundErrorToOriginator(ctx, first)
	saved := collector.UnderlyingError()

	var group sync.WaitGroup
	for i := 0; i < 4; i++ {
		group.Go(func() {
			for j := 0; j < 200; j++ {
				session.SubmitOutboundErrorToOriginator(ctx, errors.New("late"))
				_ = collector.UnderlyingError().Error()
			}
		})
	}
	group.Wait()
	if !errors.Is(saved, first) || errors.Is(collector.UnderlyingError(), first) {
		t.Fatal("a callback modified a report already passed to the logger")
	}
}

func TestProbeReleasesConnection(t *testing.T) {
	for _, action := range []string{"success", "close", "parent-cancel"} {
		t.Run(action, func(t *testing.T) {
			// Replace the tagged Xray dial only in this serial, in-memory test.
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			previous := tagged.Dialer
			defer func() { tagged.Dialer = previous }()
			dialed := make(chan context.Context, 1)
			tagged.Dialer = func(ctx context.Context, _ routing.Dispatcher, _ vnet.Destination, _ string) (net.Conn, error) {
				dialed <- ctx
				return client, nil
			}
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			o := &Observer{ctx: parent, config: &Config{ProbeUrl: "http://127.0.0.1/probe"}}
			defer o.Close()
			result := make(chan ProbeResult, 1)
			go func() { result <- o.probe("proxy") }()
			server.SetDeadline(time.Now().Add(2 * time.Second))
			request, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				t.Fatal(err)
			}
			request.Body.Close()
			dialCtx := <-dialed
			switch action {
			case "success":
				_, err = io.WriteString(server, "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
				if err != nil {
					t.Fatal(err)
				}
			case "close":
				o.Close()
			case "parent-cancel":
				cancel()
			}
			select {
			case p := <-result:
				if p.LastErrorReason != "" {
					t.Fatalf("success and cancellation must not report an outage: %s", p.LastErrorReason)
				}
				if p.Alive != (action == "success") || dialCtx.Err() == nil {
					t.Fatalf("alive=%v, dial context error=%v", p.Alive, dialCtx.Err())
				}
			case <-time.After(time.Second):
				t.Fatal("the probe remained active")
			}
			if _, err := server.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("connection still open after %s: %v", action, err)
			}
		})
	}
}

type emptyProbeSelector struct {
	outbound.Manager
	called chan struct{}
}

func (s emptyProbeSelector) Select([]string) []string {
	select {
	case s.called <- struct{}{}:
	default:
	}
	return nil
}

func TestProbeIdleSchedulerStopsPromptly(t *testing.T) {
	for _, concurrent := range []bool{true, false} {
		selector := emptyProbeSelector{called: make(chan struct{}, 1)}
		o := &Observer{
			config: &Config{EnableConcurrency: concurrent, ProbeInterval: int64(time.Hour)},
			ctx:    context.Background(),
			ohm:    selector,
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			o.background()
		}()
		select {
		case <-selector.called:
		case <-time.After(time.Second):
			t.Fatal("selector did not run")
		}
		o.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("scheduler waited for the probe interval on close")
		}
	}
}

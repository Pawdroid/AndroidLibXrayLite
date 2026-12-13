package burst

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	vnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/tagged"
)

func TestHealthPingStopsInFlightRequest(t *testing.T) {
	for _, action := range []string{"stop", "replace-round", "timeout"} {
		t.Run(action, func(t *testing.T) {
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
			timeout := 30 * time.Second
			if action == "timeout" {
				timeout = 120 * time.Millisecond
			}
			h := NewHealthPing(context.Background(), nil, &HealthPingConfig{
				Destination: "http://127.0.0.1/probe", Timeout: int64(timeout),
			})
			defer h.StopScheduler()
			round, cancel := context.WithCancel(h.ctx)
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.doCheck(round, []string{"proxy"}, 0, 1)
			}()
			server.SetDeadline(time.Now().Add(2 * time.Second))
			request, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				t.Fatal(err)
			}
			request.Body.Close()
			dialCtx := <-dialed
			switch action {
			case "stop":
				// No scheduler has been started, just like a manual Check.
				h.StopScheduler()
			case "replace-round":
				cancel()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("health check remained active")
			}
			if _, err := server.Read(make([]byte, 1)); err != io.EOF || dialCtx.Err() == nil {
				t.Fatalf("connection not released: read error=%v dial error=%v", err, dialCtx.Err())
			}
			if action == "timeout" {
				if h.Results["proxy"] == nil || h.Results["proxy"].Get().Fail != 1 {
					t.Fatal("a real timeout must remain a failure")
				}
			} else if len(h.Results) != 0 {
				t.Fatal("a canceled request must not penalize the outbound")
			}
		})
	}
}

func TestHealthPingCancelsConnectivityCheck(t *testing.T) {
	previous := http.DefaultTransport
	defer func() { http.DefaultTransport = previous }()
	started := make(chan struct{})
	http.DefaultTransport = probeTransport(func(req *http.Request) (*http.Response, error) {
		close(started)
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	h := NewHealthPing(context.Background(), nil, &HealthPingConfig{
		Connectivity: "http://127.0.0.1/connectivity", Timeout: int64(30 * time.Second),
	})
	defer h.StopScheduler()
	result := make(chan bool, 1)
	go func() { result <- h.checkConnectivity(h.ctx) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("connectivity check never started")
	}
	h.StopScheduler()
	select {
	case ok := <-result:
		if ok {
			t.Fatal("canceled connectivity check succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("stop did not cancel the direct connectivity check")
	}
}

func TestHealthPingCanceledRoundCannotOverwriteNewerResults(t *testing.T) {
	h := NewHealthPing(context.Background(), nil, nil)
	defer h.StopScheduler()
	old, cancel := context.WithCancel(h.ctx)
	cancel()
	h.PutResult("kept", 75*time.Millisecond)
	h.putResult(old, "kept", rttFailed)
	h.cleanup(old, []string{"removed"})
	if r := h.Results["kept"]; r == nil || r.Get().Fail != 0 || r.Get().All != 1 {
		t.Fatal("a canceled round changed newer results")
	}
}

func TestHealthPingConcurrentStartStop(t *testing.T) {
	h := NewHealthPing(context.Background(), nil, nil)
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Go(func() { h.StartScheduler(func() ([]string, error) { return nil, nil }) })
		group.Go(h.StopScheduler)
	}
	group.Wait()
	if h.ctx.Err() == nil || h.ticker != nil {
		t.Fatal("scheduler survived shutdown")
	}
}

func TestProbeWindowReservesTimeoutAndConnectivity(t *testing.T) {
	s := HealthPingSettings{Timeout: 30 * time.Second}
	for _, test := range []struct {
		remaining time.Duration
		direct    bool
		want      time.Duration
	}{
		{10 * time.Minute, false, 570*time.Second - 250*time.Millisecond},
		{10 * time.Minute, true, 540*time.Second - 250*time.Millisecond},
		{40 * time.Second, false, 10*time.Second - 250*time.Millisecond},
		{40 * time.Second, true, 0},
		{30 * time.Second, false, 0},
		{-time.Second, true, 0},
	} {
		s.Connectivity = ""
		if test.direct {
			s.Connectivity = "http://127.0.0.1/connectivity"
		}
		if got := s.probeWindow(test.remaining); got != test.want {
			t.Fatalf("remaining=%v direct=%v got %v want %v", test.remaining, test.direct, got, test.want)
		}
	}
	s.Timeout = time.Duration(1<<63 - 1)
	if got := s.probeWindow(time.Minute); got != 0 {
		t.Fatalf("large timeout overflowed the probe window: %v", got)
	}
}

func TestHealthPingLateSelectorIsDiscardedAndBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHealthPing(t.Context(), nil, nil)
		defer h.StopScheduler()
		slots := make(chan struct{}, 2)
		release := make(chan struct{})
		defer close(release)
		blocked := func() ([]string, error) { <-release; return []string{"stale"}, nil }
		run := func(selector func() ([]string, error)) bool {
			ctx, cancel := context.WithTimeout(h.ctx, time.Second)
			defer cancel()
			_, ok := h.selectRound(ctx, selector, slots)
			return ok
		}
		fast := func() ([]string, error) { return []string{"active"}, nil }
		if run(blocked) || !run(fast) {
			t.Fatal("a blocked selector must not prevent the next round")
		}
		synctest.Wait()
		if run(blocked) || run(fast) || len(slots) != cap(slots) {
			t.Fatal("selector admission was not bounded")
		}
	})
}

// Exercise real net/http over an in-memory pipe. The virtual clock allows an
// exact 0ns round trip and a probe lasting longer than a complete period.
func TestScheduledProbeTiming(t *testing.T) {
	for _, latency := range []time.Duration{0, 13 * time.Second} {
		t.Run(latency.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var dials atomic.Int32
				prev := tagged.Dialer
				defer func() { tagged.Dialer = prev }()
				tagged.Dialer = func(ctx context.Context, _ routing.Dispatcher, _ vnet.Destination, _ string) (net.Conn, error) {
					dials.Add(1)
					client, server := net.Pipe()
					go func() {
						defer server.Close()
						request, err := http.ReadRequest(bufio.NewReader(server))
						if err != nil {
							return
						}
						request.Body.Close()
						if latency > 0 {
							select {
							case <-ctx.Done():
								return
							case <-time.After(latency):
							}
						}
						io.WriteString(server, "HTTP/1.1 204 No Content\r\n\r\n")
					}()
					return client, nil
				}
				h := NewHealthPing(t.Context(), nil, &HealthPingConfig{
					Destination: "http://127.0.0.1/probe", Interval: int64(10 * time.Second),
					SamplingCount: 1, Timeout: int64(15 * time.Second),
				})
				defer h.StopScheduler()
				var selected atomic.Int32
				h.StartScheduler(func() ([]string, error) {
					// The immediate check and first scheduled selector don't
					// participate. Exercise the following periodic round.
					if selected.Add(1) <= 2 {
						return nil, nil
					}
					return []string{"proxy"}, nil
				})
				synctest.Wait()
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if latency > 0 {
					time.Sleep(10 * time.Second)
					synctest.Wait()
					if dials.Load() != 1 {
						t.Fatalf("overlapping scheduled probes: %d", dials.Load())
					}
					time.Sleep(latency - 10*time.Second)
					synctest.Wait()
				}
				h.StopScheduler()
				synctest.Wait()
				h.access.Lock()
				defer h.access.Unlock()
				r := h.Results["proxy"]
				if r == nil {
					t.Fatal("successful probe was discarded")
				}
				stats := r.Get()
				if stats.All != 1 || stats.Fail != 0 || stats.Average != max(time.Nanosecond, latency) {
					t.Fatalf("unexpected report: %+v", stats)
				}
			})
		})
	}
}

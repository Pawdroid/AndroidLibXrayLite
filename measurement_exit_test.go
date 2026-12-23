package libv2ray

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/session"
)

func TestExitProbeRejectsNonProxyFirstOutbound(t *testing.T) {
	for _, content := range []string{
		`{}`,
		`{"outbounds":[{"tag":"proxy","protocol":"freedom"}]}`,
		`{"outbounds":[{"protocol":"direct"},{"protocol":"http","settings":{"address":"localhost","port":80}}]}`,
		`{"outbounds":[{"protocol":"blackhole"}]}`,
		`{"outbounds":[{"protocol":"loopback","settings":{"inboundTag":"proxy"}}]}`,
	} {
		// Stop before any client request, even if an invalid outbound is mistakenly accepted.
		if _, release, err := startMeasurement(content, true); err == nil {
			release()
			t.Error("non-proxy outbound accepted")
		}
	}
	result, err := MeasureOutboundExit("invalid-private-config")
	if result != "" || err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("invalid configuration must fail without returning its content")
	}
}

type exitRoundTripFunc func(*http.Request) (*http.Response, error)

func (f exitRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestExitMetadataResponse(t *testing.T) {
	const valid = `{"country":"HK","clientIp":"192.0.2.1"}`
	exact := valid + strings.Repeat(" ", exitMetadataLimit-len(valid))
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"valid", 200, valid, valid},
		{"limit", 200, exact, valid},
		{"too long", 200, exact + " ", ""},
		{"empty", 200, "", ""},
		{"login", 200, "<html>", ""},
		{"null", 200, "null", ""},
		{"array", 200, "[]", ""},
		{"truncated", 200, "{", ""},
		{"trailing", 200, valid + "{}", ""},
		{"no content", 204, valid, ""},
		{"partial", 206, valid, ""},
		{"redirect", 302, valid, ""},
		{"overloaded", 503, valid, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, finish := measurementClient(t.Context(), nil, exitProbeTimeout, "")
			defer finish()
			calls := 0
			client.Transport = exitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodGet || req.URL.String() != "https://speed.cloudflare.com/meta" || calls > 1 {
					t.Fatal("unexpected probe target, redirect or retry")
				}
				return &http.Response{
					StatusCode:    tc.status,
					Header:        http.Header{"Location": {"/redirect"}},
					ContentLength: -1,
					Body:          io.NopCloser(strings.NewReader(tc.body)),
				}, nil
			})
			got, err := readExitMetadata(t.Context(), client)
			if calls != 1 || got != tc.want || (err == nil) != (tc.want != "") {
				t.Error("unexpected handling of metadata response")
			}
		})
	}
}

// Terminate the CONNECT request on a local TLS fixture. No request can leave
// the test proxy, including on certificate failure or a malformed response.
func TestExitProbeUsesScopedProxyAndSocketProtection(t *testing.T) {
	protector := registerTestProtector(t, true)
	const valid = `{"country":"HK","clientIp":"2001:db8::1"}`
	var connects, gets atomic.Int32
	metadata := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != "speed.cloudflare.com" || r.Method != http.MethodGet || r.URL.Path != "/meta" {
			t.Error("unexpected metadata request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gets.Add(1)
		_, _ = io.WriteString(w, valid)
	}))
	defer metadata.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "speed.cloudflare.com:443" {
			t.Error("unexpected proxy request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		connects.Add(1)
		remote, err := net.DialTimeout("tcp", metadata.Listener.Addr().String(), time.Second)
		if err != nil {
			t.Error("local fixture not reachable")
			return
		}
		defer remote.Close()
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("cannot open test tunnel")
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(remote, rw.Reader)
		_, _ = io.Copy(conn, remote)
	}))
	defer proxy.Close()

	content := fmt.Sprintf(`{"outbounds":[{"tag":"proxy","protocol":"http","settings":{"address":"127.0.0.1","port":%d}},{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","network":"tcp","outboundTag":"direct"}]}}`, proxy.Listener.Addr().(*net.TCPAddr).Port)
	inst, release, err := startMeasurement(content, true)
	if err != nil {
		t.Fatal("cannot start scoped measurement")
	}
	defer release()
	client, finish := measurementClient(t.Context(), inst, exitProbeTimeout, "")
	defer finish()
	roots := x509.NewCertPool()
	roots.AddCert(metadata.Certificate())
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{
		RootCAs: roots, ServerName: metadata.Certificate().DNSNames[0],
	}
	got, err := readExitMetadata(t.Context(), client)
	if err != nil || got != valid || connects.Load() != 1 || gets.Load() != 1 || protector.calls.Load() == 0 {
		t.Errorf("proxy probe failed: connects=%d gets=%d protected=%d", connects.Load(), gets.Load(), protector.calls.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := readExitMetadata(ctx, client); err == nil || got != "" || gets.Load() != 1 {
		t.Error("cancelled lookup must not yield location data")
	}
}

func TestExitProbeTimeoutReleasesMeasurement(t *testing.T) {
	isolateDialerControllers(t)
	var connected, fallback atomic.Bool
	unblock := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || (r.Host != "speed.cloudflare.com:443" && r.Host != "www.cloudflare.com:443") {
			t.Error("unexpected probe")
			return
		}
		if r.Host == "speed.cloudflare.com:443" {
			connected.Store(true)
		} else {
			fallback.Store(true)
		}
		<-unblock
	}))
	defer proxy.Close()
	defer close(unblock)
	scopes := func() int {
		count := 0
		measurementScopes.Range(func(_, _ any) bool { count++; return true })
		return count
	}
	before := scopes()
	content := fmt.Sprintf(`{"outbounds":[{"protocol":"http","settings":{"address":"127.0.0.1","port":%d}}]}`, proxy.Listener.Addr().(*net.TCPAddr).Port)
	start := time.Now()
	value, err := MeasureOutboundExit(content)
	if elapsed := time.Since(start); elapsed > exitProbeTimeout+2*time.Second {
		t.Error("stalled outbound exceeded the exit lookup budget")
	}
	if !connected.Load() || !fallback.Load() || value != "" || err == nil || scopes() != before {
		t.Error("stalled exit probe must fail and release its scope")
	}
}

func TestCurrentExitMissingOrInvalidProxy(t *testing.T) {
	isolateDialerControllers(t)
	assertUnavailable := func(controller *CoreController) {
		t.Helper()
		got, err := controller.MeasureCurrentExit()
		if err == nil || got != "" {
			t.Error("missing or unusable proxy returned metadata")
		}
	}
	assertUnavailable(&CoreController{})
	for _, outbounds := range []string{
		`[{"protocol":"blackhole","tag":"other"}]`,
		`[{"protocol":"blackhole","tag":"proxy"}]`,
		`[{"protocol":"freedom","tag":"proxy","settings":{"redirect":"127.0.0.1:1"}}]`,
	} {
		c := startTestCore(t, `{"log":{"loglevel":"none"},"outbounds":`+outbounds+`}`)
		got, err := c.MeasureCurrentExit()
		if got != "" || err == nil || err.Error() != "missing active proxy" {
			t.Error("invalid proxy did not fail before the network request")
		}
		if err := c.StopLoop(); err != nil {
			t.Fatal("stop failed")
		}
		assertUnavailable(c)
	}
}

func TestCancelOutboundExitsIsolatedFromRunningProxyAndLatency(t *testing.T) {
	isolateDialerControllers(t)
	hold, release := context.WithCancel(t.Context())
	defer release()
	// All targets, including every CONNECT tunnel, terminate on loopback.
	fixture := func(blockHost string) (string, <-chan struct{}) {
		entered := make(chan struct{}, 4)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				t.Error("unexpected proxy request")
			}
			if r.Host == blockHost {
				select {
				case entered <- struct{}{}:
				default:
				}
				<-hold.Done()
			}
			w.WriteHeader(http.StatusForbidden)
		}))
		t.Cleanup(server.Close)
		cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"outbounds":[{"tag":"proxy","protocol":"http","settings":{"address":"127.0.0.1","port":%d}}]}`, server.Listener.Addr().(*net.TCPAddr).Port)
		return cfg, entered
	}
	wait := func(entered <-chan struct{}) {
		t.Helper()
		select {
		case <-entered:
		case <-time.After(4 * time.Second):
			t.Fatal("probe did not reach local fixture")
		}
	}
	const primary = "speed.cloudflare.com:443"
	running, active := fixture(primary)
	controller := startTestCore(t, running)
	currentDone := make(chan struct{})
	go func() {
		defer close(currentDone)
		_, _ = controller.MeasureCurrentExit()
	}()
	wait(active)
	latency := make(chan struct{}, 4)
	latencyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		latency <- struct{}{}
		<-hold.Done()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(latencyServer.Close)
	latencyDone := make(chan bool, 1)
	go func() {
		_, err := MeasureOutboundDelay(`{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom"}]}`, latencyServer.URL)
		latencyDone <- err == nil
	}()
	wait(latency)
	start := func(cfg string) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := MeasureOutboundExit(cfg)
			done <- err
		}()
		return done
	}
	first, arrived := fixture(primary)
	second, trace := fixture("www.cloudflare.com:443")
	blocked := start(first)
	backup := start(second)
	wait(arrived)
	wait(trace)
	called := make(chan struct{})
	go func() {
		CancelOutboundExits()
		close(called)
	}()
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("cancellation waited for network")
	}
	for _, done := range []<-chan error{blocked, backup} {
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Error("expected cancellation of active batch probe")
			}
		case <-time.After(time.Second):
			t.Fatal("cancelled exit probe remained blocked")
		}
	}
	next := start(first)
	wait(arrived)
	select {
	case <-currentDone:
		t.Fatal("running proxy probe was interrupted")
	case <-latencyDone:
		t.Fatal("latency probe was interrupted")
	case <-next:
		t.Fatal("new batch inherited cancellation")
	default:
	}
	if !controller.GetIsRunning() {
		t.Fatal("measurement cancellation stopped core")
	}
	release()
	if !<-latencyDone {
		t.Error("isolated latency probe failed")
	}
	wait(currentDone)
	select {
	case err := <-next:
		if errors.Is(err, context.Canceled) {
			t.Error("fresh batch remained cancelled")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("new batch did not finish")
	}
}

func TestCurrentExitForcedTagIsPrivateToEachDial(t *testing.T) {
	protector := registerTestProtector(t, true)
	// Both possible routes end on loopback. Reject CONNECT to ensure a new
	// dial on every attempt without sending any traffic to a public service.
	var regular, forced, trace atomic.Int32
	fixture := func(counter *atomic.Int32) int {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || (r.Host != "speed.cloudflare.com:443" && r.Host != "www.cloudflare.com:443") {
				t.Error("unexpected tunnel destination")
			}
			if r.Host == "www.cloudflare.com:443" {
				trace.Add(1)
			}
			counter.Add(1)
			w.WriteHeader(http.StatusForbidden)
		}))
		t.Cleanup(server.Close)
		return server.Listener.Addr().(*net.TCPAddr).Port
	}
	c := startTestCore(t, fmt.Sprintf(`{
		"log":{"loglevel":"none"},
		"outbounds":[
			{"protocol":"http","tag":"other","settings":{"address":"127.0.0.1","port":%d}},
			{"protocol":"http","tag":"proxy","settings":{"address":"127.0.0.1","port":%d}}
		],
		"routing":{"rules":[{"type":"field","network":"tcp","outboundTag":"other"}]}
	}`, fixture(&regular), fixture(&forced)))
	probe := func(ctx context.Context, tag string, count int) {
		t.Helper()
		client, release := measurementClient(ctx, c.coreInstance, exitProbeTimeout, tag)
		defer release()
		for range count {
			if got, err := readExitMetadata(ctx, client); got != "" || err == nil {
				t.Fatal("rejected tunnel yielded metadata")
			}
		}
	}
	probe(t.Context(), "", 1)
	if regular.Load() == 0 || forced.Load() != 0 {
		t.Fatal("control request did not follow split routing")
	}
	baseline := regular.Load()
	if got, err := c.MeasureCurrentExit(); got != "" || err == nil || forced.Load() == 0 || trace.Load() == 0 {
		t.Fatal("active probe did not use the proxy")
	}
	initial := forced.Load()
	parent := session.SetForcedOutboundTagToContext(t.Context(), "other")
	probe(parent, exitProxyTag, 2)
	if forced.Load() < initial+2 || regular.Load() != baseline || protector.calls.Load() == 0 {
		t.Error("exit lookup was routed outside the protected proxy")
	}
	if session.GetForcedOutboundTagFromContext(parent) != "other" {
		t.Error("measurement changed caller routing metadata")
	}
}

func TestExitFallbackPolicy(t *testing.T) {
	const valid = `{"clientIp":"8.8.8.8","country":"HK"}`
	const trace = "fl=fixture\nh=www.cloudflare.com\nip=8.8.8.8\nloc=HK\nvisit_scheme=https\n"
	for _, tc := range []struct {
		name            string
		primary, backup int
		body, want      string
	}{
		{"primary", 200, 0, valid, valid},
		{"empty object for downstream validation", 200, 0, "{}", "{}"},
		{"invalid JSON", 200, 0, "<html>", ""},
		{"transport failure", 0, 200, trace, valid},
		{"forbidden", 403, 200, trace, valid},
		{"missing", 404, 200, trace, valid},
		{"server failure", 500, 200, trace, valid},
		{"unavailable", 503, 200, trace, valid},
		{"redirect", 302, 0, "", ""},
		{"malformed redirect", 307, 0, "", ""},
		{"permanent redirect", 308, 0, "", ""},
		{"throttled", 429, 0, "", ""},
		{"unauthorized", 401, 0, "", ""},
		{"backup redirect", 403, 302, trace, ""},
		{"backup throttled", 403, 429, trace, ""},
		{"backup failure", 503, 500, trace, ""},
		{"backup too long", 403, 200, strings.Repeat("x", exitTraceLimit+1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), exitProbeTimeout)
			defer cancel()
			end, _ := ctx.Deadline()
			client, finish := measurementClient(ctx, nil, exitProbeTimeout, "")
			defer finish()
			calls := 0
			client.Transport = exitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				deadline, ok := req.Context().Deadline()
				if !ok || deadline.After(end) || req.Method != http.MethodGet {
					t.Fatal("probe escaped the original deadline")
				}
				status := tc.primary
				switch calls {
				case 1:
					if req.URL.String() != "https://speed.cloudflare.com/meta" || time.Until(deadline) > exitPrimaryBudget {
						t.Fatal("incorrect primary request")
					}
					if status == 0 {
						return nil, errors.New("simulated transport failure")
					}
				case 2:
					if tc.backup == 0 || req.URL.String() != "https://www.cloudflare.com/cdn-cgi/trace" || req.Header.Get("Accept") != "text/plain" {
						t.Fatal("unexpected backup request")
					}
					status = tc.backup
				default:
					t.Fatal("more than one fallback")
				}
				location := "/unexpected"
				if status == http.StatusTemporaryRedirect {
					location = "https://%zz"
				}
				return &http.Response{
					StatusCode: status, Header: http.Header{"Location": {location}},
					ContentLength: -1, Body: io.NopCloser(strings.NewReader(tc.body)),
				}, nil
			})
			got, err := readExitWithFallback(ctx, client)
			if (tc.backup != 0) != (calls == 2) || got != tc.want || (tc.want == "") != (err != nil) {
				t.Error("unanticipated exit metadata result")
			}
		})
	}
}

func TestSlowExitPrimaryLeavesTimeForTrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), exitProbeTimeout)
		defer cancel()
		calls := 0
		client := &http.Client{Transport: exitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			deadline, ok := req.Context().Deadline()
			switch calls {
			case 1:
				if !ok || req.URL.String() != exitMetadataURL || deadline.Sub(start) != 3*time.Second {
					t.Fatal("primary did not use the three-second limit")
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			case 2:
				if !ok || req.URL.String() != exitTraceURL || time.Until(deadline) != 7*time.Second {
					t.Fatal("trace did not inherit the seven seconds left on the original deadline")
				}
				select {
				case <-time.After(4 * time.Second):
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader("h=www.cloudflare.com\nip=8.8.8.8\nloc=HK\n")),
					}, nil
				case <-req.Context().Done():
					t.Fatal("four-second trace unexpectedly timed out")
				}
			}
			t.Fatal("unexpected extra request")
			return nil, context.Canceled
		})}
		got, err := readExitWithFallback(ctx, client)
		if err != nil || calls != 2 || time.Since(start) != 7*time.Second ||
			got != `{"clientIp":"8.8.8.8","country":"HK"}` {
			t.Fatal("delayed trace did not provide a valid exit after the primary timed out")
		}
	})
}

func TestExitFallbackCancelledAndNoDirectTransport(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	client := &http.Client{Transport: exitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		cancel()
		return nil, context.Canceled
	})}
	if got, err := readExitWithFallback(ctx, client); got != "" || err == nil || calls != 1 {
		t.Error("cancelled request must not switch endpoints")
	}
	if got, err := readExitWithFallback(t.Context(), &http.Client{}); got != "" || err == nil {
		t.Error("missing proxy transport must never default to direct")
	}
}

func TestExitTraceValidation(t *testing.T) {
	const h = "h=www.cloudflare.com\n"
	const ip = "ip=8.8.8.8\n"
	for _, raw := range []string{
		h + "loc=HK", ip + "loc=HK", h + ip + ip, h + h + ip, h + ip + "loc=US\nloc=US",
		h + ip + "loc=HK\nloc=BR", h + ip + "loc=HK\nLOc=BR", h + ip + "visit_scheme=http",
		"h=www.cloudflare.com.invalid\n" + ip, h + ip + "extra=" + strings.Repeat("x", 513),
		h + ip + "loc=HK\x00", h + ip + "html", h + ip + " ip=8.8.4.4",
	} {
		if got, err := parseExitTrace([]byte(raw)); err == nil || got != "" {
			t.Error("invalid trace accepted")
		}
	}
	for _, address := range []string{"", "example.invalid", "[::1]", "10.1.2.3", "192.168.1.1", "::ffff:127.0.0.1", "::", "fc00::1", "fe80::1%wlan", "198.18.0.1", "203.0.113.10", "8.8.8.8:443", "8.8.8.8 "} {
		if got, err := parseExitTrace([]byte(h + "ip=" + address + "\nloc=HK")); err == nil || got != "" {
			t.Error("non-public or malformed address accepted")
		}
	}
	for _, loc := range []string{"", "loc=", "loc=XX", "loc=ZZ", "loc=UK", "loc=unknown"} {
		if got, err := parseExitTrace([]byte(h + ip + loc)); err != nil || got != `{"clientIp":"8.8.8.8"}` {
			t.Error("missing country must leave a public IP for local lookup")
		}
	}
	const ipv6 = "h=www.cloudflare.com\r\nip=2001:4860:4860::8888\r\nloc=HK\r\n"
	if got, err := parseExitTrace([]byte(ipv6)); err != nil || got != `{"clientIp":"2001:4860:4860::8888","country":"HK"}` {
		t.Error("IPv6 metadata not normalized")
	}
}

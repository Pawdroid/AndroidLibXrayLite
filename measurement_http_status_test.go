package libv2ray

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestMeasureOutboundDelayHTTPStatus(t *testing.T) {
	isolateDialerControllers(t)
	const config = `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}`

	for _, tc := range []struct {
		name    string
		status  int
		body    string
		chunked bool
		retry   bool
		wantOK  bool
	}{
		{name: "no content", status: http.StatusNoContent, wantOK: true},
		{name: "explicitly empty OK", status: http.StatusOK, wantOK: true},
		{name: "nonempty OK", status: http.StatusOK, body: "<html>login</html>"},
		{name: "unknown length OK", status: http.StatusOK, chunked: true},
		{name: "redirect to no content", status: http.StatusFound},
		{name: "unavailable", status: http.StatusServiceUnavailable},
		{name: "recovers on retry", status: http.StatusServiceUnavailable, retry: true, wantOK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var probes, redirects atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					redirects.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if r.Method != http.MethodGet || r.URL.Path != "/probe" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if n := probes.Add(1); tc.retry && n == 2 {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/redirected")
				}
				if tc.status == http.StatusOK && tc.body == "" && !tc.chunked {
					w.Header().Set("Content-Length", "0")
				}
				w.WriteHeader(tc.status)
				if tc.chunked {
					// Flush headers before returning so Go cannot infer Content-Length: 0.
					w.(http.Flusher).Flush()
				}
				if tc.body != "" {
					_, _ = io.WriteString(w, tc.body)
				}
			}))
			defer server.Close()

			delay, err := MeasureOutboundDelay(config, server.URL+"/probe")
			if tc.wantOK {
				if err != nil || delay < 0 {
					t.Errorf("expected success, got delay=%d, err=%v", delay, err)
				}
			} else if err == nil || delay >= 0 {
				t.Errorf("expected failure, got delay=%d, err=%v", delay, err)
			}
			if n := probes.Load(); n == 0 || (tc.retry && n != 2) {
				t.Errorf("unexpected probe count: %d", n)
			}
			if n := redirects.Load(); n != 0 {
				t.Errorf("followed redirect %d times", n)
			}
		})
	}
}

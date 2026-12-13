package burst

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type probeTransport func(*http.Request) (*http.Response, error)

func (rt probeTransport) RoundTrip(req *http.Request) (*http.Response, error) { return rt(req) }

type probeBody struct {
	io.Reader
	closed bool
}

func (b *probeBody) Close() error { b.closed = true; return nil }

func TestBuiltinProbeStatuses(t *testing.T) {
	for _, endpoint := range []string{"https://www.google.com/generate_204", "https://www.gstatic.com/generate_204"} {
		for _, method := range []string{http.MethodHead, http.MethodGet} {
			for _, tc := range []struct {
				code   int
				length int64
				ok     bool
			}{
				{204, 0, true}, {200, 0, true}, {200, 5, false}, {200, -1, false},
				{301, 0, false}, {302, 0, false}, {307, 0, false}, {403, 0, false}, {503, 0, false},
			} {
				client := newDirectPingClient(endpoint, time.Second)
				body := &probeBody{Reader: strings.NewReader("")}
				calls := 0
				client.httpClient.Transport = probeTransport(func(req *http.Request) (*http.Response, error) {
					calls++
					if req.Method != http.MethodGet {
						t.Fatal("built-in probe must check the GET response")
					}
					if req.URL.String() != endpoint {
						t.Fatalf("redirect followed: %s", req.URL.Path)
					}
					header := make(http.Header)
					header.Set("Location", "/redirect")
					return &http.Response{StatusCode: tc.code, Body: body, Header: header, ContentLength: tc.length, Request: req}, nil
				})
				elapsed, err := client.MeasureDelay(method)
				if (err == nil) != tc.ok || (elapsed != rttFailed) != tc.ok || !body.closed || calls != 1 {
					t.Errorf("%s %s status %d length %d: err=%v closed=%t calls=%d", endpoint, method, tc.code, tc.length, err, body.closed, calls)
				}
			}
		}
	}
}

func TestCustomProbeStatusCompatibility(t *testing.T) {
	for _, url := range []string{"https://www.google.com/other", "https://www.google.com/generate_204?custom=1", "https://www.google.com.example.org/generate_204", "http://www.gstatic.com/generate_204", "https://example.org/generate_204"} {
		for _, method := range []string{"GET", "HEAD"} {
			client := newPingClient(context.Background(), nil, url, time.Second, "proxy")
			client.httpClient.Transport = probeTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != method {
					t.Fatalf("changed custom method: %s", req.Method)
				}
				return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("error")), ContentLength: 5}, nil
			})
			if _, err := client.MeasureDelay(method); err != nil {
				t.Fatalf("custom probe changed: %v", err)
			}
		}
	}
}

type probeReadError struct{}

func (probeReadError) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestCustomReadFailureClosesBody(t *testing.T) {
	client := newDirectPingClient("https://example.org/", time.Second)
	body := &probeBody{Reader: probeReadError{}}
	client.httpClient.Transport = probeTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: body, ContentLength: 5}, nil
	})
	if _, err := client.MeasureDelay("GET"); err == nil || !body.closed {
		t.Fatal("failed read must close the body")
	}
}

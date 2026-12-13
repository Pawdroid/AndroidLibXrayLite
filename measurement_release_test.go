package libv2ray

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func TestRedirectedConnectionOutlivesDialContext(t *testing.T) {
	isolateDialerControllers(t)
	startTestCore(t, `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","tag":"hop"}]}`)
	target := noContentServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	port := xnet.Port(target.Listener.Addr().(*net.TCPAddr).Port)
	c, err := internet.DialSystem(ctx, xnet.TCPDestination(xnet.LocalHostIP, port), &internet.SocketConfig{DialerProxy: "hop"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel()
	done := make(chan error, 1)
	go func() {
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: loopback.invalid\r\nConnection: close\r\n\r\n"); err != nil {
			done <- err
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				err = fmt.Errorf("unexpected status %d", resp.StatusCode)
			}
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("redirect failed after dial context was canceled")
	}
}

func TestMeasurementAbandonsStalledUpgrade(t *testing.T) {
	isolateDialerControllers(t)
	for _, mode := range []string{"direct", "chain", "early", "chain-early"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			const outbound = `{"tag":"hop","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]},"streamSettings":{"network":"httpupgrade","httpupgradeSettings":{"path":"/stall%s"}}}`
			early := ""
			if mode == "early" || mode == "chain-early" {
				early = "?ed=64"
			}
			outbounds := fmt.Sprintf(outbound, ln.Addr().(*net.TCPAddr).Port, early)
			if mode == "chain" || mode == "chain-early" {
				outbounds = `{"protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"hop"}}},` + outbounds
			}
			inst := openDNSMeasurement(t, "127.0.0.1", outbounds)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := measureInstDelay(ctx, inst, "http://127.0.0.1/expected"); done <- err }()
			ln.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
			peer, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			peer.SetReadDeadline(time.Now().Add(2 * time.Second))
			r := bufio.NewReader(peer)
			req, err := http.ReadRequest(r)
			if err != nil || req.URL.Path != "/stall" {
				t.Fatalf("upgrade missing: %v", err)
			}
			req.Body.Close()
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("stalled request succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("measurement ignored cancellation")
			}
			peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if _, err = io.Copy(io.Discard, r); err != nil {
				t.Errorf("stalled upgrade socket still open after measurement returned: %v", err)
			}
		})
	}
}

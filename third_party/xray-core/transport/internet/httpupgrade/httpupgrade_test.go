package httpupgrade_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	stdnet "net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	. "github.com/xtls/xray-core/transport/internet/httpupgrade"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type bufferedReply struct {
	net.Conn
	data *bytes.Reader
}

func (c *bufferedReply) Read(p []byte) (int, error) { return c.data.Read(p) }

type closedPeerDialer struct {
	net.Conn
	closed atomic.Bool
}

func (d *closedPeerDialer) Dial(string, string) (net.Conn, error) { return d, nil }

func (d *closedPeerDialer) Close() error {
	d.closed.Store(true)
	return d.Conn.Close()
}

func TestDialClosesOnSetupFailure(t *testing.T) {
	// This package's global dialer is only replaced during these serial cases.
	for _, name := range []string{"request", "tls"} {
		t.Run(name, func(t *testing.T) {
			client, peer := stdnet.Pipe()
			defer client.Close()
			peer.Close()
			d := &closedPeerDialer{Conn: client}
			internet.UseAlternativeSystemDialer(internet.WithAdapter(d))
			defer internet.UseAlternativeSystemDialer(nil)
			cfg := &internet.MemoryStreamConfig{ProtocolName: "httpupgrade", ProtocolSettings: &Config{}}
			if name == "tls" {
				cfg.SecuritySettings = &tls.Config{ServerName: "loopback.invalid", Fingerprint: "chrome"}
			}
			conn, err := Dial(context.Background(), net.TCPDestination(net.LocalHostIP, 443), cfg)
			if err == nil || conn != nil || !d.closed.Load() {
				t.Fatalf("setup failure must release the dialed socket: err=%v closed=%v", err, d.closed.Load())
			}
		})
	}
}

func TestUpgradeBufferedReads(t *testing.T) {
	const header = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	const payload = "early protocol bytes"
	for _, size := range []int{0, 1, 3, 64} {
		src := &bufferedReply{data: bytes.NewReader([]byte(header + payload))}
		c := &ConnRF{Conn: src, First: true}
		first := make([]byte, size)
		n, err := c.Read(first)
		if err != nil || n > size {
			t.Fatalf("first read size %d: n=%d err=%v", size, n, err)
		}
		rest, err := io.ReadAll(c)
		if err != nil || string(first[:n])+string(rest) != payload {
			t.Fatalf("lost or duplicated payload after first read size %d: %v", size, err)
		}
	}
	// Another reader must not read the raw stream after a failed upgrade.
	src := &bufferedReply{data: bytes.NewReader([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))}
	c := &ConnRF{Conn: src, First: true}
	if _, err := c.Read(nil); err == nil {
		t.Fatal("unexpected upgrade")
	}
	src.data = bytes.NewReader([]byte(payload))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatal("read data after failed upgrade")
	}
}

func Test_listenHTTPUpgradeAndDial(t *testing.T) {
	listenPort := tcp.PickPort()
	listen, err := ListenHTTPUpgrade(context.Background(), net.LocalHostIP, listenPort, &internet.MemoryStreamConfig{
		ProtocolName: "httpupgrade",
		ProtocolSettings: &Config{
			Path: "httpupgrade",
		},
	}, func(conn stat.Connection) {
		go func(c stat.Connection) {
			defer c.Close()

			var b [1024]byte
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, err := c.Read(b[:])
			if err != nil {
				return
			}

			common.Must2(c.Write([]byte("Response")))
		}(conn)
	})
	common.Must(err)

	ctx := context.Background()
	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "httpupgrade",
		ProtocolSettings: &Config{Path: "httpupgrade"},
	}
	conn, err := Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), listenPort), streamSettings)

	common.Must(err)
	_, err = conn.Write([]byte("Test connection 1"))
	common.Must(err)

	var b [1024]byte
	n, err := conn.Read(b[:])
	common.Must(err)
	if string(b[:n]) != "Response" {
		t.Error("response: ", string(b[:n]))
	}

	common.Must(conn.Close())
	conn, err = Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), listenPort), streamSettings)
	common.Must(err)
	_, err = conn.Write([]byte("Test connection 2"))
	common.Must(err)
	n, err = conn.Read(b[:])
	common.Must(err)
	if string(b[:n]) != "Response" {
		t.Error("response: ", string(b[:n]))
	}
	common.Must(conn.Close())

	common.Must(listen.Close())
}

func Test_listenHTTPUpgradeAndDialWithHeaders(t *testing.T) {
	listenPort := tcp.PickPort()
	listen, err := ListenHTTPUpgrade(context.Background(), net.LocalHostIP, listenPort, &internet.MemoryStreamConfig{
		ProtocolName: "httpupgrade",
		ProtocolSettings: &Config{
			Path: "httpupgrade",
			Header: map[string]string{
				"User-Agent": "Mozilla",
			},
		},
	}, func(conn stat.Connection) {
		go func(c stat.Connection) {
			defer c.Close()

			var b [1024]byte
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, err := c.Read(b[:])
			if err != nil {
				return
			}

			common.Must2(c.Write([]byte("Response")))
		}(conn)
	})
	common.Must(err)

	ctx := context.Background()
	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "httpupgrade",
		ProtocolSettings: &Config{Path: "httpupgrade"},
	}
	conn, err := Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), listenPort), streamSettings)

	common.Must(err)
	_, err = conn.Write([]byte("Test connection 1"))
	common.Must(err)

	var b [1024]byte
	n, err := conn.Read(b[:])
	common.Must(err)
	if string(b[:n]) != "Response" {
		t.Error("response: ", string(b[:n]))
	}

	common.Must(conn.Close())
	conn, err = Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), listenPort), streamSettings)
	common.Must(err)
	_, err = conn.Write([]byte("Test connection 2"))
	common.Must(err)
	n, err = conn.Read(b[:])
	common.Must(err)
	if string(b[:n]) != "Response" {
		t.Error("response: ", string(b[:n]))
	}
	common.Must(conn.Close())

	common.Must(listen.Close())
}

func TestDialWithRemoteAddr(t *testing.T) {
	listenPort := tcp.PickPort()
	listen, err := ListenHTTPUpgrade(context.Background(), net.LocalHostIP, listenPort, &internet.MemoryStreamConfig{
		ProtocolName: "httpupgrade",
		ProtocolSettings: &Config{
			Path: "httpupgrade",
		},
		SocketSettings: &internet.SocketConfig{
			TrustedXForwardedFor: []string{"X-Forwarded-For"},
		},
	}, func(conn stat.Connection) {
		go func(c stat.Connection) {
			defer c.Close()

			var b [1024]byte
			_, err := c.Read(b[:])
			// common.Must(err)
			if err != nil {
				return
			}

			_, err = c.Write([]byte(c.RemoteAddr().String()))
			common.Must(err)
		}(conn)
	})
	common.Must(err)

	conn, err := Dial(context.Background(), net.TCPDestination(net.DomainAddress("localhost"), listenPort), &internet.MemoryStreamConfig{
		ProtocolName:     "httpupgrade",
		ProtocolSettings: &Config{Path: "httpupgrade", Header: map[string]string{"X-Forwarded-For": "1.1.1.1"}},
	})

	common.Must(err)
	_, err = conn.Write([]byte("Test connection 1"))
	common.Must(err)

	var b [1024]byte
	n, err := conn.Read(b[:])
	common.Must(err)
	if string(b[:n]) != "1.1.1.1:0" {
		t.Error("response: ", string(b[:n]))
	}

	common.Must(listen.Close())
}

func Test_listenHTTPUpgradeAndDial_TLS(t *testing.T) {
	listenPort := tcp.PickPort()

	start := time.Now()

	ct, ctHash := cert.MustGenerate(nil, cert.CommonName("localhost"))

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName: "httpupgrade",
		ProtocolSettings: &Config{
			Path: "httpupgrades",
		},
		SecurityType: "tls",
		SecuritySettings: &tls.Config{
			Certificate:          []*tls.Certificate{tls.ParseCertificate(ct)},
			PinnedPeerCertSha256: [][]byte{ctHash[:]},
		},
	}
	listen, err := ListenHTTPUpgrade(context.Background(), net.LocalHostIP, listenPort, streamSettings, func(conn stat.Connection) {
		go func() {
			_ = conn.Close()
		}()
	})
	common.Must(err)
	defer listen.Close()

	conn, err := Dial(context.Background(), net.TCPDestination(net.DomainAddress("localhost"), listenPort), streamSettings)
	common.Must(err)
	_ = conn.Close()

	end := time.Now()
	if !end.Before(start.Add(time.Second * 5)) {
		t.Error("end: ", end, " start: ", start)
	}
}

const upgradeResponse = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"

func TestCloseAfterHandshakeWithBufferedPayload(t *testing.T) {
	c, s := stdnet.Pipe()
	defer s.Close()
	conn := &ConnRF{Conn: c, First: true}
	go io.WriteString(s, upgradeResponse+"payload")
	if _, err := conn.Read(nil); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1)); n > 0 || err == nil {
		t.Fatal("delivered data after local Close")
	}
}
func TestReadClientDataInUpgradeRequest(t *testing.T) {
	port := tcp.PickPort()
	payload := bytes.Repeat([]byte("first"), 4096)
	done := make(chan error, 1)
	cfg := &internet.MemoryStreamConfig{ProtocolName: "httpupgrade", ProtocolSettings: &Config{Path: "/ed", Ed: 64}}
	listen, err := ListenHTTPUpgrade(context.Background(), net.LocalHostIP, port, cfg, func(c stat.Connection) {
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, len(payload))
		_, err := io.ReadFull(c, b)
		if err == nil && !bytes.Equal(b, payload) {
			err = io.ErrUnexpectedEOF
		}
		done <- err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	c, err := stdnet.Dial("tcp4", net.TCPDestination(net.LocalHostIP, port).NetAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = c.Write(append([]byte("GET /ed HTTP/1.1\r\nHost: local.invalid\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"), payload...)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade failed %v", err)
	}
	resp.Body.Close()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server never saw early bytes")
	}
}

func TestUpgradeDialCancellation(t *testing.T) {
	for _, mode := range []string{"blocked-write", "blocked-reply", "delivered", "early-data"} {
		t.Run(mode, func(t *testing.T) {
			client, peer := stdnet.Pipe()
			defer client.Close()
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			d := &closedPeerDialer{Conn: client}
			internet.UseAlternativeSystemDialer(internet.WithAdapter(d))
			defer internet.UseAlternativeSystemDialer(nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			settings := &Config{}
			if mode == "early-data" {
				settings.Ed = 64
			}
			cfg := &internet.MemoryStreamConfig{ProtocolName: "httpupgrade", ProtocolSettings: settings}
			type outcome struct {
				conn stat.Connection
				err  error
			}
			result := make(chan outcome, 1)
			go func() {
				conn, err := Dial(ctx, net.TCPDestination(net.LocalHostIP, 443), cfg)
				result <- outcome{conn, err}
			}()
			if mode == "blocked-write" {
				// Read a single byte so the request writer remains blocked in net.Pipe.
				if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
			} else {
				req, err := http.ReadRequest(bufio.NewReader(peer))
				if err != nil {
					t.Fatal(err)
				}
				req.Body.Close()
			}
			if mode == "delivered" {
				if _, err := io.WriteString(peer, upgradeResponse); err != nil {
					t.Fatal(err)
				}
			}
			blocked := mode == "blocked-write" || mode == "blocked-reply"
			if blocked {
				cancel()
			}
			var got outcome
			select {
			case got = <-result:
			case <-time.After(time.Second):
				t.Fatal("dial did not return")
			}
			if blocked {
				if got.err == nil || got.conn != nil || !d.closed.Load() {
					t.Fatal("canceled handshake did not close its socket")
				}
				return
			}
			if got.err != nil {
				t.Fatal(got.err)
			}
			defer got.conn.Close()
			cancel()
			data := "after"
			if mode == "early-data" {
				data = upgradeResponse + data
			}
			go io.WriteString(peer, data)
			b := make([]byte, 5)
			if _, err := io.ReadFull(got.conn, b); err != nil || string(b) != "after" {
				t.Fatalf("cancel reached a delivered connection: %v", err)
			}
		})
	}
}

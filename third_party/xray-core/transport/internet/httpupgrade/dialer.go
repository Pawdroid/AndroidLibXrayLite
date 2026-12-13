package httpupgrade

import (
	"bufio"
	"context"
	stdnet "net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type ConnRF struct {
	net.Conn
	Req   *http.Request
	First bool

	readMu     sync.Mutex
	reader     *bufio.Reader
	upgradeErr error
	closed     atomic.Bool
}

func (c *ConnRF) Close() error {
	// A blocked Read holds readMu. Close must be able to interrupt it.
	if c.closed.Swap(true) {
		return stdnet.ErrClosed
	}
	return c.Conn.Close()
}

func (c *ConnRF) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.closed.Load() {
		return 0, stdnet.ErrClosed
	}
	if c.upgradeErr != nil {
		return 0, c.upgradeErr
	}
	if c.First {
		c.First = false
		// Keep the reader: parsing the upgrade response can also prefetch
		// protocol bytes, including during the zero-length handshake probe.
		reader := bufio.NewReader(c.Conn)
		resp, err := http.ReadResponse(reader, c.Req) // nolint:bodyclose
		if err != nil {
			c.upgradeErr = err
			return 0, err
		}
		if resp.Status != "101 Switching Protocols" ||
			strings.ToLower(resp.Header.Get("Upgrade")) != "websocket" ||
			strings.ToLower(resp.Header.Get("Connection")) != "upgrade" {
			c.upgradeErr = errors.New("unrecognized reply")
			return 0, c.upgradeErr
		}
		c.reader = reader
	}
	if c.reader != nil {
		return c.reader.Read(b)
	}
	return c.Conn.Read(b)
}

func dialhttpUpgrade(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (result net.Conn, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	transportConfiguration := streamSettings.ProtocolSettings.(*Config)

	pconn, err := internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
	if err != nil {
		errors.LogErrorInner(ctx, err, "failed to dial to ", dest)
		return nil, err
	}

	if streamSettings.TcpmaskManager != nil {
		newConn, err := streamSettings.TcpmaskManager.WrapConnClient(pconn)
		if err != nil {
			pconn.Close()
			return nil, errors.New("mask err").Base(err)
		}
		pconn = newConn
	}

	// Request.Write and ReadResponse don't observe the dialing context. Own
	// the socket until the handshake completes, then detach cancellation
	// before returning a usable connection (including early-data mode).
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		pconn.Close()
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
			result, err = nil, ctx.Err()
			return
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			result, err = nil, ctxErr
		}
		if err != nil {
			pconn.Close()
		}
	}()

	var conn net.Conn
	var requestURL url.URL
	tConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tConfig != nil {
		tlsConfig := tConfig.GetTLSConfig(tls.WithDestination(dest), tls.WithNextProto("http/1.1"))
		if fingerprint := tls.GetFingerprint(tConfig.Fingerprint); fingerprint != nil {
			conn = tls.UClient(pconn, tlsConfig, fingerprint)
			if err := conn.(*tls.UConn).WebsocketHandshakeContext(ctx); err != nil {
				return nil, err
			}
		} else {
			conn = tls.Client(pconn, tlsConfig)
		}
		requestURL.Scheme = "https"
	} else {
		conn = pconn
		requestURL.Scheme = "http"
	}

	requestURL.Host = transportConfiguration.Host
	if requestURL.Host == "" && tConfig != nil {
		requestURL.Host = tConfig.ServerName
	}
	if requestURL.Host == "" {
		requestURL.Host = dest.Address.String()
	}
	requestURL.Path = transportConfiguration.GetNormalizedPath()
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &requestURL,
		Header: make(http.Header),
	}
	for key, value := range transportConfiguration.Header {
		AddHeader(req.Header, key, value)
	}
	utils.TryDefaultHeadersWith(req.Header, "ws")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")

	err = req.Write(conn)
	if err != nil {
		return nil, err
	}

	connRF := &ConnRF{
		Conn:  conn,
		Req:   req,
		First: true,
	}

	if transportConfiguration.Ed == 0 {
		_, err = connRF.Read([]byte{})
		if err != nil {
			return nil, err
		}
	}

	return connRF, nil
}

// http.Header.Add() will convert headers to MIME header format.
// Some people don't like this because they want to send "Web*S*ocket".
// So we add a simple function to replace that method.
func AddHeader(header http.Header, key, value string) {
	header[key] = append(header[key], value)
}

func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)

	conn, err := dialhttpUpgrade(ctx, dest, streamSettings)
	if err != nil {
		return nil, errors.New("failed to dial request to ", dest).Base(err)
	}
	return stat.Connection(conn), nil
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}

package libv2ray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	corenet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	core "github.com/xtls/xray-core/core"
	corestats "github.com/xtls/xray-core/features/stats"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
)

// QueryAllOutboundTrafficStats retrieves and resets all outbound traffic counters.
// Returns a single-line text in format: tag,direction,value;tag,direction,value;
// Returns an empty string if the stats manager is not initialized or no counters exist.
func (x *CoreController) QueryAllOutboundTrafficStats() string {
	// StopLoop clears statsManager; keep the manager alive until this snapshot is complete.
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()

	if x.statsManager == nil {
		return ""
	}

	var b strings.Builder

	x.statsManager.VisitCounters(func(name string, counter corestats.Counter) bool {
		parts := strings.Split(name, ">>>")
		if len(parts) != 4 || parts[0] != "outbound" || parts[2] != "traffic" {
			return true
		}

		tag := parts[1]
		direct := parts[3]
		value := counter.Set(0)
		if value <= 0 {
			return true
		}

		b.WriteString(tag)
		b.WriteByte(',')
		b.WriteString(direct)
		b.WriteByte(',')
		b.WriteString(strconv.FormatInt(value, 10))
		b.WriteByte(';')
		return true
	})
	return b.String()
}

// MeasureDelay measures network latency to a specified URL through the current core instance
// Uses a 12-second timeout context and returns the round-trip time in milliseconds
// An error is returned if the connection fails or returns an unexpected status
func (x *CoreController) MeasureDelay(url string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	// Snapshot the instance without holding up StopLoop for the network request.
	x.coreMutex.Lock()
	inst := x.coreInstance
	x.coreMutex.Unlock()

	return measureInstDelay(ctx, inst, url)
}

// MeasureOutboundDelay measures the outbound delay for a given configuration and URL
func MeasureOutboundDelay(ConfigureFileContent string, url string) (int64, error) {
	config, err := coreserial.LoadJSONConfig(strings.NewReader(ConfigureFileContent))
	if err != nil {
		return -1, fmt.Errorf("config load error: %w", err)
	}

	config.Inbound = nil
	var essentialApp []*serial.TypedMessage
	var dnsApp *serial.TypedMessage
	for _, app := range config.App {
		if app.Type == "xray.app.proxyman.OutboundConfig" ||
			app.Type == "xray.app.dispatcher.Config" ||
			app.Type == "xray.app.log.Config" {
			essentialApp = append(essentialApp, app)
		}
		if app.Type == "xray.app.dns.Config" {
			dnsApp = app
		}
	}
	config.App = essentialApp

	inst, release, err := newMeasurementInstance(config, dnsApp)
	if err != nil {
		return -1, fmt.Errorf("instance creation failed: %w", err)
	}
	// Close even when Start fails, so a partial start does not leak.
	defer release()

	if err := inst.Start(); err != nil {
		return -1, fmt.Errorf("startup failed: %w", err)
	}
	return measureInstDelay(context.Background(), inst, url)
}

// core.Dial returns a pipe before the outbound handshake completes. Closing
// only the pipe cannot wake an outbound still waiting for an upgrade reply.
type measurementConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *measurementConn) Close() error {
	c.cancel()
	return c.Conn.Close()
}

// measureInstDelay measures the delay for an instance to a given URL
func measureInstDelay(ctx context.Context, inst *core.Instance, url string) (int64, error) {
	if inst == nil {
		return -1, errors.New("core instance is nil")
	}

	if url == "" {
		url = "https://www.google.com/generate_204"
	}

	// net/http detaches the dial context from the request for connection
	// reuse. Limit cancellation to this transport and its own connections.
	measurement, finish := context.WithCancel(ctx)
	defer finish()
	tr := &http.Transport{
		TLSHandshakeTimeout: 6 * time.Second,
		DisableKeepAlives:   false,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			dest, err := corenet.ParseDestination(fmt.Sprintf("%s:%s", network, addr))
			if err != nil {
				return nil, err
			}
			connCtx, cancel := context.WithCancel(measurement)
			stop := context.AfterFunc(dialCtx, cancel)
			conn, err := core.Dial(connCtx, inst, dest)
			if err != nil {
				stop()
				cancel()
				return nil, err
			}
			return &measurementConn{Conn: conn, cancel: func() {
				stop()
				cancel()
			}}, nil
		},
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   12 * time.Second,
		// A captive portal must not count as a successful probe.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var minDuration int64 = -1
	success := false
	var lastErr error

	defer tr.CloseIdleConnections()

	const attempts = 2
	for i := 0; i < attempts; i++ {
		select {
		case <-ctx.Done():
			if !success {
				return -1, ctx.Err()
			}
			return minDuration, nil
		default:
		}

		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			lastErr = fmt.Errorf("failed to create HTTP request: %w", err)
			continue
		}

		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}

		resp.Body.Close()
		// Only accept a 204 or an explicitly empty 200, like the connected probe.
		if resp.StatusCode != http.StatusNoContent && !(resp.StatusCode == http.StatusOK && resp.ContentLength == 0) {
			lastErr = fmt.Errorf("invalid status: %s", resp.Status)
			continue
		}

		duration := time.Since(start).Milliseconds()
		if !success || duration < minDuration {
			minDuration = duration
		}

		success = true
	}
	if !success {
		return -1, lastErr
	}
	return minDuration, nil
}

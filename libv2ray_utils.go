package libv2ray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	applog "github.com/xtls/xray-core/app/log"
	corenet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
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
	inst, release, err := startMeasurement(ConfigureFileContent, false)
	if err != nil {
		return -1, err
	}
	defer release()
	return measureInstDelay(context.Background(), inst, url)
}

// startMeasurement uses the first outbound without the running VPN's split routing.
// The private DNS pins and socket protection are shared by delay and exit probes.
func startMeasurement(content string, exitProbe bool) (*core.Instance, func(), error) {
	config, err := coreserial.LoadJSONConfig(strings.NewReader(content))
	if err != nil {
		return nil, nil, fmt.Errorf("config load error: %w", err)
	}
	if exitProbe && !hasExitProxy(config) {
		return nil, nil, errors.New("missing proxy outbound")
	}

	config.Inbound = nil
	var essentialApp []*serial.TypedMessage
	var dnsApp *serial.TypedMessage
	for _, app := range config.App {
		if exitProbe && app.Type == "xray.app.log.Config" {
			// A lookup must not log the user's endpoints, even with verbose core logging.
			app = serial.ToTypedMessage(&applog.Config{})
		}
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
		return nil, nil, fmt.Errorf("instance creation failed: %w", err)
	}
	if err := inst.Start(); err != nil {
		release()
		return nil, nil, fmt.Errorf("startup failed: %w", err)
	}
	return inst, release, nil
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

func measurementClient(ctx context.Context, inst *core.Instance, timeout time.Duration, forcedTag string) (*http.Client, func()) {
	// net/http detaches the dial context from the request for connection
	// reuse. Limit cancellation to this transport and its own connections.
	measurement, finish := context.WithCancel(ctx)
	tr := &http.Transport{
		TLSHandshakeTimeout: 6 * time.Second,
		DisableKeepAlives:   false,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			dest, err := corenet.ParseDestination(fmt.Sprintf("%s:%s", network, addr))
			if err != nil {
				return nil, err
			}
			connCtx, cancel := context.WithCancel(measurement)
			if forcedTag != "" {
				// Dispatch consumes the forced tag. Each dial needs private content,
				// even if net/http races another dial or retries this connection.
				connCtx = session.ContextWithContent(connCtx, &session.Content{})
				connCtx = session.SetForcedOutboundTagToContext(connCtx, forcedTag)
			}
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
		Timeout:   timeout,
		// A captive portal must not count as a successful probe.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, func() {
		tr.CloseIdleConnections()
		finish()
	}
}

// measureInstDelay measures the delay for an instance to a given URL
func measureInstDelay(ctx context.Context, inst *core.Instance, url string) (int64, error) {
	if inst == nil {
		return -1, errors.New("core instance is nil")
	}

	if url == "" {
		url = "https://www.google.com/generate_204"
	}

	client, closeClient := measurementClient(ctx, inst, 12*time.Second, "")
	defer closeClient()

	var minDuration int64 = -1
	success := false
	var lastErr error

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

const (
	// Keep this in sync with Android's AppConfig.IP_API_URL. Do not let a profile
	// or a redirect choose the service trusted to report the observed exit.
	exitMetadataURL   = "https://speed.cloudflare.com/meta"
	exitTraceHost     = "www.cloudflare.com"
	exitTraceURL      = "https://" + exitTraceHost + "/cdn-cgi/trace"
	exitMetadataLimit = 16 << 10
	exitTraceLimit    = 4 << 10
	exitPrimaryBudget = 3 * time.Second
	exitProbeTimeout  = 10 * time.Second
	exitProxyTag      = "proxy"
)

// Validate the parsed protocol rather than a user-controlled "proxy" tag. No
// default or non-proxy outbound may yield the phone's location as a node's exit.
func hasExitProxy(config *core.Config) bool {
	if len(config.GetOutbound()) == 0 {
		return false
	}
	return isExitProxy(config.Outbound[0].GetProxySettings())
}

func isExitProxy(settings *serial.TypedMessage) bool {
	switch settings.GetType() {
	case "xray.proxy.vmess.outbound.Config", "xray.proxy.vless.outbound.Config",
		"xray.proxy.shadowsocks.ClientConfig", "xray.proxy.shadowsocks_2022.ClientConfig",
		"xray.proxy.trojan.ClientConfig", "xray.proxy.hysteria.ClientConfig",
		"xray.proxy.socks.ClientConfig", "xray.proxy.http.ClientConfig",
		"xray.proxy.wireguard.DeviceConfig":
		return true
	}
	return false
}

// Only ad-hoc per-node exit requests are children of this cancellation scope.
// Never share it with the running proxy or either latency measurement path.
var outboundExitMu sync.Mutex
var outboundExitRoot, cancelOutboundExitRoot = context.WithCancel(context.Background())

// CancelOutboundExits detaches all current batch probes before signalling them.
// Later probes can start immediately, without waiting for any old network I/O.
func CancelOutboundExits() {
	outboundExitMu.Lock()
	cancel := cancelOutboundExitRoot
	outboundExitRoot, cancelOutboundExitRoot = context.WithCancel(context.Background())
	outboundExitMu.Unlock()
	cancel()
}

// MeasureOutboundExit returns a bounded metadata object to Android for IP and
// country validation. Never forward config, dial or server errors across JNI.
func MeasureOutboundExit(configContent string) (string, error) {
	outboundExitMu.Lock()
	root := outboundExitRoot
	outboundExitMu.Unlock()
	ctx, cancel := context.WithTimeout(root, exitProbeTimeout)
	defer cancel()
	inst, release, err := startMeasurement(configContent, true)
	if err != nil {
		return "", errors.New("exit probe unavailable")
	}
	defer release()
	client, closeClient := measurementClient(ctx, inst, exitProbeTimeout, "")
	defer closeClient()
	value, err := readExitWithFallback(ctx, client)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return value, err
}

// MeasureCurrentExit uses the active proxy, independently of split routing.
// Hold the lifecycle mutex only for snapshots, never for the network request.
func (x *CoreController) MeasureCurrentExit() (string, error) {
	x.coreMutex.Lock()
	inst := x.coreInstance
	running := x.isRunning.Load()
	x.coreMutex.Unlock()
	if inst == nil || !running {
		return "", errors.New("no running core")
	}
	manager, _ := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if manager == nil {
		return "", errors.New("missing outbound manager")
	}
	proxy := manager.GetHandler(exitProxyTag)
	if proxy == nil || !isExitProxy(proxy.ProxySettings()) {
		return "", errors.New("missing active proxy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), exitProbeTimeout)
	defer cancel()
	client, closeClient := measurementClient(ctx, inst, exitProbeTimeout, exitProxyTag)
	defer closeClient()
	value, err := readExitWithFallback(ctx, client)
	if err != nil {
		return "", err
	}
	x.coreMutex.Lock()
	current := x.coreInstance == inst && x.isRunning.Load()
	x.coreMutex.Unlock()
	if !current {
		return "", errors.New("exit probe interrupted")
	}
	return value, nil
}

var errExitServiceUnavailable = errors.New("exit metadata unavailable")

// Both requests stay on the same scoped or forced proxy and share the caller's
// ten-second deadline. A slow primary gets three seconds, leaving about seven
// for the fallback. Neither redirects nor rate limiting trigger a new request.
func readExitWithFallback(ctx context.Context, client *http.Client) (string, error) {
	primary, cancel := context.WithTimeout(ctx, exitPrimaryBudget)
	value, err := readExitMetadata(primary, client)
	cancel()
	if !errors.Is(err, errExitServiceUnavailable) || ctx.Err() != nil {
		return value, err
	}
	body, err := fetchExitBody(ctx, client, exitTraceURL, "text/plain", exitTraceLimit)
	if err != nil {
		return "", err
	}
	return parseExitTrace(body)
}

func fetchExitBody(ctx context.Context, client *http.Client, endpoint, accept string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("invalid exit probe")
	}
	req.Header.Set("Accept", accept)
	// RoundTrip returns even malformed redirects as responses. Client.Do parses
	// Location first and could mistake a bad redirect for a transport failure.
	// Never substitute http.DefaultTransport if the scoped transport is missing.
	if ctx.Err() != nil || client.Transport == nil {
		return nil, errors.New("exit transport unavailable")
	}
	resp, err := client.Transport.RoundTrip(req)
	if err != nil {
		return nil, errExitServiceUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound ||
		(resp.StatusCode >= 500 && resp.StatusCode <= 599) {
		return nil, errExitServiceUnavailable
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit {
		return nil, errors.New("rejected exit metadata response")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, errExitServiceUnavailable
	}
	if int64(len(body)) > limit {
		return nil, errors.New("invalid exit metadata size")
	}
	return body, nil
}

func readExitMetadata(ctx context.Context, client *http.Client) (string, error) {
	body, err := fetchExitBody(ctx, client, exitMetadataURL, "application/json", exitMetadataLimit)
	if err != nil {
		return "", err
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' || !json.Valid(body) {
		return "", errors.New("invalid exit metadata")
	}
	return string(body), nil
}

func parseExitTrace(body []byte) (string, error) {
	invalid := errors.New("invalid exit trace")
	if len(body) == 0 || len(body) > exitTraceLimit {
		return "", invalid
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSuffix(string(body), "\n"), "\n") {
		line = strings.TrimSuffix(line, "\r")
		key, value, ok := strings.Cut(line, "=")
		if !ok || len(line) > 512 || len(key) == 0 || len(key) > 32 {
			return "", invalid
		}
		for _, c := range key {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return "", invalid
			}
		}
		for _, c := range value {
			if c < 0x20 || c > 0x7e {
				return "", invalid
			}
		}
		if _, duplicate := fields[key]; duplicate {
			return "", invalid
		}
		fields[key] = value
	}
	if fields["h"] != exitTraceHost {
		return "", invalid
	}
	if scheme, given := fields["visit_scheme"]; given && scheme != "https" {
		return "", invalid
	}
	ip := publicExitAddr(fields["ip"])
	if !ip.IsValid() {
		return "", invalid
	}
	// A valid IP with no reliable location can still use the on-device database.
	result := map[string]string{"clientIp": ip.String()}
	if loc := fields["loc"]; validExitCountry(loc) {
		result["country"] = loc
	}
	data, err := json.Marshal(result)
	return string(data), err
}

package burst

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/features/routing"
)

// HealthPingSettings holds settings for health Checker
type HealthPingSettings struct {
	Destination   string        `json:"destination"`
	Connectivity  string        `json:"connectivity"`
	Interval      time.Duration `json:"interval"`
	SamplingCount int           `json:"sampling"`
	Timeout       time.Duration `json:"timeout"`
	HttpMethod    string        `json:"httpMethod"`
}

// HealthPing is the health checker for balancers
type HealthPing struct {
	ctx           context.Context
	cancelCtx     context.CancelFunc
	schedulerLock sync.Mutex
	dispatcher    routing.Dispatcher
	access        sync.Mutex
	ticker        *time.Ticker

	Settings *HealthPingSettings
	Results  map[string]*HealthPingRTTS
}

// NewHealthPing creates a new HealthPing with settings
func NewHealthPing(ctx context.Context, dispatcher routing.Dispatcher, config *HealthPingConfig) *HealthPing {
	settings := &HealthPingSettings{}
	if config != nil {

		var httpMethod string
		if config.HttpMethod == "" {
			httpMethod = "HEAD"
		} else {
			httpMethod = strings.TrimSpace(config.HttpMethod)
		}

		settings = &HealthPingSettings{
			Connectivity:  strings.TrimSpace(config.Connectivity),
			Destination:   strings.TrimSpace(config.Destination),
			Interval:      time.Duration(config.Interval),
			SamplingCount: int(config.SamplingCount),
			Timeout:       time.Duration(config.Timeout),
			HttpMethod:    httpMethod,
		}
	}
	if settings.Destination == "" {
		// Destination URL, need 204 for success return default to chromium
		// https://github.com/chromium/chromium/blob/main/components/safety_check/url_constants.cc#L10
		// https://chromium.googlesource.com/chromium/src/+/refs/heads/main/components/safety_check/url_constants.cc#10
		settings.Destination = "https://connectivitycheck.gstatic.com/generate_204"
	}
	if settings.Interval == 0 {
		settings.Interval = 1 * time.Minute
	} else if settings.Interval < 10*time.Second {
		errors.LogWarning(ctx, "health check interval is too small, 10s is applied")
		settings.Interval = 10 * time.Second
	}
	if settings.SamplingCount <= 0 {
		settings.SamplingCount = 10
	}
	if settings.Timeout <= 0 {
		// results are saved after all health pings finish,
		// a larger timeout could possibly makes checks run longer
		settings.Timeout = 5 * time.Second
	}
	ctx, cancel := context.WithCancel(ctx)
	return &HealthPing{
		ctx:        ctx,
		cancelCtx:  cancel,
		dispatcher: dispatcher,
		Settings:   settings,
		Results:    nil,
	}
}

// StartScheduler implements the HealthChecker
func (h *HealthPing) StartScheduler(selector func() ([]string, error)) {
	h.schedulerLock.Lock()
	defer h.schedulerLock.Unlock()
	if h.ticker != nil || h.ctx.Err() != nil {
		return
	}
	interval := h.Settings.Interval * time.Duration(h.Settings.SamplingCount)
	start := time.Now()
	ticker := time.NewTicker(interval)
	h.ticker = ticker

	// init run to get a fast check result
	go func() {
		if h.ctx.Err() != nil {
			return
		}
		tags, err := selector()
		if err != nil {
			errors.LogWarning(h.ctx, "error select outbounds for initial health check: ", err)
			return
		}
		h.Check(tags)
	}()

	go func() {
		defer ticker.Stop()
		// Select has no cancellation API. Allow one stuck selector without
		// letting subsequent ticks create an unbounded number of goroutines.
		slots := make(chan struct{}, 2)
		for h.ctx.Err() == nil {
			end := start.Add(interval)
			round, cancel := context.WithDeadline(h.ctx, end)
			if tags, ok := h.selectRound(round, selector, slots); ok && time.Now().Before(end) {
				window := h.Settings.probeWindow(time.Until(end))
				if window == 0 {
					// This round cannot fit the full timeout. Keep the parent
					// stop signal, but don't truncate these probes on a tick.
					round = h.ctx
				}
				h.doCheck(round, tags, window, h.Settings.SamplingCount)
				h.cleanup(round, tags)
			}
			cancel()
			// If a custom timeout exceeds the period, let the current probes
			// finish instead of always cancelling them just before timeout.
			// Only this goroutine starts rounds, so missed ticks cannot overlap.
			select {
			case start = <-ticker.C:
				if elapsed := time.Since(start); elapsed >= interval {
					start = start.Add(elapsed - elapsed%interval)
				}
			case <-h.ctx.Done():
				return
			}
		}
	}()
}

func (h *HealthPing) selectRound(ctx context.Context, selector func() ([]string, error), slots chan struct{}) ([]string, bool) {
	select {
	case slots <- struct{}{}:
	default:
		return nil, false
	}
	selected := make(chan []string, 1)
	go func() {
		defer func() { <-slots }()
		if ctx.Err() != nil {
			return
		}
		tags, err := selector()
		if err != nil {
			if ctx.Err() == nil {
				errors.LogWarning(h.ctx, "error select outbounds for scheduled health check: ", err)
			}
			close(selected)
			return
		}
		selected <- tags
	}()
	select {
	case tags, ok := <-selected:
		return tags, ok && ctx.Err() == nil
	case <-ctx.Done():
		return nil, false
	}
}

// Leave room for the outbound, optional direct recheck and result delivery.
// Subtract separately so a very large custom timeout cannot overflow.
func (s *HealthPingSettings) probeWindow(remaining time.Duration) time.Duration {
	const settle = 250 * time.Millisecond
	if remaining <= settle {
		return 0
	}
	remaining -= settle
	if remaining <= s.Timeout {
		return 0
	}
	remaining -= s.Timeout
	if s.Connectivity != "" {
		return max(0, remaining-s.Timeout)
	}
	return remaining
}

// StopScheduler also cancels manual checks that began before the scheduler.
func (h *HealthPing) StopScheduler() {
	h.schedulerLock.Lock()
	defer h.schedulerLock.Unlock()
	if h.ticker != nil {
		h.ticker.Stop()
		h.ticker = nil
	}
	if h.cancelCtx != nil {
		h.cancelCtx()
	}
}

// Check implements the HealthChecker
func (h *HealthPing) Check(tags []string) error {
	if len(tags) == 0 || h.ctx.Err() != nil {
		return nil
	}
	errors.LogInfo(h.ctx, "perform one-time health check for tags ", tags)
	h.doCheck(h.ctx, tags, 0, 1)
	return nil
}

type rtt struct {
	handler string
	value   time.Duration
}

// doCheck performs the 'rounds' amount checks in given 'duration'. You should make
// sure all tags are valid for current balancer
// cancel ctx will stop all pending checks
func (h *HealthPing) doCheck(ctx context.Context, tags []string, duration time.Duration, rounds int) {
	count := len(tags) * rounds
	if count == 0 || ctx.Err() != nil {
		return
	}
	ch := make(chan *rtt, count)
	timers := make([]*time.Timer, 0, count)
	defer func() {
		for _, timer := range timers {
			timer.Stop()
		}
	}()
	latestStart := time.Now().Add(duration)
	for _, handler := range tags {
		for i := 0; i < rounds; i++ {
			if ctx.Err() != nil {
				return
			}
			delay := time.Duration(0)
			if window := time.Until(latestStart); window > 0 {
				delay = time.Duration(dice.RollInt63n(int64(window)))
			}
			timers = append(timers, time.AfterFunc(delay, func() {
				if ctx.Err() != nil {
					return
				}
				// Each timer needs its own deadline, measured from the actual
				// probe, and shared by the HTTP request and the Xray dialer.
				probeCtx, cancel := context.WithTimeout(ctx, h.Settings.Timeout)
				client := newPingClient(probeCtx, h.dispatcher, h.Settings.Destination, h.Settings.Timeout, handler)
				delay, err := client.MeasureDelay(h.Settings.HttpMethod)
				cancel()
				if ctx.Err() != nil {
					return
				}
				if err == nil {
					ch <- &rtt{
						handler: handler,
						// A successful probe can finish within one clock tick.
						// Zero is reserved for the network-down sentinel below.
						value: max(delay, time.Nanosecond),
					}
					return
				}
				if !h.checkConnectivity(ctx) {
					if ctx.Err() != nil {
						return
					}
					errors.LogWarning(h.ctx, "network is down")
					ch <- &rtt{
						handler: handler,
						value:   0,
					}
					return
				}
				if ctx.Err() != nil {
					return
				}
				errors.LogWarning(h.ctx, fmt.Sprintf(
					"error ping %s with %s: %s",
					h.Settings.Destination,
					handler,
					err,
				))
				ch <- &rtt{
					handler: handler,
					value:   rttFailed,
				}
			}))
		}
	}
	for i := 0; i < count; i++ {
		select {
		case rtt := <-ch:
			if rtt.value > 0 {
				// should not put results when network is down
				h.putResult(ctx, rtt.handler, rtt.value)
			}
		case <-ctx.Done():
			return
		}
	}
}

// PutResult put a ping rtt to results
func (h *HealthPing) PutResult(tag string, rtt time.Duration) {
	h.putResult(h.ctx, tag, rtt)
}

func (h *HealthPing) putResult(ctx context.Context, tag string, rtt time.Duration) {
	h.access.Lock()
	defer h.access.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return
	}
	if h.Results == nil {
		h.Results = make(map[string]*HealthPingRTTS)
	}
	r, ok := h.Results[tag]
	if !ok {
		// validity is 2 times to sampling period, since the check are
		// distributed in the time line randomly, in extreme cases,
		// Previous checks are distributed on the left, and later ones
		// on the right
		validity := h.Settings.Interval * time.Duration(h.Settings.SamplingCount) * 2
		r = NewHealthPingResult(h.Settings.SamplingCount, validity)
		h.Results[tag] = r
	}
	r.Put(rtt)
}

// Cleanup removes results of removed handlers,
// tags should be all valid tags of the Balancer now
func (h *HealthPing) Cleanup(tags []string) {
	h.cleanup(h.ctx, tags)
}

func (h *HealthPing) cleanup(ctx context.Context, tags []string) {
	h.access.Lock()
	defer h.access.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return
	}
	for tag := range h.Results {
		found := false
		for _, v := range tags {
			if tag == v {
				found = true
				break
			}
		}
		if !found {
			delete(h.Results, tag)
		}
	}
}

// checkConnectivity checks the network connectivity, it returns
// true if network is good or "connectivity check url" not set
func (h *HealthPing) checkConnectivity(ctx context.Context) bool {
	if h.Settings.Connectivity == "" {
		return true
	}
	tester := newDirectPingClient(
		h.Settings.Connectivity,
		h.Settings.Timeout,
	)
	tester.ctx = ctx
	if _, err := tester.MeasureDelay(h.Settings.HttpMethod); err != nil {
		return false
	}
	return true
}

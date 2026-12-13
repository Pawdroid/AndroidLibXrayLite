package burst

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

func TestLeastLoadSampleExpiryAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		samples := NewHealthPingResult(2, 2*time.Second)
		other := NewHealthPingResult(2, time.Hour)
		other.Put(20 * time.Millisecond)
		hp := NewHealthPing(t.Context(), nil, nil)
		hp.Results = map[string]*HealthPingRTTS{"fast": samples, "other": other}
		o := &Observer{hp: hp}
		instance := new(core.Instance)
		if err := instance.AddFeature(o); err != nil {
			t.Fatal(err)
		}
		defer instance.Close()
		strategy := router.NewLeastLoadStrategy(&router.StrategyLeastLoadConfig{})
		strategy.InjectContext(context.WithValue(t.Context(), core.XrayKey(1), instance))

		check := func(all, failed int, average time.Duration) {
			t.Helper()
			stats := samples.GetWithCache()
			if stats.All != all || stats.Fail != failed || stats.Average != average {
				t.Fatalf("unexpected cached statistics: %+v", stats)
			}
			want := "other"
			if all > failed {
				want = "fast"
			}
			if got := strategy.PickOutbound([]string{"fast", "other"}); got != want {
				t.Fatalf("selected %q, want %q for %+v", got, want, stats)
			}
		}
		check(0, 0, 0)
		samples.Put(250 * time.Microsecond) // Real success, reported as 0 ms.
		check(1, 0, 250*time.Microsecond)
		time.Sleep(time.Second)
		samples.Put(rttFailed)
		check(2, 1, 250*time.Microsecond)
		time.Sleep(time.Second)
		check(2, 1, 250*time.Microsecond) // Exact validity boundary is inclusive.
		time.Sleep(time.Nanosecond)
		check(1, 1, 0)
		time.Sleep(time.Second)
		check(0, 0, 0)
		samples.Put(100 * time.Microsecond)
		check(1, 0, 100*time.Microsecond)
		samples.Put(rttFailed) // Same clock tick as the cached result.
		check(2, 1, 100*time.Microsecond)
		samples.Put(0) // Even an exact zero duration is distinct from an empty window.
		check(2, 1, 0)
	})
}

func TestBurstExpirySnapshotNeverPromotesFailedSample(t *testing.T) {
	// Either side of expiry is valid. Mixing the two sides would make a failed
	// probe (All=1, Fail=1) look alive (All=1, Fail=0) with a perfect delay.
	samples := NewHealthPingResult(1, time.Second)
	samples.Put(rttFailed)
	o := &Observer{hp: &HealthPing{Results: map[string]*HealthPingRTTS{"a": samples, "b": samples}}}
	for offset := time.Duration(0); offset < 4*time.Microsecond; offset += 5 * time.Nanosecond {
		samples.rtts[0].time = time.Now().Add(offset - samples.validity)
		result := o.createResult()
		for _, s := range result {
			if s.Alive || s.HealthPing.All != s.HealthPing.Fail || s.HealthPing.All != result[0].HealthPing.All {
				t.Fatalf("inconsistent expiry snapshot: %v", result)
			}
		}
	}
}

type emptyBurstSelector struct{ outbound.Manager }

func (emptyBurstSelector) Select([]string) []string { return nil }

func TestBurstObserverCloseWithoutSchedulerAndDuringStart(t *testing.T) {
	hp := NewHealthPing(t.Context(), nil, nil)
	o := &Observer{hp: hp}
	if err := o.Close(); err != nil || hp.ctx.Err() != context.Canceled {
		t.Fatalf("manual checks must be cancelled even before Start: %v, %v", err, hp.ctx.Err())
	}

	hp = NewHealthPing(t.Context(), nil, nil)
	o = &Observer{hp: hp, ohm: emptyBurstSelector{}, config: &Config{SubjectSelector: []string{"test-"}}}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _ = o.Start() })
		wg.Go(func() { _ = o.Close() })
	}
	wg.Wait()
	if err := o.Start(); err != nil || hp.ctx.Err() != context.Canceled || hp.ticker != nil {
		t.Fatalf("closed observer was restarted: %v, %v", err, hp.ctx.Err())
	}
}

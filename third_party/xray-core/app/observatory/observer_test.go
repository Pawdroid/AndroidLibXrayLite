package observatory

import (
	"context"
	"testing"
)

func TestObserverUpdateStatusPrunesStaleOutbounds(t *testing.T) {
	observer := &Observer{
		status: []*OutboundStatus{
			{
				OutboundTag:     "keep",
				Alive:           true,
				Delay:           42,
				LastErrorReason: "",
				LastSeenTime:    111,
				LastTryTime:     222,
			},
			{
				OutboundTag:     "drop",
				Alive:           false,
				Delay:           99999999,
				LastErrorReason: "probe failed",
				LastSeenTime:    333,
				LastTryTime:     444,
			},
		},
	}

	observer.clearRemovedOutbounds([]string{"keep"})

	if len(observer.status) != 1 {
		t.Fatalf("expected 1 status after pruning, got %d", len(observer.status))
	}

	got := observer.status[0]
	if got.OutboundTag != "keep" {
		t.Fatalf("expected remaining status for keep, got %q", got.OutboundTag)
	}
	if !got.Alive {
		t.Fatal("expected remaining status to preserve Alive field")
	}
	if got.Delay != 42 {
		t.Fatalf("expected remaining status to preserve Delay, got %d", got.Delay)
	}
	if got.LastSeenTime != 111 {
		t.Fatalf("expected remaining status to preserve LastSeenTime, got %d", got.LastSeenTime)
	}
	if got.LastTryTime != 222 {
		t.Fatalf("expected remaining status to preserve LastTryTime, got %d", got.LastTryTime)
	}
}

func TestObserverUpdateStatusClearsWhenNoOutboundsRemain(t *testing.T) {
	observer := &Observer{
		status: []*OutboundStatus{
			{OutboundTag: "drop-1"},
			{OutboundTag: "drop-2"},
		},
	}

	observer.clearRemovedOutbounds(nil)

	if len(observer.status) != 0 {
		t.Fatalf("expected all statuses to be removed, got %d", len(observer.status))
	}
}

func TestDeliveredObservationSurvivesLaterFailureAndRecovery(t *testing.T) {
	obs := &Observer{}
	read := func() *OutboundStatus {
		result, err := obs.GetObservation(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return result.(*ObservationResult).Status[0]
	}
	obs.updateStatusForResult("tag", &ProbeResult{Alive: true, Delay: 60})
	ok := read()
	obs.updateStatusForResult("tag", &ProbeResult{LastErrorReason: "503"})
	failed := read()
	obs.updateStatusForResult("tag", &ProbeResult{Alive: true, Delay: 42})
	recovered := read()
	if !ok.Alive || ok.Delay != 60 || failed.Alive || failed.LastErrorReason != "503" || !recovered.Alive || recovered.Delay != 42 {
		t.Fatal("a subsequent measurement modified a previously delivered status")
	}
}

func TestInvalidProbeURLIsAnUnavailableRoute(t *testing.T) {
	o := &Observer{ctx: context.Background(), config: &Config{ProbeUrl: "http://[invalid"}}
	if got := o.probe("invalid"); got.Alive || got.LastErrorReason == "" {
		t.Fatal("malformed probe must not be counted as a working route")
	}
}

func TestConcurrentProbeStatusDelivery(t *testing.T) {
	ctx := context.Background()
	o := &Observer{}
	o.updateStatusForResult("proxy", &ProbeResult{Alive: true, Delay: 42})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 500; i++ {
			o.updateStatusForResult("proxy", &ProbeResult{LastErrorReason: "unavailable"})
			o.updateStatusForResult("proxy", &ProbeResult{Alive: true, Delay: 42})
		}
	}()
	for i := 0; i < 500; i++ {
		msg, err := o.GetObservation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		status := msg.(*ObservationResult).Status[0]
		if status.Alive && (status.Delay != 42 || status.LastErrorReason != "") ||
			!status.Alive && status.LastErrorReason != "unavailable" {
			t.Error("router received a partially updated status")
			break
		}
	}
	<-done
}

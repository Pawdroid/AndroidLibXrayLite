package libv2ray

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// The real app can stop while a synchronous JNI delay measurement is still running.
// Invalid URLs never open sockets; -race checks the instance snapshot during restarts.
func TestMeasureDelayConcurrentWithCoreRestart(t *testing.T) {
	isolateDialerControllers(t)
	controller := NewCoreController(stubCallbackHandler{})
	const config = `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`
	if err := controller.StartLoop(config, 0); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-done:
					return
				default:
					_, _ = controller.MeasureDelay("%")
				}
			}
		}()
	}
	defer func() {
		close(done)
		readers.Wait()
		controller.StopLoop()
	}()
	for i := 0; i < 100; i++ {
		if err := controller.StopLoop(); err != nil {
			t.Fatal(err)
		}
		if err := controller.StartLoop(config, 0); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBlockedMeasureDelayDoesNotBlockCoreStop(t *testing.T) {
	isolateDialerControllers(t)
	controller := startTestCore(t, `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	measurementDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	// Release handlers before server.Close, including when a timeout fails the test.
	defer func() {
		close(release)
		select {
		case <-measurementDone:
		case <-time.After(5 * time.Second):
			t.Error("measurement did not finish after releasing the local response")
		}
	}()
	go func() {
		defer close(measurementDone)
		_, _ = controller.MeasureDelay(server.URL)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("measurement did not reach the local server")
	}
	select {
	case <-measurementDone:
		t.Fatal("measurement returned before the local server released its response")
	default:
	}

	stopped := make(chan error, 1)
	go func() { stopped <- controller.StopLoop() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("stop core: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("core stop waited for the blocked delay measurement")
	}
}

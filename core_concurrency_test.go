package libv2ray

import (
	"io"

	corefilesystem "github.com/xtls/xray-core/common/platform/filesystem"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// Uses a real existing local asset, never Android's fallback asset service or any network.
func TestInitCoreEnvConcurrentAssetRead(t *testing.T) {
	t.Setenv(coreAsset, "")
	t.Setenv(coreCert, "")
	dir := t.TempDir()
	file := filepath.Join(dir, "probe.dat")
	if err := os.WriteFile(file, []byte("native-env-probe"), 0600); err != nil {
		t.Fatal(err)
	}
	InitCoreEnv(dir, "")
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(writer bool) {
			defer wg.Done()
			<-gate
			for i := 0; i < 100; i++ {
				if writer {
					InitCoreEnv(dir, "")
				} else {
					f, err := corefilesystem.NewFileReader(file)
					if err != nil {
						t.Error(err)
						return
					}
					data, err := io.ReadAll(f)
					f.Close()
					if err != nil || string(data) != "native-env-probe" {
						t.Errorf("asset read failed: %q %v", data, err)
						return
					}
				}
				runtime.Gosched()
			}
		}(worker < 2)
	}
	close(gate)
	wg.Wait()
}

// Exercise real core allocation/close and per-measurement protobuf/config construction.
// An invalid URL prevents all DNS/network I/O after native instance setup.
func TestCoreStartMeasureConcurrentLifecycle(t *testing.T) {
	InitCoreEnv(t.TempDir(), "")
	core := NewCoreController(stubCallbackHandler{})
	const config = `{"log":{"loglevel":"none"},"stats":{},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-gate
			for i := 0; i < 100; i++ {
				if id == 0 {
					if err := core.StartLoop(config, 0); err != nil {
						t.Error(err)
						return
					}
					if err := core.StopLoop(); err != nil {
						t.Error(err)
						return
					}
				} else if id == 1 {
					core.QueryAllOutboundTrafficStats()
				} else {
					if _, err := MeasureOutboundDelay(config, "%"); err == nil {
						t.Error("invalid URL succeeded")
						return
					}
				}
				runtime.Gosched()
			}
		}(worker)
	}
	close(gate)
	wg.Wait()
	core.StopLoop()
}

// Exercises the public getter concurrently with the lifecycle that publishes it.
func TestIsRunningGetterConcurrentStartStop(t *testing.T) {
	InitCoreEnv(t.TempDir(), "")
	core := NewCoreController(stubCallbackHandler{})
	const config = `{"log":{"loglevel":"none"},"stats":{},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`
	var wg sync.WaitGroup
	gate := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-gate
		for i := 0; i < 100; i++ {
			if err := core.StartLoop(config, 0); err != nil {
				t.Error(err)
			}
			core.StopLoop()
			runtime.Gosched()
		}
	}()
	go func() {
		defer wg.Done()
		<-gate
		for i := 0; i < 100000; i++ {
			_ = core.GetIsRunning()
			runtime.Gosched()
		}
	}()
	close(gate)
	wg.Wait()
	core.StopLoop()
}

func TestInitCoreEnvKeepsEmptyArgumentSemantics(t *testing.T) {
	t.Setenv(coreAsset, "before-asset")
	t.Setenv(coreCert, "before-cert")
	t.Setenv(xudpBaseKey, "before-key")
	InitCoreEnv("", "")
	if os.Getenv(coreAsset) != "before-asset" || os.Getenv(coreCert) != "before-cert" || os.Getenv(xudpBaseKey) != "before-key" {
		t.Fatal("empty initialization replaced existing environment")
	}
	InitCoreEnv("after-path", "after-key")
	if os.Getenv(coreAsset) != "after-path" || os.Getenv(coreCert) != "after-path" || os.Getenv(xudpBaseKey) != "after-key" {
		t.Fatal("nonempty initialization did not replace environment")
	}
}

func TestIsRunningGetterDoesNotWaitForLifecycleLock(t *testing.T) {
	core := NewCoreController(stubCallbackHandler{})
	core.coreMutex.Lock()
	defer core.coreMutex.Unlock()
	done := make(chan bool, 1)
	go func() { core.SetIsRunning(true); done <- core.GetIsRunning() }()
	select {
	case running := <-done:
		if !running {
			t.Fatal("setter state lost")
		}
	case <-time.After(time.Second):
		t.Fatal("status query waited for lifecycle lock")
	}
}

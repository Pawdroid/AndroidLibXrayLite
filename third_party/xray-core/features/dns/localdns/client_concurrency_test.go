package localdns

import (
	"runtime"
	"sync"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport/internet"
)

func TestLookupIPConcurrentControllerRegistration(t *testing.T) {
	internet.ControllersLock.Lock()
	previous := internet.Controllers
	internet.Controllers = nil
	internet.ControllersLock.Unlock()
	defer func() {
		internet.ControllersLock.Lock()
		internet.Controllers = previous
		internet.ControllersLock.Unlock()
	}()
	client := New()
	var wg sync.WaitGroup
	gate := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-gate
		for range 500 {
			if err := internet.RegisterDialerController(func(string, string, syscall.RawConn) error { return nil }); err != nil {
				t.Error(err)
			}
			runtime.Gosched()
		}
	}()
	go func() {
		defer wg.Done()
		<-gate
		for range 500 {
			// An IP literal exercises resolver selection without issuing any DNS query.
			ips, _, err := client.LookupIP("127.0.0.1", dns.IPOption{IPv4Enable: true, IPv6Enable: true})
			if err != nil || len(ips) != 1 || !ips[0].IsLoopback() {
				t.Errorf("literal lookup failed: %v %v", ips, err)
				return
			}
			runtime.Gosched()
		}
	}()
	close(gate)
	wg.Wait()
}

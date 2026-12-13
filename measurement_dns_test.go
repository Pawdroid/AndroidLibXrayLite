package libv2ray

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"
)

// Keep multiple real measurement instances alive while dialing through each one.
// Using the same domain but different loopback addresses catches global pin lookup
// even when all callers start and finish in a deterministic order.
func openDNSMeasurement(t *testing.T, ip string, outbound string) *core.Instance {
	t.Helper()
	cfg, err := coreserial.LoadJSONConfig(strings.NewReader(fmt.Sprintf(`{
		"log":{"loglevel":"none"}, "dns":{"hosts":{"overlap.invalid":"%s"}},
		"outbounds":[%s]
	}`, ip, outbound)))
	if err != nil {
		t.Fatal(err)
	}
	var pins *serial.TypedMessage
	apps := cfg.App[:0]
	for _, app := range cfg.App {
		if app.Type == "xray.app.dns.Config" {
			pins = app
		} else {
			apps = append(apps, app)
		}
	}
	cfg.App = apps
	inst, release, err := newMeasurementInstance(cfg, pins)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	return inst
}

func TestMeasurementPinsArePrivateToTheirCore(t *testing.T) {
	isolateDialerControllers(t)
	const outbound = `{"protocol":"freedom","streamSettings":{"sockopt":{"domainStrategy":"UseIP"}}}`
	v4 := noContentServer(t)
	v6Listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	v6 := &httptest.Server{Listener: v6Listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}}
	v6.Start()
	t.Cleanup(v6.Close)
	url := func(server *httptest.Server) string {
		return fmt.Sprintf("http://overlap.invalid:%d/", server.Listener.Addr().(*net.TCPAddr).Port)
	}
	owner := startTestCore(t, `{"log":{"loglevel":"none"},"dns":{"hosts":{"overlap.invalid":"127.0.0.1"}},"outbounds":[`+outbound+`]}`)
	check := func(t *testing.T, name string, inst *core.Instance, server *httptest.Server) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := measureInstDelay(ctx, inst, url(server)); err != nil {
			t.Errorf("%s did not reach its own address: %v", name, err)
		}
	}
	check(t, "VPN before measurement", owner.coreInstance, v4)
	t.Run("overlap", func(t *testing.T) {
		first := openDNSMeasurement(t, "::1", outbound)
		ips, err := internet.LookupForIP("overlap.invalid", internet.DomainStrategy_USE_IP, nil)
		if err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(127, 0, 0, 1)) {
			t.Errorf("an unscoped lookup picked up measurement DNS: %v, %v", ips, err)
		}
		check(t, "VPN during measurement", owner.coreInstance, v4)
		check(t, "first", first, v6)
		t.Run("second", func(t *testing.T) {
			second := openDNSMeasurement(t, "127.0.0.1", outbound)
			check(t, "second", second, v4)
			check(t, "first during second", first, v6)
			check(t, "VPN during both", owner.coreInstance, v4)
		})
		check(t, "first after second", first, v6)
	})
	check(t, "VPN after measurement", owner.coreInstance, v4)
	for _, settings := range []string{
		`"targetStrategy":"ForceIP"`,
		`"settings":{"domainStrategy":"ForceIP"}`,
	} {
		inst := openDNSMeasurement(t, "::1", `{"protocol":"freedom",`+settings+`}`)
		check(t, settings, inst, v6)
	}
}

func TestMeasurementPinsRespectFamilyAndRelease(t *testing.T) {
	const domain = "overlap.invalid"
	const owner = `{"log":{"loglevel":"none"},"dns":{"hosts":{"overlap.invalid":"127.0.0.1"}},"outbounds":[{"protocol":"freedom"}]}`
	startTestCore(t, owner)
	var pins internet.DialerPins
	t.Run("active", func(t *testing.T) {
		inst := openDNSMeasurement(t, "127.0.0.2", `{"protocol":"freedom"}`)
		measurementScopes.Range(func(key, value any) bool {
			if value.(*measurementScope).obm == inst.GetFeature(outbound.ManagerType()) {
				pins = measurementPins(key.(string))
				return false
			}
			return true
		})
		if pins == nil {
			t.Fatal("live measurement scope missing")
		}
		if ips := pins(domain, dns.IPOption{IPv6Enable: true}); len(ips) != 0 {
			t.Errorf("IPv4 address used for IPv6-only query: %v", ips)
		}
		if ips := pins("other.invalid", dns.IPOption{IPv4Enable: true}); len(ips) != 0 {
			t.Errorf("pin leaked to another domain: %v", ips)
		}
		ips := pins("OVERLAP.INVALID.", dns.IPOption{IPv4Enable: true})
		if len(ips) != 1 || !ips[0].Equal(net.IPv4(127, 0, 0, 2)) {
			t.Errorf("own pin missing: %v", ips)
		}
	})
	if pins == nil {
		t.FailNow()
	}
	openDNSMeasurement(t, "127.0.0.3", `{"protocol":"freedom"}`)
	ips, err := pins.LookupForIP(domain, internet.DomainStrategy_USE_IP, nil)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("stale callback did not fall back to the base resolver: %v, %v", ips, err)
	}
}

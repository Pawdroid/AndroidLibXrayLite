package libv2ray

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

func exitData(t *testing.T, entries ...*geodata.GeoIP) []byte {
	t.Helper()
	raw, err := proto.Marshal(&geodata.GeoIPList{Entry: entries})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func exitNetwork(code, cidr string) *geodata.GeoIP {
	p := netip.MustParsePrefix(cidr)
	return &geodata.GeoIP{Code: code, Cidr: []*geodata.CIDR{{Ip: p.Addr().AsSlice(), Prefix: uint32(p.Bits())}}}
}

func TestExitGeoCountryLookup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(coreAsset, dir)
	if LookupExitCountry("8.8.8.8") != "" {
		t.Fatal("Missing asset reported a country")
	}
	file := filepath.Join(dir, "geoip.dat")
	reverse := exitNetwork("BR", "8.8.8.0/24")
	reverse.ReverseMatch = true
	hk := exitNetwork("HK", "8.8.8.0/24")
	data := exitData(t, reverse, exitNetwork("GOOGLE", "8.8.8.0/24"), exitNetwork("hk", "8.8.8.0/24"),
		exitNetwork("ZZ", "8.8.8.0/24"), hk, hk, exitNetwork("JP", "2001:4860::/32"))
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	probes := map[string]string{"8.8.8.0": "HK", "8.8.8.255": "HK", "8.8.9.0": "", "::ffff:8.8.8.8": "HK",
		"2001:4860::1": "JP", "2001:4860:ffff::1": "JP", "2001:4861::1": "", "2001:4860::1%en1": ""}
	var group sync.WaitGroup
	for ip, want := range probes {
		for range 4 {
			group.Go(func() {
				if got := LookupExitCountry(ip); got != want {
					t.Errorf("address %s: got %q, want %q", ip, got, want)
				}
			})
		}
	}
	group.Wait()
	if err := os.WriteFile(file, exitData(t, exitNetwork("BR", "8.8.8.0/24")), 0600); err != nil {
		t.Fatal(err)
	}
	if LookupExitCountry("8.8.8.8") != "BR" {
		t.Fatal("Updated database not used")
	}
}

func TestExitGeoRejectsInvalidAndNonPublic(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(coreAsset, dir)
	addresses := []string{"0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.42.1", "172.16.0.1",
		"192.0.0.10", "192.0.2.23", "192.168.0.1", "198.18.0.1", "198.51.100.2", "203.0.113.2", "224.0.0.1", "240.0.0.1",
		"::", "::1", "fc00::1", "fe80::1", "2001:db8::1", "2002::1", "3fff::2", "ff02::1"}
	var entries []*geodata.GeoIP
	for _, s := range addresses {
		ip := netip.MustParseAddr(s)
		entries = append(entries, exitNetwork("BR", netip.PrefixFrom(ip, ip.BitLen()).String()))
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), exitData(t, entries...), 0600); err != nil {
		t.Fatal(err)
	}
	for _, s := range append(addresses, "", "example.invalid", "8.8.8.8:443", "::ffff:127.0.0.1") {
		if got := LookupExitCountry(s); got != "" {
			t.Errorf("%s unexpectedly resolved", s)
		}
	}
}

func TestExitGeoMalformedOrConflictingDataFailsClosed(t *testing.T) {
	hk := exitNetwork("HK", "8.8.8.0/24")
	valid := exitData(t, hk)
	badPrefix := exitNetwork("US", "8.8.8.0/24")
	badPrefix.Cidr[0].Prefix = 33
	for name, raw := range map[string][]byte{
		"truncated": valid[:len(valid)-1], "junk after match": append(valid, 0x00),
		"prefix too large": exitData(t, hk, badPrefix), "country conflict": exitData(t, hk, exitNetwork("BR", "8.8.8.8/32")),
		"truncated envelope": {0x0a, 0xff}, "truncated CIDR": {0x0a, 0x02, 0x12, 0x7f},
	} {
		if got := scanNodeCountries(bytes.NewReader(raw), int64(len(raw)), []netip.Addr{netip.MustParseAddr("8.8.8.8")}); got != nil && got[0] != "" {
			t.Errorf("%s yielded a country", name)
		}
	}
}

func TestNodeCountriesRetainOrderAndIsolateConflict(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(coreAsset, dir)
	file := filepath.Join(dir, "geoip.dat")
	lines := []string{
		"2001:4860:ffff::1", "8.8.8.0", "not-a-domain.invalid", "8.8.8.255", "", "8.8.8.42",
		"8.8.8.1", "2001:4860::", "8.8.8.0", "::ffff:8.8.8.42", "8.8.9.0", "8.8.9.1",
		"198.18.0.1", "10.0.1.1", "::ffff:127.0.0.1", "2001:4860::1%en1", strings.Repeat("x", 46), "",
	}
	input := strings.Join(lines, "\r\n")
	empty := strings.Repeat("\n", len(lines)-1)
	if LookupNodeCountries(input) != empty {
		t.Fatal("missing database shifted output rows")
	}
	first := exitNetwork("HK", "8.8.8.0/24")
	first.Cidr = append(first.Cidr, exitNetwork("HK", "8.8.8.0/25").Cidr...)
	first.Cidr = append(first.Cidr, exitNetwork("HK", "8.8.9.1/32").Cidr...)
	reversed := exitNetwork("BR", "8.8.8.0/23")
	reversed.ReverseMatch = true
	data := exitData(t, first, reversed, exitNetwork("JP", "2001:4860::/32"),
		exitNetwork("OTHER", "8.8.8.0/24"), exitNetwork("BR", "8.8.8.42/32"), first, exitNetwork("US", "0.0.0.0/8"))
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	want := []string{"JP", "HK", "", "HK", "", "", "HK", "JP", "HK", "", "", "HK", "", "", "", "", "", ""}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			got := strings.Split(LookupNodeCountries(input), "\n")
			if len(got) != len(want) {
				t.Error("incorrect output row count")
				return
			}
			for i, code := range want {
				if got[i] != code {
					t.Errorf("unexpected result at row %d", i)
				}
			}
		})
	}
	wg.Wait()
	if LookupExitCountry(input) != "" || LookupExitCountry("8.8.8.1\n8.8.8.2") != "" {
		t.Error("single lookup accepted a batch")
	}
	if err := os.WriteFile(file+".new", exitData(t, exitNetwork("US", "8.8.8.0/24")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file+".new", file); err != nil {
		t.Fatal(err)
	}
	if got := LookupNodeCountries("8.8.8.0\n8.8.8.42"); got != "US\nUS" {
		t.Error("stale database after replacement")
	}
	if err := os.WriteFile(file, append(data, 0x01), 0600); err != nil {
		t.Fatal(err)
	}
	if got := LookupNodeCountries(input); got != empty {
		t.Error("malformed database produced partial results")
	}
}

func TestNodeCountriesBatchBounds(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(coreAsset, dir)
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), exitData(t, exitNetwork("HK", "8.8.8.0/24")), 0600); err != nil {
		t.Fatal(err)
	}
	full := strings.Repeat("8.8.8.8\n", maxNodeLines-1) + "8.8.8.8"
	if LookupNodeCountries(full) != strings.Repeat("HK\n", maxNodeLines-1)+"HK" {
		t.Error("full batch failed")
	}
	if LookupNodeCountries(full+"\n8.8.8.8") != "" || LookupNodeCountries("8.8.8.8\n"+strings.Repeat("0", maxNodeBytes)) != "" {
		t.Fatal("oversize batch accepted")
	}
	if LookupNodeCountries("") != "" || LookupNodeCountries("\n") != "\n" || LookupNodeCountries("8.8.8.8\n") != "HK\n" {
		t.Fatal("trailing empty rows lost")
	}
}

func TestNodeCountriesAllRowsInMixedLargeBatch(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(coreAsset, dir)
	data := exitData(t,
		exitNetwork("US", "8.8.0.0/16"),
		exitNetwork("BR", "8.8.16.0/20"),
		exitNetwork("HK", "2001:4860::/32"),
		exitNetwork("JP", "2001:4860:a00::/40"),
	)
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), data, 0600); err != nil {
		t.Fatal(err)
	}
	rows := make([]string, maxNodeLines)
	want := make([]string, len(rows))
	// An odd multiplier permutes all 8192 indices. The expected results are
	// independent of sorting and of the CIDR scan implementation.
	for i := range rows {
		n := (i * 2477) % len(rows)
		switch n % 4 {
		case 0:
			rows[i] = fmt.Sprintf("8.8.%d.%d", n/32, n%32)
			if n/32 < 16 || n/32 >= 32 {
				want[i] = "US"
			}
		case 1:
			rows[i] = fmt.Sprintf("2001:4860:%x::1", n)
			if n < 0xa00 || n > 0xaff {
				want[i] = "HK"
			}
		case 2:
			rows[i] = fmt.Sprintf("8.9.%d.%d", n/32, n%32)
		case 3:
			rows[i] = "::ffff:8.8.0.1"
			want[i] = "US"
		}
	}
	got := strings.Split(LookupNodeCountries(strings.Join(rows, "\n")), "\n")
	if len(got) != len(want) {
		t.Fatal("unexpected line count")
	}
	for i, code := range want {
		if got[i] != code {
			t.Fatalf("incorrect country for input row %d", i)
		}
	}
}

func TestNodeDatabaseScanCannotHoldUpLatency(t *testing.T) {
	isolateDialerControllers(t)
	target := noContentServer(t)
	exitScan.Lock()
	defer exitScan.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := MeasureOutboundDelay(`{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom"}]}`, target.URL)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error("loopback latency probe failed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("latency blocked behind local GeoIP scan")
	}
}

func BenchmarkNodeCountriesBundled(b *testing.B) {
	b.Setenv(coreAsset, "assets")
	if _, err := os.Stat("assets/geoip.dat"); err != nil {
		b.Fatal("missing bundled asset")
	}
	for _, n := range []int{1, 1024, 8192} {
		// Spread queries across the IPv4 and IPv6 ranges. Validate the first,
		// last and middle addresses independently on every iteration.
		rows := make([]string, n)
		for i := range rows {
			if i%2 == 0 {
				rows[i] = fmt.Sprintf("%d.%d.%d.1", 1+i%220, (i/7)%256, i%250)
			} else {
				rows[i] = fmt.Sprintf("%x:%x::1", 0x2000+(i*1801)%0x2000, i)
			}
		}
		rows[n/2] = "2001:4860:4860::8888"
		rows[0] = "8.8.8.8"
		rows[n-1] = "8.8.8.9"
		input := strings.Join(rows, "\n")
		b.Run(fmt.Sprintf("rows-%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				out := strings.Split(LookupNodeCountries(input), "\n")
				if len(out) != n || out[0] != "US" || out[n/2] != "US" || out[n-1] != "US" {
					b.Fatal("bulk result mismatch")
				}
			}
		})
	}
}

func TestExitGeoBundledDatabase(t *testing.T) {
	if _, err := os.Stat("assets/geoip.dat"); os.IsNotExist(err) {
		t.Skip("geoip asset not provisioned")
	}
	t.Setenv(coreAsset, "assets")
	for _, ip := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		if got := LookupExitCountry(ip); got != "US" {
			t.Errorf("bundled data: %s yielded %q", ip, got)
		}
	}
}

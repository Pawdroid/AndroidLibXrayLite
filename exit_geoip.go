package libv2ray

import (
	"bufio"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/platform/filesystem"
	"golang.org/x/sync/singleflight"
	"golang.org/x/text/language"
	"google.golang.org/protobuf/encoding/protowire"
)

var exitLookups singleflight.Group
var exitScan sync.Mutex

var nonPublicExitRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func publicExitAddr(ip string) netip.Addr {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Is6() && addr.As16()[0]>>5 != 1 {
		return netip.Addr{}
	}
	for _, blocked := range nonPublicExitRanges {
		if blocked.Contains(addr) {
			return netip.Addr{}
		}
	}
	return addr
}

func validExitCountry(code string) bool {
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return false
	}
	region, err := language.ParseRegion(code)
	// CLDR's IsCountry also includes reserved and deprecated regions (e.g. UK).
	return err == nil && region.IsCountry() && region.String() == code &&
		region.Canonicalize() == region && region.ISO3() != "ZZZ"
}

// LookupExitCountry resolves only an observed public exit, never a server hostname.
func LookupExitCountry(ip string) string {
	if len(ip) > 45 || strings.Contains(ip, "\n") {
		return ""
	}
	return LookupNodeCountries(ip)
}

const (
	maxNodeLines = 8192
	maxNodeBytes = 384 << 10
)

// LookupNodeCountries resolves newline-delimited numeric IPs locally. Each input
// line owns exactly one output line, including empty, invalid and duplicate rows.
// Input exceeding the JNI batch limit is rejected before allocating per-row state.
func LookupNodeCountries(input string) string {
	if len(input) > maxNodeBytes || strings.Count(input, "\n") >= maxNodeLines {
		return ""
	}
	path, err := filesystem.ResolveAsset("geoip.dat")
	if err != nil {
		return strings.Repeat("\n", strings.Count(input, "\n"))
	}
	// Coalesce identical concurrent batches. Only this scanner uses exitScan;
	// Xray, socket protection and latency measurements never take its lock.
	result, _, _ := exitLookups.Do(path+"\x00"+input, func() (any, error) {
		exitScan.Lock()
		defer exitScan.Unlock()
		return lookupNodeRows(path, input), nil
	})
	return result.(string)
}

func lookupNodeRows(path, input string) string {
	rows := strings.Split(input, "\n")
	addresses := make([]netip.Addr, len(rows))
	queries := make([]netip.Addr, 0, len(rows))
	for i, row := range rows {
		rows[i] = ""
		row = strings.TrimSuffix(row, "\r")
		if len(row) == 0 || len(row) > 45 {
			continue
		}
		addr := publicExitAddr(row)
		if addr.IsValid() {
			addresses[i] = addr
			queries = append(queries, addr)
		}
	}
	if len(queries) != 0 {
		slices.SortFunc(queries, netip.Addr.Compare)
		queries = slices.Compact(queries)
		if codes := lookupNodeAsset(path, queries); codes != nil {
			for i, addr := range addresses {
				if addr.IsValid() {
					index, _ := slices.BinarySearchFunc(queries, addr, netip.Addr.Compare)
					rows[i] = codes[index]
				}
			}
		}
	}
	return strings.Join(rows, "\n")
}

func lookupNodeAsset(path string, queries []netip.Addr) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return nil
	}
	found := scanNodeCountries(f, info.Size(), queries)
	// A user update can atomically replace the asset while the old descriptor
	// remains valid. Check the live path as well as size and modification time.
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(info, after) || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return nil
	}
	return found
}

// Parse the GeoIPList envelope with a bounded reader. Even a single country
// contains hundreds of thousands of CIDRs, so decode only one at a time.
// queries is sorted and unique. Each CIDR covers a contiguous range of rows.
// Accumulate interval boundaries so overlapping ranges cost two writes each,
// even for large groups, and only publish after checking reverse_match.
func scanNodeCountries(src io.Reader, size int64, queries []netip.Addr) []string {
	input := &io.LimitedReader{R: src, N: size}
	r := bufio.NewReaderSize(input, 64<<10)
	left := func() int64 { return input.N + int64(r.Buffered()) }
	found := make([]string, len(queries))
	coverage := make([]int, len(queries)+1)
	const conflict = "!"
	for left() > 0 {
		tag, err := r.ReadByte()
		if err != nil || tag != 0x0a {
			return nil
		}
		n, err := binary.ReadUvarint(r)
		if err != nil || n > uint64(left()) {
			return nil
		}
		end := left() - int64(n)
		var code string
		var reversed, seenReverse, valid bool
		first, last := len(queries), 0
		for left() > end {
			field, err := r.ReadByte()
			if err != nil {
				return nil
			}
			value, err := binary.ReadUvarint(r)
			if err != nil || left() < end {
				return nil
			}
			switch field {
			case 0x0a, 0x12: // code, CIDR
				if value == 0 || value > 128 || value > uint64(left()-end) {
					return nil
				}
				raw, err := r.Peek(int(value))
				if err != nil {
					return nil
				}
				if field == 0x0a {
					if code != "" {
						return nil
					}
					code = string(raw)
					valid = validExitCountry(code)
				} else {
					prefix, ok := exitPrefix(raw)
					if !ok {
						return nil
					}
					if !reversed && (code == "" || valid) {
						lo, hi := nodeRange(queries, prefix)
						if lo < hi {
							coverage[lo]++
							coverage[hi]--
							first = min(first, lo)
							last = max(last, hi)
						}
					}
				}
				_, _ = r.Discard(int(value))
			case 0x18: // reverse_match can follow all the CIDRs
				if seenReverse || value > 1 {
					return nil
				}
				seenReverse = true
				reversed = value != 0
			default:
				return nil
			}
		}
		if code == "" {
			return nil
		}
		if first >= last {
			continue
		}
		if !reversed && valid {
			count := 0
			for i := first; i < last; i++ {
				count += coverage[i]
				if count > 0 {
					if found[i] == "" {
						found[i] = code
					} else if found[i] != code {
						found[i] = conflict
					}
				}
			}
		}
		clear(coverage[first : last+1])
	}
	for i, code := range found {
		if code == conflict {
			found[i] = ""
		}
	}
	return found
}

func nodeRange(queries []netip.Addr, prefix netip.Prefix) (int, int) {
	if len(queries) == 1 {
		if prefix.Contains(queries[0]) {
			return 0, 1
		}
		return 0, 0
	}
	lo, _ := slices.BinarySearchFunc(queries, prefix.Masked().Addr(), netip.Addr.Compare)
	if lo >= len(queries) || !prefix.Contains(queries[lo]) {
		return 0, 0
	}
	hi := lo + sort.Search(len(queries)-lo, func(i int) bool {
		return !prefix.Contains(queries[lo+i])
	})
	return lo, hi
}

func exitPrefix(raw []byte) (netip.Prefix, bool) {
	var ip netip.Addr
	var bits uint64
	for len(raw) > 0 {
		field := raw[0]
		raw = raw[1:]
		switch field {
		case 0x0a:
			data, n := protowire.ConsumeBytes(raw)
			if n < 0 || ip.IsValid() {
				return netip.Prefix{}, false
			}
			var ok bool
			ip, ok = netip.AddrFromSlice(data)
			if !ok {
				return netip.Prefix{}, false
			}
			raw = raw[n:]
		case 0x10:
			value, n := protowire.ConsumeVarint(raw)
			if n < 0 || value == 0 || value > 128 || bits != 0 {
				return netip.Prefix{}, false
			}
			bits = value
			raw = raw[n:]
		default:
			return netip.Prefix{}, false
		}
	}
	prefix := netip.PrefixFrom(ip, int(bits))
	return prefix, bits != 0 && prefix.IsValid()
}

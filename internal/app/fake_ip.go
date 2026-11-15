package app

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// defaultFakeIPRange covers the benchmark network mihomo/FlClash use for
// fake-IP answers. Kept broad so both 198.18.0.0/16 (mihomo's default) and the
// adjacent 198.19.0.0/16 are rejected even when a runtime changes its range.
const defaultFakeIPRange = "198.18.0.0/15"

var builtinFakeIPRanges = []netip.Prefix{netip.MustParsePrefix(defaultFakeIPRange)}

// normalizeFakeIPRanges validates operator-supplied ranges. An empty list means
// "use the built-in default" and is not an error.
func normalizeFakeIPRanges(values []string) ([]netip.Prefix, error) {
	ranges := make([]netip.Prefix, 0, len(values))
	seen := map[netip.Prefix]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("%s 不是有效的 IPv4 网段", value)
		}
		prefix = prefix.Masked()
		if !prefix.Addr().Is4() {
			return nil, fmt.Errorf("%s 不是 IPv4 网段", value)
		}
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("%s 范围过大", value)
		}
		if !seen[prefix] {
			seen[prefix] = true
			ranges = append(ranges, prefix)
		}
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].String() < ranges[j].String() })
	return ranges, nil
}

// effectiveFakeIPRanges merges the built-in default with configured ranges.
// The default is always retained: a misconfigured or empty custom list must not
// let fake-IP addresses back into route state.
func effectiveFakeIPRanges(values []string) ([]netip.Prefix, []string) {
	ranges := append([]netip.Prefix(nil), builtinFakeIPRanges...)
	configured, err := normalizeFakeIPRanges(values)
	if err != nil {
		return ranges, []string{"fake-IP 地址范围配置无效，已使用默认范围：" + err.Error()}
	}
	seen := map[netip.Prefix]bool{}
	for _, prefix := range ranges {
		seen[prefix] = true
	}
	for _, prefix := range configured {
		if !seen[prefix] {
			seen[prefix] = true
			ranges = append(ranges, prefix)
		}
	}
	return ranges, nil
}

func isFakeIPAddress(address netip.Addr, ranges []netip.Prefix) bool {
	address = address.Unmap()
	if !address.Is4() {
		return false
	}
	for _, prefix := range ranges {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func sanitizeCachedPrefixes(values []string, ranges []netip.Prefix) (kept, removed []string) {
	for _, value := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		address := prefix.Addr().Unmap()
		if err != nil || !address.Is4() || address.IsUnspecified() || address.IsLoopback() {
			removed = append(removed, value)
			continue
		}
		if isFakeIPAddress(address, ranges) {
			removed = append(removed, value)
			continue
		}
		kept = append(kept, value)
	}
	return uniqueStrings(kept), uniqueStrings(removed)
}

func fakeIPRangeStrings(ranges []netip.Prefix) []string {
	values := make([]string, 0, len(ranges))
	for _, prefix := range ranges {
		values = append(values, prefix.Masked().String())
	}
	return uniqueStrings(values)
}

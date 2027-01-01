package safefetch

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var (
	blockedIPv4Prefixes = mustParsePrefixes(
		"0.0.0.0/8",       // "This host on this network"
		"10.0.0.0/8",      // RFC1918 private
		"100.64.0.0/10",   // Carrier-grade NAT (RFC6598)
		"127.0.0.0/8",     // Loopback
		"169.254.0.0/16",  // Link-local & cloud metadata
		"172.16.0.0/12",   // RFC1918 private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"192.168.0.0/16",  // RFC1918 private
		"198.18.0.0/15",   // Benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"224.0.0.0/4",     // Multicast
		"240.0.0.0/4",     // Reserved & broadcast (255.255.255.255)
	)

	blockedIPv6Prefixes = mustParsePrefixes(
		"::/128",        // Unspecified
		"::1/128",       // Loopback
		"64:ff9b::/96",  // NAT64 well-known prefix
		"100::/64",      // Discard-only
		"2001:db8::/32", // Documentation
		"fc00::/7",      // Unique local address (ULA)
		"fe80::/10",     // Link-local
		"ff00::/8",      // Multicast
	)

	metadataPrefixIPv4 = netip.MustParsePrefix("169.254.0.0/16")
	linkLocalIPv6      = netip.MustParsePrefix("fe80::/10")
	zeroIPv4           = netip.MustParsePrefix("0.0.0.0/8")
	multicastIPv4      = netip.MustParsePrefix("224.0.0.0/4")
	multicastIPv6      = netip.MustParsePrefix("ff00::/8")

	// Lab targets are still strictly restricted to loopback/RFC1918 and can never hit metadata/link-local.
	labAllowedPrefixes = mustParsePrefixes(
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"::1/128",
	)
)

func mustParsePrefixes(values ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		prefixes = append(prefixes, netip.MustParsePrefix(v))
	}
	return prefixes
}

// IsBlockedIP returns true if addr must not be contacted by default SSRF policy.
// IPv4-mapped IPv6 addresses (::ffff:0:0/96) are unmapped and evaluated against IPv4 rules.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	ip := addr.Unmap()
	if ip.Is4() {
		for _, p := range blockedIPv4Prefixes {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	if !ip.IsGlobalUnicast() {
		return true
	}
	for _, p := range blockedIPv6Prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// isAllowedLabIP returns true only for safe local/private lab networks and always blocks metadata/link-local.
func isAllowedLabIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	ip := addr.Unmap()
	if metadataPrefixIPv4.Contains(ip) || linkLocalIPv6.Contains(ip) || zeroIPv4.Contains(ip) || multicastIPv4.Contains(ip) || multicastIPv6.Contains(ip) {
		return false
	}
	for _, p := range labAllowedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// parseControlAddr parses the "ip:port" string passed to net.Dialer.Control.
func parseControlAddr(address string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid dial address %q: %w", address, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("dial address host is not an IP literal %q: %w", host, err)
	}
	return addr, nil
}

// isAmbiguousIPv4Literal detects decimal, hex, octal, or shorthand IPv4 encodings
// (e.g., "2130706433", "0x7f000001", "0177.0.0.1", "127.1") that bypass naive host checks.
func isAmbiguousIPv4Literal(host string) bool {
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
		return false // canonical dotted-quad IPv4
	}
	labels := strings.Split(host, ".")
	if len(labels) > 4 {
		return false
	}
	allNumeric := true
	for _, label := range labels {
		if label == "" {
			return true
		}
		if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
			if _, err := strconv.ParseUint(label[2:], 16, 32); err == nil {
				continue
			}
			allNumeric = false
			break
		}
		if _, err := strconv.ParseUint(label, 10, 32); err != nil {
			allNumeric = false
			break
		}
	}
	if !allNumeric {
		return false
	}
	// If all labels are numeric and ParseAddr rejected it as canonical dotted-quad, it is ambiguous.
	return true
}

package link

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

const (
	// MaxAppGroups and MaxAppTargets keep every CBOR array under the 128-element
	// decoder limit that all app versions share.
	MaxAppGroups  = 8
	MaxAppTargets = 100
	// MaxAppPorts bounds the ports of one target entry.
	MaxAppPorts = 8
)

// AppGroup is a named set of destinations for apps that connect by address and
// the kind of route that carries them. A target is "cidr:port[,port]" (IPv6
// as "[cidr]:port") or "name:port[,port]", where a name covers its subdomains.
type AppGroup struct {
	Label   string   `json:"label" cbor:"label"`
	Via     string   `json:"via" cbor:"via"`
	Targets []string `json:"targets" cbor:"targets"`
}

// Known values of AppGroup.Via.
const (
	// AppViaTunnel connects directly first and through the tunnel after the
	// usual delay, as for Telegram.
	AppViaTunnel = "tunnel"
	// AppViaTunnelOnly never connects directly.
	AppViaTunnelOnly = "tunnel-only"
)

func knownAppVia(via string) bool { return via == AppViaTunnel || via == AppViaTunnelOnly }

// AppTarget is a parsed target entry: a prefix or a host name, and its ports.
type AppTarget struct {
	Prefix netip.Prefix // valid for an address range
	Host   string       // a name, when Prefix is not valid
	Ports  []uint16
}

// ValidateAppLabel accepts a short lower-case label; the built-in group names
// are reserved.
func ValidateAppLabel(label string) error {
	if len(label) < 1 || len(label) > 24 || label == "telegram" || label == "other" || label == "relay" {
		return errors.New("invalid app group label")
	}
	for i, c := range label {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 && i < len(label)-1) {
			return errors.New("invalid app group label")
		}
	}
	return nil
}

// ParseAppTarget parses and validates one target entry. Ranges wider than
// /8 (IPv4) or /16 (IPv6) and ranges that touch loopback, private, shared,
// link-local, multicast, reserved or unspecified space are refused; a bare address is a single-host range.
func ParseAppTarget(entry string) (AppTarget, error) {
	bad := errors.New("invalid app target")
	var t AppTarget
	var spec, ports string
	if strings.HasPrefix(entry, "[") {
		end := strings.Index(entry, "]:")
		if end < 0 {
			return t, bad
		}
		spec, ports = entry[1:end], entry[end+2:]
	} else {
		i := strings.LastIndexByte(entry, ':')
		if i < 0 || strings.Count(entry, ":") != 1 {
			return t, bad
		}
		spec, ports = entry[:i], entry[i+1:]
	}
	parts := strings.Split(ports, ",")
	if len(parts) > MaxAppPorts {
		return t, bad
	}
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 || p != strconv.FormatUint(n, 10) {
			return t, bad
		}
		for _, have := range t.Ports {
			if have == uint16(n) {
				return t, bad
			}
		}
		t.Ports = append(t.Ports, uint16(n))
	}
	if strings.HasPrefix(entry, "[") || strings.ContainsAny(spec, "/") || isIPLiteral(spec) {
		prefix, err := netip.ParsePrefix(spec)
		if err != nil {
			addr, aerr := netip.ParseAddr(spec)
			if aerr != nil || addr.Zone() != "" {
				return t, bad
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		addr := prefix.Addr()
		if addr.Is4In6() || prefix != prefix.Masked() ||
			addr.Is4() && prefix.Bits() < 8 || addr.Is6() && prefix.Bits() < 16 ||
			overlapsExcludedApp(prefix) {
			return t, bad
		}
		t.Prefix = prefix
		return t, nil
	}
	if err := ValidateSiteHost(spec); err != nil {
		return t, bad
	}
	t.Host = spec
	return t, nil
}

// excludedAppRanges is the address space no app target may touch, even in
// part: unspecified, loopback, private, shared, link-local, multicast and
// reserved ranges.
var excludedAppRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func overlapsExcludedApp(p netip.Prefix) bool {
	for _, x := range excludedAppRanges {
		if x.Overlaps(p) {
			return true
		}
	}
	return false
}

func isIPLiteral(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// ValidateApps checks the group limit and the groups of the kinds this
// version knows. A group of an unknown kind is ignored as a whole, so a later
// format can never make this version reject a subscription. Publishers use
// ValidateAppsStrict.
func ValidateApps(groups []AppGroup) error {
	if len(groups) > MaxAppGroups {
		return errors.New("too many app groups")
	}
	for _, g := range groups {
		if !knownAppVia(g.Via) {
			continue
		}
		if err := ValidateAppLabel(g.Label); err != nil {
			return err
		}
		if len(g.Targets) < 1 || len(g.Targets) > MaxAppTargets {
			return errors.New("invalid number of app targets")
		}
		for _, e := range g.Targets {
			if _, err := ParseAppTarget(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateAppsStrict is ValidateApps plus a check that every kind is known and
// every label is used once.
func ValidateAppsStrict(groups []AppGroup) error {
	seen := map[string]bool{}
	for _, g := range groups {
		if !knownAppVia(g.Via) {
			return errors.New("unknown app group kind")
		}
		if seen[g.Label] {
			return errors.New("duplicate app group label")
		}
		seen[g.Label] = true
	}
	return ValidateApps(groups)
}

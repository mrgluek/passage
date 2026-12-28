// Package tunnel is Passage's router: a local SOCKS5 proxy that connects
// directly while the network is open and through a soar tunnel
// (github.com/getlantern/soar) when it is not.
//
// Nothing here names a server. The zone and key arrive in a link at runtime.
package tunnel

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	links "github.com/mrgluek/passage-link/link"
)

// Modes. Auto routes directly and switches to the tunnel when the probe
// hosts are filtered; Always forces the tunnel; Off never uses it. A route
// type or route:<id> forces the tunnel through matching routes only.
const (
	ModeAuto   = "auto"
	ModeAlways = "always"
	ModeOff    = "off"
)

// routeMode accepts a route type or an explicit installed route ID.
func routeMode(mode string) bool {
	return slices.Contains(RouteKinds, mode) || strings.HasPrefix(mode, "route:") && links.ValidID(strings.TrimPrefix(mode, "route:"))
}

// RouteKinds are the route types that can be chosen as the mode.
var RouteKinds = []string{"my", "http", "wss", "turn", "iroh", "soar"}

// DefaultResolvers are public resolvers used in addition to the network's
// and the link's. soar uses all of them and backs off the ones that don't
// answer. Port 853 means DNS-over-TLS.
var DefaultResolvers = []string{
	"195.208.4.1:53", "195.208.5.1:53", "[2a0c:a9c7:8::1]:53",
	"62.76.62.76:53", "62.76.76.62:53",
	"77.88.8.8:53", "77.88.8.1:53", "[2a02:6b8::feed:0ff]:53", "[2a02:6b8:0:1::feed:0ff]:53",
	"77.88.8.88:53", "77.88.8.2:53", "[2a02:6b8::feed:bad]:53", "[2a02:6b8:0:1::feed:bad]:53",
	"77.88.8.7:53", "77.88.8.3:53", "[2a02:6b8::feed:a11]:53", "[2a02:6b8:0:1::feed:a11]:53",
	"77.88.8.8:853", "77.88.8.1:853", "77.88.8.88:853", "77.88.8.7:853",
	"217.150.34.129:53",
	"195.46.39.39:53", "195.46.39.40:53",
	"8.8.8.8:53", "8.8.4.4:53",
	"9.9.9.9:53",
}

const maxResolvers = 64

// Config combines server settings from the link with local app state.
type Config struct {
	Routes        []links.Route  `json:"routes,omitempty"`
	Subscriptions []Subscription `json:"subscriptions,omitempty"`
	// RouteEdits are local changes to Routes by ID (priority, switched off).
	RouteEdits map[string]RouteEdit `json:"route_edits,omitempty"`
	// UpdateSources comes from a link signed by the trusted author.
	UpdateSources []string `json:"update_sources,omitempty"`
	IrohBinary    string   `json:"iroh_binary,omitempty"`
	PrivateDir    string   `json:"private_dir,omitempty"`
	Zone          string   `json:"zone"`
	Key           string   `json:"key"` // server Ed25519 public key, standard base64
	Resolvers     []string `json:"resolvers"`
	Canaries      []string `json:"canaries,omitempty"`
	// DoT and DoH are the publisher's own DNS servers for site names, asked
	// before the built-in public ones. They come from a trusted-author bundle.
	DoT        []string          `json:"dot,omitempty"`
	DoH        []links.DoHServer `json:"doh,omitempty"`
	References []string          `json:"references,omitempty"`
	TunnelIPv6 bool              `json:"tunnel_ipv6,omitempty"` // IPv6 destinations allowed by the server
	// ProbeTargets fixes the hosts the monitor TLS-probes to decide the route
	// (host:port, bare host = :443). Empty = learn them from the hostnames
	// that pass through the proxy.
	ProbeTargets []string `json:"probe_targets,omitempty"`
	// SystemResolvers are the DNS servers the phone's current network handed
	// out (the operator's on mobile data); Operator is the SIM's MCC+MNC.
	// Both come from the app at start, never from a link.
	SystemResolvers []string  `json:"system_resolvers,omitempty"`
	Operator        string    `json:"operator,omitempty"`
	Mode            string    `json:"mode,omitempty"`
	Listen          string    `json:"listen,omitempty"` // default 127.0.0.1:0
	Forwards        []Forward `json:"forwards,omitempty"`
	User            string    `json:"user,omitempty"` // SOCKS5 credentials; empty = no auth
	Pass            string    `json:"pass,omitempty"`
	// PassSep splits the SOCKS5 username into the user and an isolation id,
	// "<user><PassSep><id>"; the id goes to the my route. Needs User and Pass.
	PassSep string `json:"pass_sep,omitempty"`
	// SafeQName is the query-name length every resolver path starts at; soar
	// grows it to the 253 maximum. 0 = soarSafeQName (101).
	SafeQName int `json:"safe_qname,omitempty"`
	// StateFile keeps what the router learned across restarts (the smart
	// route's strategy per network), in the app's private storage.
	StateFile string `json:"state_file,omitempty"`
	// My is the user's own SOCKS5 proxy, [user:pass@]host:port (Normalize
	// also takes socks5:// URLs and t.me/socks links), added as the
	// "my" route at myPriority. It comes from the app's settings, never from a link.
	My string `json:"my,omitempty"`
	// Sites are extra site groups for browsers (subscriptions bring their own).
	Sites []links.SiteGroup `json:"sites,omitempty"`
	// OwnSites are the user's own sites: direct or smart only (see own.go).
	// They come from the app's settings, never from a link.
	OwnSites []string `json:"own_sites,omitempty"`
	// SmartOff is the user's switch for smart strategies: no strategy is dialed,
	// found or remembered, and listed sites use the route pool and direct as
	// if there were no strategies.
	SmartOff bool `json:"smart_off,omitempty"`
	// BrowserListen is a loopback address for the browser listener; empty is off.
	BrowserListen string `json:"browser_listen,omitempty"`
	// BrowserPort, when set, is used instead of opening BrowserListen: the
	// caller keeps it open across router restarts.
	BrowserPort *BrowserPort `json:"-"`
	// LadderURL replaces the subscriptions' test sources with one of the
	// user's own (passage-cli -ladder-url). It is never stored.
	LadderURL string `json:"-"`
	// Unsupported are the ids of the installed routes Normalize left out
	// because this version cannot run them. Start logs them.
	Unsupported []string `json:"-"`
}

// ownSourceLabel names the source of passage-cli -ladder-url.
const ownSourceLabel = "own"

// TestSources is where the extended network test downloads its files from:
// the override, else the list of the first subscription that has one. None
// means there is no extended test. Only the labels are ever shown; the
// addresses never appear in the window, a report, a log or the status.
func (c Config) TestSources() []links.TestSource {
	if c.LadderURL != "" {
		return []links.TestSource{{Label: ownSourceLabel, URL: c.LadderURL}}
	}
	for _, s := range c.Subscriptions {
		if !s.Closed && len(s.TestSources) > 0 {
			return slices.Clone(s.TestSources)
		}
	}
	return nil
}

// LinkHost and LinkPath give the web form of links:
// https://passage.gluek.info/link#<fields>. The fields after # never reach
// the server; a path of its own keeps the site's other pages in the browser.
const (
	LinkHost = "passage.gluek.info"
	LinkPath = "/link"
)

// ParseLink parses passage://tunnel?v=1&zone=<zone>&key=<base64>[&r=<ip:port,…>][&c=<host:port,…>].
// The web form https://passage.gluek.info/link#v=1&zone=… and the older
// velta://tunnel form carry the same fields.
// r adds resolvers to the defaults; c sets the canaries.
// ipv6=1 enables IPv6 destinations through the server; omitted or 0 disables them.
// The key may be standard or URL-safe base64, padded or not.
func ParseLink(link string) (Config, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		// url.Error quotes the whole link, key included.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Config{}, badLink(fmt.Errorf("bad link: %w", err))
	}
	var raw string
	switch scheme := strings.ToLower(u.Scheme); {
	case (scheme == "passage" || scheme == "velta") && strings.EqualFold(u.Host, "tunnel"):
		raw = u.RawQuery
	case scheme == "https" && strings.EqualFold(u.Host, LinkHost) && strings.TrimSuffix(u.Path, "/") == LinkPath:
		raw = u.EscapedFragment()
	default:
		return Config{}, &linkError{LinkNotALink, errors.New("not a passage://tunnel link")}
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return Config{}, badLink(fmt.Errorf("bad link: %w", err))
	}
	if v := q.Get("v"); v != "" && v != "1" {
		return Config{}, &linkError{LinkNewer, fmt.Errorf("unsupported link version %q", v)}
	}
	cfg := Config{Zone: q.Get("zone"), Key: q.Get("key")}
	if values, ok := q["ipv6"]; ok {
		if len(values) != 1 || values[0] != "0" && values[0] != "1" {
			return Config{}, badLink(errors.New("ipv6 must be 0 or 1"))
		}
		cfg.TunnelIPv6 = values[0] == "1"
	}
	if r := q.Get("r"); r != "" {
		cfg.Resolvers = strings.Split(r, ",")
	}
	if c := q.Get("c"); c != "" {
		cfg.Canaries = strings.Split(c, ",")
	}
	n, err := cfg.Normalize()
	if err != nil {
		return Config{}, badLink(err)
	}
	return n, nil
}

// Normalize validates the config and fills defaults.
func (c Config) Normalize() (Config, error) {
	if (c.User == "") != (c.Pass == "") {
		return Config{}, errors.New("user and password must be set together")
	}
	if c.PassSep != "" {
		if c.User == "" || len(c.PassSep) > 32 || !validPassSep(c.PassSep) || strings.Index(c.User+c.PassSep, c.PassSep) != len(c.User) {
			return Config{}, errors.New("pass separator needs a user and password, must not occur in or overlap the user name, and must be visible text without spaces")
		}
		my := strings.TrimSpace(c.My)
		if my == "" {
			return Config{}, errors.New("pass separator needs a my route")
		}
		if _, auth, err := parseMy(my); err == nil && auth.Username != "" {
			return Config{}, errors.New("pass separator cannot be used with a my route that has its own username and password: the id would replace them")
		}
	}
	subIDs, owners := map[string]bool{}, map[string]bool{}
	for _, sub := range c.Subscriptions {
		if err := sub.validate(); err != nil {
			return Config{}, err
		}
		if subIDs[sub.ID] || len(sub.RouteIDs) > links.MaxSubRoutes {
			return Config{}, errors.New("invalid subscription ownership")
		}
		subIDs[sub.ID] = true
		for _, id := range sub.RouteIDs {
			if !links.ValidID(id) || owners[id] {
				return Config{}, errors.New("invalid subscription ownership")
			}
			owners[id] = true
		}
	}

	if len(c.Routes) > 0 {
		if len(c.Routes) > 32 {
			return Config{}, errors.New("too many installed routes")
		}
		seen := map[string]bool{}
		routes := make([]links.Route, 0, len(c.Routes))
		var unsupported []string
		for _, r := range c.Routes {
			supported, err := links.ValidateRoute(r)
			if err != nil {
				return Config{}, err
			}
			// A state saved by a newer version may name kinds this one
			// lacks: the other routes and the subscriptions are kept.
			if !supported {
				unsupported = append(unsupported, r.ID)
				continue
			}
			if seen[r.ID] {
				return Config{}, errors.New("duplicate installed route")
			}
			seen[r.ID] = true
			routes = append(routes, r)
		}
		c.Routes = routes
		if len(unsupported) > 0 {
			c.leaveOut(unsupported)
		}
		c.TunnelIPv6 = false
		for _, r := range c.Routes {
			c.TunnelIPv6 = c.TunnelIPv6 || r.IPv6
		}
	}
	if c.My = strings.TrimSpace(c.My); c.My != "" {
		var err error
		if c.My, err = normalizeMy(c.My); err != nil {
			return Config{}, err
		}
		c.TunnelIPv6 = true // the pool still gives IPv6 only to routes that allow it
	}
	c.Zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Zone)), ".")
	// Without a zone and key (no link yet) the router runs without the tunnel.
	if c.Zone != "" || strings.TrimSpace(c.Key) != "" {
		if err := checkZone(c.Zone); err != nil {
			return Config{}, err
		}
		key, err := decodeKey(c.Key)
		if err != nil {
			return Config{}, err
		}
		c.Key = base64.StdEncoding.EncodeToString(key)
	}

	var rs []string
	seen := map[string]bool{}
	for _, r := range c.Resolvers {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		norm, err := checkResolver(r)
		if err != nil {
			return Config{}, err
		}
		if !seen[norm] {
			seen[norm] = true
			rs = append(rs, norm)
		}
	}
	if len(rs) > maxResolvers {
		return Config{}, fmt.Errorf("too many resolvers (%d, max %d)", len(rs), maxResolvers)
	}
	// Link resolvers add to DefaultResolvers (see Effective), so better
	// defaults in an app update reach every installed tunnel.
	c.Resolvers = rs

	// The network's own resolvers go first. Bad entries from the device are
	// dropped, not fatal.
	var sys []string
	for _, r := range c.SystemResolvers {
		if norm, err := checkResolver(strings.TrimSpace(r)); err == nil {
			sys = append(sys, norm)
		}
	}
	c.SystemResolvers = sys
	if links.ValidateDoT(c.DoT) != nil {
		c.DoT = nil
	}
	if links.ValidateDoH(c.DoH) != nil {
		c.DoH = nil
	}

	c.OwnSites = CleanOwnSites(c.OwnSites)

	cs, err := hostPorts(c.Canaries, "canaries")
	if err != nil {
		return Config{}, err
	}
	c.Canaries = cs
	if c.References, err = hostPorts(c.References, "references"); err != nil {
		return Config{}, err
	}
	if err = links.ValidateCanaries(c.Canaries); err != nil {
		return Config{}, fmt.Errorf("canaries: %w", err)
	}
	if err = links.ValidateReferences(c.References); err != nil {
		return Config{}, fmt.Errorf("references: %w", err)
	}
	if c.ProbeTargets, err = hostPorts(c.ProbeTargets, "probe targets"); err != nil {
		return Config{}, err
	}
	switch c.Mode {
	case "":
		c.Mode = ModeAuto
	case ModeAuto, ModeAlways, ModeOff:
	default:
		if !routeMode(c.Mode) {
			return Config{}, fmt.Errorf("unknown mode %q", c.Mode)
		}
	}
	if c.Mode != ModeAuto && c.Mode != ModeOff && !c.HasTunnel() {
		c.Mode = ModeAuto
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:0"
	}
	return c, nil
}

// leaveOut records routes that were left out and takes them from their
// subscriptions. Those are applied again at the next refresh, so a version
// that can run the routes gets them back.
func (c *Config) leaveOut(ids []string) {
	c.Unsupported = append(slices.Clip(c.Unsupported), ids...)
	c.Subscriptions = slices.Clone(c.Subscriptions)
	for i := range c.Subscriptions {
		sub := &c.Subscriptions[i]
		left := slices.DeleteFunc(slices.Clone(sub.RouteIDs), func(id string) bool { return slices.Contains(ids, id) })
		if len(left) == len(sub.RouteIDs) {
			continue
		}
		sub.RouteIDs, sub.Schema = left, 0
		sub.ETag, sub.ETagSource, sub.ETagZ = "", "", false
	}
}

// HasTunnel reports whether the config carries a tunnel (a link or My).
func (c Config) HasTunnel() bool {
	return c.Zone != "" || len(Edited(c.Routes, c.RouteEdits)) > 0 || c.My != ""
}

// Effective is the resolver list the tunnel uses: the network's resolvers,
// then the SIM operator's known resolvers, then the link's extra resolvers,
// then DefaultResolvers, without duplicates and capped at maxResolvers.
func (c Config) Effective() []string {
	seen := map[string]bool{}
	var out []string
	add := func(list []string) {
		for _, r := range list {
			if !seen[r] && len(out) < maxResolvers {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	add(c.SystemResolvers)
	add(OperatorResolvers[c.Operator])
	add(c.Resolvers)
	add(DefaultResolvers)
	return out
}

// hostPorts trims list entries, drops empty ones and gives a bare host port 443.
func hostPorts(list []string, what string) ([]string, error) {
	var out []string
	for _, h := range list {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(h); err != nil {
			h = net.JoinHostPort(h, "443")
		}
		out = append(out, h)
	}
	if len(out) > 8 {
		return nil, fmt.Errorf("too many %s (%d, max 8)", what, len(out))
	}
	return out, nil
}

func checkZone(z string) error {
	if len(z) == 0 || len(z) > 200 {
		return errors.New("bad zone")
	}
	labels := strings.Split(z, ".")
	if len(labels) < 2 {
		return errors.New("zone needs at least two labels")
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("bad zone label %q", l)
		}
		for _, ch := range l {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return fmt.Errorf("bad zone label %q", l)
			}
		}
	}
	return nil
}

func decodeKey(s string) ([]byte, error) {
	// A '+' of standard base64 arrives as a space after query unescaping, so
	// spaces become '+' again and only line breaks and tabs are trimmed.
	s = strings.ReplaceAll(strings.Trim(s, "\t\r\n"), " ", "+")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != 32 {
				return nil, fmt.Errorf("key must be 32 bytes, got %d", len(b))
			}
			return b, nil
		}
	}
	return nil, errors.New("key is not base64")
}

// checkResolver accepts only IP literals: an app on Android may have no usable
// system resolver for a hostname, and a resolver named by DNS defeats the point.
func checkResolver(r string) (string, error) {
	host, port, err := net.SplitHostPort(r)
	if err != nil {
		// Bare IP: default to port 53.
		if ip := net.ParseIP(strings.Trim(r, "[]")); ip != nil {
			return net.JoinHostPort(ip.String(), "53"), nil
		}
		return "", fmt.Errorf("bad resolver %q", r)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("resolver %q must be an IP address", r)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("bad resolver port in %q", r)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

func validPassSep(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || !unicode.IsGraphic(r) {
			return false
		}
	}
	return true
}

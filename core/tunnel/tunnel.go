package tunnel

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/soar"
	"github.com/mrgluek/passage/core/internal/reporttext"
)

// Route is one way to open connections. Routes are ordered from the most
// direct to the last resort; in auto mode a connection that fails on one
// route falls through to the next.
type Route int

const (
	RouteDirect Route = iota
	RouteSmart        // direct, with the first bytes reshaped (smart.go)
	RouteTunnel
	numRoutes
)

var routeNames = [numRoutes]string{"direct", "smart", "tunnel"}

func (r Route) String() string { return routeNames[r] }

// groupKind says what a group holds and how it is probed.
type groupKind int

const (
	kindRelay    groupKind = iota // one mail relay, by host name: TLS probes to it
	kindTelegram                  // IP literals in Telegram's ranges: MTProto probes
	kindOther                     // other IP literals: not probed
	kindApp                       // a subscription's app group: IP ranges and names, not probed
)

var kindNames = [...]string{"relay", "telegram", "other", "app"}

func (k groupKind) String() string { return kindNames[k] }

// group is a set of destinations that share one route decision: each mail
// relay has its own, so one relay being filtered doesn't move another, and
// Telegram has one.
type hostSeen struct {
	at  time.Time
	seq uint64
}

var relayOrdinal atomic.Uint64

type group struct {
	name           string
	ordinal        uint64
	kind           groupKind
	pinned         bool      // from cfg.ProbeTargets: never dropped
	used           time.Time // last CONNECT, for dropping the least recently used relay
	route          Route
	routeSince     time.Time
	routeID        string
	via            string              // route type of the newest open tunnel connection: iroh, soar
	tunnelFails    int                 // tunnel dial failures since the last reply or route change
	hosts          map[string]hostSeen // probe host -> last seen in a CONNECT
	ports          map[string]string   // probe host -> port to probe
	hostSeq        uint64
	seen           bool // has carried traffic; only then is it probed
	failStreak     int
	okStreak       int
	state          string
	lastProbe      time.Time
	lastUrgent     time.Time
	plainCut       bool // a plain-start cut moved this relay off direct: smart stays out while direct is held
	stalls         [numRoutes]*hold
	lastResult     probeResult
	lastConn       time.Time
	lastConnResult connectionResult
	lastConnOK     time.Time
	lastDisagree   time.Time

	trial          *groupTrial
	lastTrial      time.Time
	failedTrialAt  time.Time
	goodSinceTrial bool
	memoryRestored bool
	restoredRoute  string
	probeBlind     bool
	probeBlindAt   time.Time

	lastDirectConn   time.Time
	lastDirectResult connectionResult
	directFailures   [telegramDirectFailureMin]time.Time
	slow             slowTrack
	dnsLogged        time.Time
	noSuchNameAt     time.Time // newest direct lookup that found no such name
	carried          bool      // a connection to this group has opened
	settling         int       // first dials in progress
	appOnly          bool      // an app group of the tunnel-only kind
	conns            int       // connections opened, counted for app groups
}

// bare says the group has no probes and no route memory: other IP literals
// and the subscription's app groups.
func (g *group) bare() bool { return g.kind == kindOther || g.kind == kindApp }

func (g *group) appConns() int {
	if g.kind == kindApp {
		return g.conns
	}
	return 0
}

// viaLocked is the route type behind the tunnel while the group uses it.
func (g *group) viaLocked() string {
	if g.route != RouteTunnel && !g.carriedByTunnelLocked() {
		return ""
	}
	return g.via
}

// carriedByTunnelLocked is true for an app group that prefers direct while a
// connection of it runs through the tunnel (the delayed tunnel dial won).
func (g *group) carriedByTunnelLocked() bool {
	return g.kind == kindApp && g.via != ""
}

// shownRouteLocked is the route a status shows for g: the tunnel while it
// carries one of an app group's connections.
func (g *group) shownRouteLocked() Route {
	if g.carriedByTunnelLocked() {
		return RouteTunnel
	}
	return g.route
}

func newGroup(name string, kind groupKind, route Route, clock ...func() time.Time) *group {
	now := time.Now
	if len(clock) > 0 {
		now = clock[0]
	}
	var ordinal uint64
	if kind == kindRelay {
		ordinal = relayOrdinal.Add(1)
	}
	return &group{name: name, kind: kind, ordinal: ordinal, route: route, routeSince: now(),
		hosts: map[string]hostSeen{}, ports: map[string]string{}, state: "unknown"}
}

const (
	// maxTelegramHosts bounds the destinations remembered for the Telegram group.
	maxTelegramHosts = 32
	// maxRelayGroups bounds the relays tracked at once; the least recently
	// used one without connections or first dials goes first. The limit is
	// soft: groups in use are never dropped.
	maxRelayGroups = 32
	// maxRelayProbes bounds the unpinned relay groups one monitor round
	// probes (one TLS handshake each). Rounds are at least minProbeGap apart,
	// so at most 6 rounds a minute give 48 relay probes a minute however many
	// groups there are: the same worst case as the old limit of 8 groups
	// probed every round. Pinned groups are probed on top of the budget.
	// Over budget, groups in trouble go first, then groups in use, then the
	// least recently probed; relayFairProbes of the slots always go to the
	// least recently probed so a healthy group is never starved.
	maxRelayProbes  = 8
	relayFairProbes = 2
	// evictLogGap is the least time between two "relay group evicted" lines.
	evictLogGap = time.Minute
)

// way is how a route dials; a nil dial means the route isn't set up here.
type way struct {
	dial    dialFunc
	timeout time.Duration
}

// soar tuning: query names start short and soar grows them to the 253
// maximum; a wider per-path window. Config.SafeQName overrides the start.
const (
	soarSafeQName  = 101
	soarPathWindow = 64
)

// Timeouts and the monitor's hysteresis.
const (
	handshakeTimeout      = 30 * time.Second
	maxConnections        = 256
	maxPendingHandshakes  = 32
	maxForwardConnections = 64 // across all forwards, so they cannot starve the SOCKS listener
	directDialTimeout     = 8 * time.Second
	tunnelDialTimeout     = 60 * time.Second
	probeTimeout          = 6 * time.Second
	tunnelProbeTimeout    = 30 * time.Second // a cold soar session needs its hellos first
	minProbeGap           = 10 * time.Second
	blockedAfter          = 2 // consecutive probes showing direct access filtered before switching
	recoveredAfter        = 3 // consecutive successful direct probes before switching back
	maxProbedRelays       = 4
	suspiciousLifetime    = 20 * time.Second
	interceptProbeTimeout = 800 * time.Millisecond
	suspiciousBytes       = 512
	// canaryStagger is how long one canary gets before the next one starts
	// alongside it (they run one at a time; see probeCanaries).
	canaryStagger = 2 * time.Second
	// refFresh is how long a reference verdict is reused.
	refFresh = 10 * time.Minute
	// refGrace is how long the old verdict stays in use while a new pass runs.
	refGrace = 2 * time.Minute
	// maxReferences bounds the dials of one reference pass.
	maxReferences = 8
)

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Tunnel is a running local proxy.
type Tunnel struct {
	others       otherTracker
	subs         *subscriptionRuntime
	cfg          Config
	resolvers    []string // the paths handed to soar (IPv6 dropped without a route)
	ln           net.Listener
	forwards     []forwardListener
	forwardConns int
	client       soarClient
	log          *eventLog
	ctx          context.Context
	cancel       context.CancelFunc
	kick         chan struct{}
	wg           sync.WaitGroup

	// Swappable for tests. ways[RouteSmart] is set while a strategy works;
	// guarded by mu.
	ways       [numRoutes]way
	strategies []strategy
	// ordered is strategies in rating order for this network, cached by
	// the rating version and day; guarded by mu.
	ordered    []strategy
	orderSrc   []string
	orderFirst string
	orderLogAt time.Time
	orderVer   uint64
	orderDay   int32
	ratingOnce sync.Once
	ratingKey  string
	smartProbe func(ctx context.Context, dial dialFunc, hostport, sni string) error // nil: probeTLSVia
	probeTLS   func(ctx context.Context, hostport, sni string) error
	// probeTunnel is probeTLS through the tunnel. established reports a live
	// soar session: only then does a relay failing through the tunnel prove
	// the relay is down (see confirmViaTunnel).
	probeTunnel func(ctx context.Context, hostport, sni string) error
	established func() bool
	// The Telegram group's probes (telegram.go), directly and through the tunnel.
	probeMT       func(ctx context.Context, hostport string) error
	probeMTTunnel func(ctx context.Context, hostport string) error
	ipv6Route     func() bool // nil: hasIPv6Route
	now           func() time.Time
	previous      *lastNetwork

	mu          sync.Mutex
	mode        string
	only        string            // route type or ID the tunnel is limited to, with mode always
	relays      map[string]*group // by host name
	apps        *appSet
	appGroups   map[string]*group // by label
	telegram    *group
	other       *group
	routeGen    atomic.Int64      // bumped on every route change, for the shell to nudge the core
	urgent      atomic.Bool       // the next probe skips minProbeGap (Recheck)
	intercepted bool              // this network redirects port-53 traffic (see intercept.go)
	dnsEgress   string            // masked address, if learned
	clients     map[net.Conn]bool // true until the SOCKS handshake finishes
	pending     int
	conns       map[*tracked]struct{}
	lastProbe   time.Time // the monitor's last round
	// Relay group eviction: total, since the last log line, and when it was written.
	evictions, evictedUnlogged int
	evictLogAt                 time.Time
	// Test overrides of maxRelayGroups and maxRelayProbes; zero means the constants.
	groupLimit, probeBudget int
	lastCanary              string // the canary that answered last; tried first next time
	lastRef                 string // the reference that answered last; tried first next time
	// The cached reference verdict (see refreshReferences); refGen is bumped to drop it.
	refSet, refLimited, refRunning bool
	refAt                          time.Time
	refLogged, refLoggedLimited    bool      // the last verdict written to the event log
	canaryAt                       time.Time // last canary round that answered; zero after one that did not
	refGen                         int
	refCancel                      context.CancelFunc // stops the pass in flight
	strategy                       *strategy          // the smart route's working strategy, if any
	stats                          [numRoutes]routeStats
	// started, health, healthGood and healthSince back Status.Health.
	started     time.Time
	health      Health
	healthGood  time.Time
	healthSince time.Time
	feedbackSeq atomic.Uint64
	helper      atomic.Pointer[HelperInfo] // read once at start; nil until then
	tunnelStall *hold
	// Bytes per route, counted as they flow: IMAP IDLE connections live for
	// hours, so totals taken at close would show nothing for them.
	upBytes   [numRoutes]atomic.Int64
	downBytes [numRoutes]atomic.Int64

	// Browser listener (browser.go).
	sites             *siteSet
	browserLn         net.Listener
	pac               []byte
	browserOpen       atomic.Int64 // browser sockets, handshake included
	siteOpen          atomic.Int64
	siteRemotes       map[net.Conn]struct{}                                                       // guarded by mu
	siteDNS           *siteDNS                                                                    // set in tests; else made on first use
	siteDataProbe     func(ctx context.Context, dial dialFunc, hostport, sni string) (int, error) // replaces probeData in tests
	siteOtherProbe    func(ctx context.Context, dial dialFunc, addr, name string) error           // replaces probeOtherName in tests
	siteDNSMu         sync.Mutex
	siteDNSBuilt      bool                 // siteDNS was made by siteResolver, not set from outside
	siteFallbackAt    time.Time            // under mu
	siteFallbackNames map[string]time.Time // under mu
	// siteAfter replaces the tunnel's head-start timer of site dials in tests.
	siteAfter    func(time.Duration) (<-chan time.Time, func())
	siteDiagLog  *siteLog
	siteDiagOnce sync.Once
	siteTotal    atomic.Int64
	siteLastOK   atomic.Int64 // unix nanoseconds of the last site reply
	freezes      freezeTracker
}

type tracked struct {
	group   *group
	route   Route
	local   net.Conn
	remote  net.Conn
	routeID string
	via     string // route type, for a tunnel connection
	opened  time.Time
	// teardown: the router closed it (shutdown, route change), not a peer.
	teardown atomic.Bool
}

// closeBoth closes both ends for the router's own reasons.
func (c *tracked) closeBoth() {
	c.teardown.Store(true)
	c.local.Close()
	c.remote.Close()
}

type routeStats struct {
	Conns  int64 `json:"conns"`
	Fails  int64 `json:"fails"`
	Stalls int64 `json:"stalls"`
	// Quiet counts connections that got no reply to a late write for a while
	// and were left open.
	Quiet int64 `json:"quiet,omitempty"`
	// Later counts connections closed after a later quiet period; they are
	// not in Fails.
	Later int64 `json:"later,omitempty"`
	// Of those in Later: LaterUnacked were closed with data still in the send
	// queue, LaterQueueUnknown with a queue that could not be read.
	LaterUnacked      int64  `json:"later_unacked,omitempty"`
	LaterQueueUnknown int64  `json:"later_queue_unknown,omitempty"`
	State             string `json:"state,omitempty"`
	Reason            string `json:"reason,omitempty"`
	Up                int64  `json:"up"`
	Down              int64  `json:"down"`
}

type probeResult struct {
	DirectHeld   bool `json:"-"`
	Stalled      bool `json:"stalled,omitempty"`
	Relays       int  `json:"relays"`
	RelayOK      int  `json:"relay_ok"`
	TelegramDCOK *int `json:"telegram_dc_ok,omitempty"` // configured DC replies for diagnostics
	NetworkOK    bool `json:"network_ok"`               // a target or canary answered directly
	CanaryOK     bool `json:"canary_ok"`
	// Canaries are needed only when no target answered directly.
	CanaryChecked bool `json:"canary_checked,omitempty"`
	// ReferenceChecked: canaries answered and references were tried;
	// NetworkLimited: none of them answered (no reference target answered).
	ReferenceChecked bool `json:"reference_checked,omitempty"`
	NetworkLimited   bool `json:"network_limited,omitempty"`
	// SmartChecked: the probe hosts were tried on the smart route (they
	// failed directly while the network was reachable); SmartOK: a strategy works.
	SmartChecked bool `json:"smart_checked,omitempty"`
	SmartOK      bool `json:"smart_ok,omitempty"`
	// SmartKnown: the strategy had worked on this network before this probe,
	// so one filtered probe is enough to switch to it.
	SmartKnown bool   `json:"smart_known,omitempty"`
	Strategy   string `json:"strategy,omitempty"`
	// Set by confirmViaTunnel: the same targets checked through the tunnel.
	TunnelChecked bool `json:"tunnel_checked,omitempty"`
	TunnelOK      bool `json:"tunnel_ok,omitempty"`

	hosts []string // the host:ports probed, most recent first
}

func (r probeResult) directOK() bool {
	if r.TelegramDCOK != nil {
		return r.RelayOK >= telegramDirectMinAnswers
	}
	return r.RelayOK > 0
}

func (r probeResult) partialTelegram() bool {
	return r.TelegramDCOK != nil && r.RelayOK > 0 && !r.directOK()
}

// Start validates cfg and starts serving SOCKS5. The tunnel starts on demand.
func Start(cfg Config) (*Tunnel, error) {
	cfg, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	tuneMemory()
	if err := validateForwards(cfg); err != nil {
		return nil, err
	}
	rawConfig := cfg
	cfg.Routes = Edited(cfg.Routes, cfg.RouteEdits)
	mode := cfg.Mode
	if routeMode(mode) {
		mode = ModeAlways
	}
	t := &Tunnel{
		cfg:    cfg,
		subs:   &subscriptionRuntime{cfg: rawConfig, updates: make(chan SubscriptionRefreshResult, 1), urgent: make(chan struct{}, 1)},
		log:    newEventLog(500),
		kick:   make(chan struct{}, 1),
		mode:   mode,
		conns:  map[*tracked]struct{}{},
		relays: map[string]*group{},
		apps:   newAppSet(cfg.AppGroups()),

		appGroups:   map[string]*group{},
		siteRemotes: map[net.Conn]struct{}{},
	}
	t.log.now = t.timeNow
	t.telegram = t.newGroup("telegram", kindTelegram, initialRoute(mode))
	t.other = t.newGroup("other", kindOther, initialRoute(mode))
	t.ctx, t.cancel = context.WithCancel(context.Background())
	var skipped6, skippedPrivate int
	if cfg.Zone != "" {
		key, _ := base64.StdEncoding.DecodeString(cfg.Key)
		var resolvers []string
		resolvers, skippedPrivate = withoutForeignPrivate(cfg.Effective(), cfg.SystemResolvers)
		resolvers = ipv4First(resolvers)
		// On a network that redirects port 53, lead with the DoT paths.
		t.intercepted = detectInterception(context.Background(), interceptProbeTimeout)
		if t.intercepted {
			resolvers = dotFirst(resolvers)
		}
		if !t.hasIPv6Route() {
			// Without an IPv6 route these paths can only fail. A network change
			// restarts the tunnel and re-checks.
			resolvers, skipped6 = withoutIPv6(resolvers)
		}
		probe := newIPv6Probe(t.hasIPv6Route)
		t.client = newLazySoar(soar.Config{
			Zone:          cfg.Zone,
			ServerKey:     ed25519.PublicKey(key),
			Resolvers:     resolvers,
			TCP:           "auto",
			SafeQName:     cmp.Or(cfg.SafeQName, soarSafeQName),
			MaxPathWindow: soarPathWindow,
			ListenPacket:  soarListenPacket(probe),
			DialTCP:       soarDialTCP(probe),
			StreamOnly:    isDoT, // DoT resolvers get their TCP (TLS) path at once, no doomed UDP probe
			Logger:        slog.New(&logHandler{log: t.log}),
		})
		t.resolvers = resolvers
	}
	if cfg.My != "" && len(cfg.Routes) == 0 && cfg.Zone != "" {
		// A v1 link's soar route joins My in the pool.
		cfg.Routes = legacyRoutes(cfg)
	}
	for _, id := range cfg.Unsupported {
		t.log.add("route %s: not supported by this version, left out", id)
	}
	if len(cfg.Routes) > 0 || cfg.My != "" {
		t.client, err = newRoutePool(cfg)
		if err != nil {
			return nil, err
		}
	}
	if mode != cfg.Mode && !t.restrict(cfg.Mode) {
		// The chosen route is no longer installed: back to auto.
		t.mode = ModeAuto
		t.telegram = t.newGroup("telegram", kindTelegram, RouteDirect)
		t.other = t.newGroup("other", kindOther, RouteDirect)
	}
	d := &net.Dialer{Timeout: directDialTimeout}
	t.ways[RouteDirect] = way{d.DialContext, directDialTimeout}
	if cfg.SmartOff {
		t.log.add("smart strategies: disabled by user")
	} else {
		t.strategies = smartStrategies()
		t.useKnownStrategy()
	}
	t.probeTLS = probeTLS
	t.probeMT = probeMTProto
	if t.client != nil {
		t.ways[RouteTunnel] = way{t.client.DialContext, tunnelDialTimeout}
		probeDial := t.ways[RouteTunnel].dial
		if p, ok := t.client.(*routePool); ok {
			probeDial = p.probeDialContext
		}
		t.probeTunnel = func(ctx context.Context, hostport, sni string) error {
			return probeTLSVia(ctx, probeDial, hostport, sni)
		}
		t.probeMTTunnel = func(ctx context.Context, hostport string) error {
			return probeMTProtoVia(ctx, probeDial, hostport)
		}
		t.established = t.client.Established
	}
	if t.mode == ModeAuto {
		t.telegram.route = t.autoRouteLocked(t.telegram)
	} else {
		rememberTunnel(t.cfg, t.telegram.name, t.telegram.route == RouteTunnel, t.timeNow())
	}

	ln, retried, err := listenProxy(cfg.Listen, 5*time.Second)
	if err != nil {
		if t.client != nil {
			t.client.Close()
		}
		return nil, err
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok {
		for _, f := range cfg.Forwards {
			if _, port, _ := net.SplitHostPort(f.Listen); port == strconv.Itoa(tcp.Port) && (tcp.IP.IsUnspecified() || tcp.IP.IsLoopback()) {
				ln.Close()
				if t.client != nil {
					t.client.Close()
				}
				return nil, errors.New("a forward listens where the SOCKS listener is")
			}
		}
	}
	if cfg.My != "" && pointsAt(cfg.My, ln.Addr()) {
		ln.Close()
		t.client.Close()
		return nil, errors.New("my route points at this proxy")
	}
	if retried {
		t.log.add("proxy listen: retried busy port")
	}
	t.ln = ln
	t.started = t.timeNow()
	t.useProbeTargets()
	if t.client == nil {
		t.log.add("started: mode=%s, no tunnel (no link)", cfg.Mode)
	} else {
		t.log.add("started: mode=%s resolvers=%d (network %d, operator %s +%d) soar=%s", cfg.Mode, len(t.resolvers),
			len(cfg.SystemResolvers), cfg.Operator, len(OperatorResolvers[cfg.Operator]), SoarVersion())
	}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		t.readHelper()
	}()
	if skipped6 > 0 {
		t.log.add("no IPv6 route: skipped %d IPv6 resolvers", skipped6)
	}
	if t.intercepted {
		t.log.add("this network intercepts DNS (port 53): plain-DNS paths all reach one resolver; DoT paths moved first")
		go t.learnDNSEgress()
	}
	if skippedPrivate > 0 {
		t.log.add("skipped %d private-address resolvers this network did not hand out", skippedPrivate)
	}
	if pool, ok := t.client.(*routePool); ok {
		pool.log = t.log
		for _, id := range pool.badKeys {
			t.log.add("route %s: its exit key cannot be used, left out", id)
		}
		pool.now = t.timeNow
		pool.memoryConfig = func() Config { return t.cfg }
		if len(rawConfig.Subscriptions) > 0 {
			pool.onFailure = t.requestSubscriptionRefresh
		}
	}
	t.startForwards()
	t.startBrowser()
	t.warmTunnel()
	t.settleHealth()
	t.wg.Add(3)
	go t.serve()
	go t.monitor()
	go t.monitorHealth()
	if len(rawConfig.Subscriptions) > 0 {
		t.wg.Add(1)
		go t.subscriptionLoop()
	}
	return t, nil
}

// warmTunnel makes one request when a group starts on the tunnel.
func (t *Tunnel) warmTunnel() {
	t.mu.Lock()
	var target string
	var selected *group
	for _, g := range t.groupsLocked() {
		if g == nil || g.route != RouteTunnel {
			continue
		}
		selected = g
		hosts := t.targetsLocked(g)
		if !t.cfg.TunnelIPv6 {
			hosts, _ = withoutIPv6(hosts)
		}
		hosts = tunnelTargets(g, hosts)
		if len(hosts) > 0 {
			target = hosts[0]
			break
		}
	}
	if selected != nil && target == "" && len(t.cfg.Canaries) > 0 {
		target = t.cfg.Canaries[0]
		selected = t.newGroup("", kindRelay, RouteTunnel)
	}
	t.mu.Unlock()
	if target == "" || t.probeTunnel == nil || t.client == nil {
		return
	}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		ctx, cancel := context.WithTimeout(t.ctx, tunnelProbeTimeout)
		defer cancel()
		t.probeHost(ctx, selected, true, target)
	}()
}

func (t *Tunnel) timeNow() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// useProbeTargets makes a pinned relay group for each of cfg.ProbeTargets.
func (t *Tunnel) useProbeTargets() {
	if len(t.cfg.ProbeTargets) == 0 {
		return
	}
	for _, hp := range t.cfg.ProbeTargets {
		host, port, err := net.SplitHostPort(hp)
		if err != nil || net.ParseIP(host) != nil {
			continue
		}
		g := t.relayLocked(host)
		g.pinned = true
		g.hostSeq++
		g.hosts[g.name] = hostSeen{at: t.timeNow(), seq: g.hostSeq}
		g.ports[g.name] = port
	}
	t.log.add("probing fixed hosts: %s", strings.Join(t.cfg.ProbeTargets, ", "))
}

// relayLocked returns host's relay group, making it on first use and
// dropping the least recently used unpinned relay without connections when
// there are too many. Caller holds t.mu.
func (t *Tunnel) relayLocked(host string) *group {
	host = strings.ToLower(host)
	if g := t.relays[host]; g != nil {
		return g
	}
	g := t.newGroup(host, kindRelay, initialRoute(t.mode))
	g.seen = true
	if t.mode == ModeAuto {
		g.route = t.autoRouteLocked(g)
	} else {
		rememberTunnel(t.cfg, g.name, g.route == RouteTunnel, t.timeNow())
	}
	t.relays[host] = g
	for len(t.relays) > t.relayLimit() {
		var oldest *group
		for _, r := range t.relays {
			if r == g || r.pinned || r.settling > 0 || t.hasConnsLocked(r) {
				continue
			}
			if oldest == nil || r.used.Before(oldest.used) {
				oldest = r
			}
		}
		if oldest == nil {
			break
		}
		delete(t.relays, oldest.name)
		t.noteEvictionLocked(oldest.name)
	}
	return g
}

// noteEvictionLocked counts an evicted relay group and logs at most one line
// per evictLogGap, with the number evicted since the previous line. Caller
// holds t.mu.
func (t *Tunnel) noteEvictionLocked(name string) {
	t.evictions++
	t.evictedUnlogged++
	now := t.timeNow()
	if !t.evictLogAt.IsZero() && now.Sub(t.evictLogAt) < evictLogGap {
		return
	}
	t.evictLogAt = now
	t.log.addAt(now, "relay group evicted: %s, %d groups (%d evicted since the last line)",
		name, len(t.relays), t.evictedUnlogged)
	t.evictedUnlogged = 0
}

// limitRelayProbesLocked trims groups to the probe budget: all non-relay and
// pinned groups, and at most the budget of the other relay groups that have
// probe hosts, chosen as described at maxRelayProbes. Caller holds t.mu.
func (t *Tunnel) limitRelayProbesLocked(groups []*group) []*group {
	budget := t.probeBudget
	if budget <= 0 {
		budget = maxRelayProbes
	}
	var keep, cand []*group
	for _, g := range groups {
		if g == nil || g.kind != kindRelay || g.pinned || len(t.targetsLocked(g)) == 0 {
			keep = append(keep, g)
			continue
		}
		cand = append(cand, g)
	}
	if len(cand) <= budget {
		return groups
	}
	busy := map[*group]bool{}
	for c := range t.conns {
		busy[c.group] = true
	}
	tier := func(g *group) int {
		switch {
		case g.route != RouteDirect || g.state == "offline" || g.state == stateRelaysDown || g.failStreak > 0:
			return 0
		case g.settling > 0 || busy[g]:
			return 1
		}
		return 2
	}
	older := func(a, b *group) int {
		switch {
		case a.lastProbe.Equal(b.lastProbe):
			return 0
		case a.lastProbe.Before(b.lastProbe):
			return -1
		}
		return 1
	}
	byAge := slices.Clone(cand) // cand is in name order, so ties are stable
	slices.SortStableFunc(byAge, older)
	byTier := slices.Clone(cand)
	slices.SortStableFunc(byTier, func(a, b *group) int {
		if d := tier(a) - tier(b); d != 0 {
			return d
		}
		return older(a, b)
	})
	fair := min(relayFairProbes, budget)
	chosen := map[*group]bool{}
	for _, g := range byTier {
		if len(chosen) == budget-fair {
			break
		}
		chosen[g] = true
	}
	for _, g := range byAge {
		if len(chosen) == budget {
			break
		}
		chosen[g] = true
	}
	for _, g := range cand {
		if chosen[g] {
			keep = append(keep, g)
		}
	}
	return keep
}

func (t *Tunnel) relayLimit() int {
	if t.groupLimit > 0 {
		return t.groupLimit
	}
	return maxRelayGroups
}

func (t *Tunnel) hasConnsLocked(g *group) bool {
	for c := range t.conns {
		if c.group == g {
			return true
		}
	}
	return false
}

// kindOf classifies a CONNECT destination: Telegram's addresses, other IP
// literals, or a relay by host name.
func kindOf(addr string) groupKind {
	host, _, err := net.SplitHostPort(addr)
	switch {
	case err != nil:
		return kindOther
	case isTelegram(host):
		return kindTelegram
	case net.ParseIP(host) != nil:
		return kindOther
	default:
		return kindRelay
	}
}

// groupForLocked returns addr's group, making a relay's on first use.
// Caller holds t.mu.
func (t *Tunnel) groupForLocked(addr string) *group {
	k := kindOf(addr)
	if k != kindTelegram {
		if g := t.appGroupLocked(addr); g != nil {
			return g
		}
	}
	switch k {
	case kindTelegram:
		return t.telegram
	case kindRelay:
		host, _, _ := net.SplitHostPort(addr)
		return t.relayLocked(host)
	default:
		return t.other
	}
}

// listedSiteLocked is the site-list entry for a SOCKS destination by name,
// unless an app group claims it: a subscription's site on port 80 or 443, one
// of the user's own sites on any port. IPs and unlisted names give nil.
// Caller holds t.mu.
func (t *Tunnel) listedSiteLocked(addr string) (*siteEntry, string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || kindOf(addr) != kindRelay {
		return nil, ""
	}
	entry := t.sites.match(host)
	if entry == nil || !entry.own && port != "443" && port != "80" || t.appGroupLocked(addr) != nil {
		return nil, ""
	}
	return entry, host
}

// appGroupLocked returns the app group addr belongs to, making it on first
// use; nil when addr is in none. With the tunnel switched off the app groups
// do not apply. Caller holds t.mu.
func (t *Tunnel) appGroupLocked(addr string) *group {
	if t.mode == ModeOff {
		return nil
	}
	rule := t.apps.match(addr)
	if rule == nil {
		return nil
	}
	g := t.appGroups[rule.label]
	if g == nil {
		g = t.newGroup("app:"+rule.label, kindApp, initialRoute(t.mode))
		g.appOnly = rule.only
		if t.mode == ModeAuto {
			g.route = t.autoRouteLocked(g)
		}
		t.appGroups[rule.label] = g
	}
	return g
}

// groupsLocked lists every group: Telegram, other, the app groups by label,
// then the relays by name. Caller holds t.mu.
func (t *Tunnel) groupsLocked() []*group {
	out := []*group{t.telegram, t.other}
	labels := make([]string, 0, len(t.appGroups))
	for l := range t.appGroups {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	for _, l := range labels {
		out = append(out, t.appGroups[l])
	}
	names := make([]string, 0, len(t.relays))
	for n := range t.relays {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, t.relays[n])
	}
	return out
}

// autoRouteLocked chooses the initial auto route. Caller holds t.mu.
func (t *Tunnel) autoRouteLocked(g *group) Route {
	if g.appOnly && t.mode == ModeAuto && t.ways[RouteTunnel].dial != nil {
		return RouteTunnel
	}
	if t.mode != ModeAuto || g.bare() {
		return RouteDirect
	}
	if route, held := t.restoreGroupHoldLocked(g); held {
		g.state, g.failStreak = "blocked", blockedAfter
		rememberTunnel(t.cfg, g.name, route == RouteTunnel, t.timeNow())
		return route
	}
	if t.previous == nil {
		last := previousNetwork(t.cfg)
		t.previous = &last
	}
	now := t.timeNow()
	if t.ways[RouteTunnel].dial == nil {
		rememberTunnel(t.cfg, g.name, false, now)
		return RouteDirect
	}
	blocked, clean := knownNetworkGroup(t.cfg, g.name, now)
	inherited := !blocked && !clean &&
		now.Sub(t.previous.At) >= 0 && now.Sub(t.previous.At) < previousNetworkMemory &&
		t.previous.Groups[groupKey(g.name)]
	route := RouteDirect
	if blocked || inherited {
		g.state, g.failStreak = "blocked", blockedAfter
		if inherited && t.previous.Network == networkKey(t.cfg) {
			t.log.add("%s: previous run used the tunnel: starting there", g.historyUnit())
		} else if inherited {
			t.log.add("%s: previous network used the tunnel: starting there", g.historyUnit())
		} else {
			t.log.add("%s used the tunnel on this network before: starting there", g.historyUnit())
		}
		route = RouteTunnel
	}
	rememberTunnel(t.cfg, g.name, route == RouteTunnel, now)
	return route
}

func initialRoute(mode string) Route {
	if mode == ModeAlways {
		return RouteTunnel
	}
	return RouteDirect
}

// learnDNSEgress checks whether the intercepting resolver can be identified.
func (t *Tunnel) learnDNSEgress() {
	ctx, cancel := context.WithTimeout(t.ctx, 4*time.Second)
	defer cancel()
	_, err := dnsResolverEgress(ctx, "77.88.8.8:53")
	if err != nil {
		t.log.add("DNS interceptor not identified: %v", err)
		return
	}
	t.mu.Lock()
	t.dnsEgress = reporttext.Address
	t.mu.Unlock()
	t.log.add("DNS queries on this network are answered via %s", reporttext.Address)
}

// RouteGen counts route changes, so an embedding app can make its clients
// reconnect at once.
func (t *Tunnel) RouteGen() int64 { return t.routeGen.Load() }

// Addr is the SOCKS5 listen address.
func (t *Tunnel) Addr() string { return t.ln.Addr().String() }

// Close stops serving and drops every connection.
func (t *Tunnel) Close() {
	t.cancel()
	t.ln.Close()
	if t.browserLn != nil {
		t.browserLn.Close()
	}
	t.mu.Lock()
	for i := range t.forwards {
		f := &t.forwards[i]
		if f.ln != nil {
			f.ln.Close()
		}
		f.status.Up = false
	}
	var locals []net.Conn
	for c := range t.clients {
		locals = append(locals, c)
	}
	var all []*tracked
	for c := range t.conns {
		all = append(all, c)
	}
	for c := range t.siteRemotes {
		locals = append(locals, c)
	}
	t.mu.Unlock()
	for _, c := range locals {
		c.Close()
	}
	for _, c := range all {
		c.closeBoth()
	}
	if t.client != nil {
		t.client.Close()
	}
	t.wg.Wait()
	flushRatings(t.cfg.StateFile)
	flushKnownState(t.cfg.StateFile)
}

// restrict limits the tunnel to a type or route ID ("" = all).
func (t *Tunnel) restrict(kind string) bool {
	ok := false
	switch c := t.client.(type) {
	case nil:
		ok = kind == ""
	case *routePool:
		ok = c.restrict(kind)
	default: // a link without a route list: one soar route
		ok = kind == "" || kind == "soar" || kind == "route:legacy-dns"
	}
	if ok {
		t.mu.Lock()
		t.only = kind
		t.mu.Unlock()
	}
	return ok
}

// SetMode switches between auto, always and off, or forces the tunnel
// through one route type or installed route ID.
func (t *Tunnel) SetMode(mode string) error {
	t.mu.Lock()
	previous := t.only
	t.mu.Unlock()
	kind := ""
	switch mode {
	case ModeAuto, ModeAlways, ModeOff:
	default:
		if !routeMode(mode) {
			return errors.New("unknown mode " + mode)
		}
		kind, mode = mode, ModeAlways
	}
	if !t.restrict(kind) {
		return errors.New("no " + kind + " route configured")
	}
	t.mu.Lock()
	t.mode = mode
	t.dropVerdictLocked()
	if previous != kind {
		t.routeGen.Add(1)
		for c := range t.conns {
			if c.route == RouteTunnel {
				c.closeBoth()
			}
		}
	}
	if mode == ModeAlways && t.ways[RouteTunnel].dial == nil {
		mode = ModeAuto
		t.mode = mode
	}
	for _, g := range t.groupsLocked() {
		g.failStreak, g.okStreak = 0, 0
		if mode != ModeAuto {
			g.slow = slowTrack{}
		}
		switch mode {
		case ModeAlways:
			t.setRouteLocked(g, RouteTunnel, "mode always")
		case ModeOff:
			t.setRouteLocked(g, RouteDirect, "mode off")
		case ModeAuto:
			// Start auto from direct, or from the tunnel where it was needed
			// on this network; the monitor moves the group if needed.
			t.setRouteLocked(g, t.autoRouteLocked(g), "mode auto")
		}
	}
	if kind != "" && t.mode == ModeAlways {
		// From one route type to another the groups stay on the tunnel, so
		// close what went through another type: apps reconnect through this one.
		for c := range t.conns {
			if c.route == RouteTunnel && c.via != kind {
				c.closeBoth()
			}
		}
		for _, g := range t.groupsLocked() {
			if g.via != kind {
				g.via = ""
			}
		}
	}
	shown := cmp.Or(t.only, t.mode)
	t.mu.Unlock()
	t.log.add("mode set to %s", shown)
	t.kickProbe()
	return nil
}

// Recheck probes at once, without the usual minimum gap between probes:
// the user asked for it ("Check now").
func (t *Tunnel) Recheck() {
	t.urgent.Store(true)
	t.kickProbe()
}

// NetworkChanged asks for an immediate re-check. The streaks are kept: some
// platforms report spurious changes, and a real network switch restarts the
// tunnel anyway.
func (t *Tunnel) NetworkChanged() {
	t.sites.resetMemory()
	t.rebuildSiteResolver()
	if p, ok := t.client.(*routePool); ok {
		p.resetIPv6()
		p.resetDirect()
		p.resetTransports()
		p.noteNetworkChange()
	}
	t.dropVerdict()
	t.kickProbe()
}

func (t *Tunnel) kickProbe() {
	select {
	case t.kick <- struct{}{}:
	default:
	}
}

// setRouteLocked changes g's route and closes g's connections on other
// routes, so clients reconnect over the new route at once. Caller holds t.mu.
// updateViaLocked shows the route type of g's newest open tunnel
// connection, or none once they are all closed. Caller holds t.mu.
func (t *Tunnel) updateViaLocked(g *group) {
	var newest *tracked
	for c := range t.conns {
		if c.group == g && c.route == RouteTunnel && (newest == nil || c.opened.After(newest.opened)) {
			newest = c
		}
	}
	g.via = ""
	if newest != nil {
		g.via, g.routeID = newest.via, newest.routeID
	}
}

// viaOf is the route type a tunnel connection went through; a link
// without a route list has only soar.
func (t *Tunnel) viaOf(remote net.Conn) string {
	if v := connVia(remote); v != "" {
		return v
	}
	if t.cfg.Zone != "" {
		return "soar"
	}
	return ""
}

func (t *Tunnel) setRouteLocked(g *group, r Route, reason string) {
	if r == g.route {
		return
	}
	old := g.route
	g.route = r
	g.routeID = ""
	t.rememberGroupHoldLocked(g)
	if !g.bare() && (old == RouteTunnel || r == RouteTunnel) {
		rememberTunnel(t.cfg, g.name, r == RouteTunnel, t.timeNow())
	}
	g.routeSince = t.timeNow()
	g.tunnelFails = 0
	t.routeGen.Add(1)
	t.log.add("%s route %s -> %s (%s)", g.historyUnit(), old, r, reason)
	for c := range t.conns {
		if c.group == g && c.route != r {
			// Close only wakes the pipes; their cleanup takes t.mu after we release it.
			c.closeBoth()
		}
	}
}

func (t *Tunnel) serve() {
	t.serveListener(t.ln, -1)
}

func (t *Tunnel) serveListener(ln net.Listener, forward int) {
	defer t.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			if t.ctx.Err() != nil {
				return
			}
			t.log.add("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		t.mu.Lock()
		if t.ctx.Err() != nil || len(t.clients) >= maxConnections || (forward < 0 && t.pending >= maxPendingHandshakes) ||
			(forward >= 0 && t.forwardConns >= maxForwardConnections) {
			t.mu.Unlock()
			c.Close()
			continue
		}
		if t.clients == nil {
			t.clients = make(map[net.Conn]bool)
		}
		t.clients[c] = forward < 0
		if forward < 0 {
			t.pending++
		} else {
			t.forwardConns++
			t.forwards[forward].status.Conns++
		}
		t.wg.Add(1)
		t.mu.Unlock()
		go func() {
			defer t.wg.Done()
			defer func() {
				t.mu.Lock()
				if t.clients[c] {
					t.pending--
				}
				if forward >= 0 {
					t.forwardConns--
				}
				delete(t.clients, c)
				t.mu.Unlock()
			}()
			if forward < 0 {
				t.handle(c)
			} else {
				defer c.Close()
				t.connect(c, t.cfg.Forwards[forward].Target, false, forward)
			}
		}()
	}
}

func (t *Tunnel) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	addr, iso, err := socksHandshakeIso(c, t.cfg.User, t.cfg.Pass, t.cfg.PassSep)
	if err != nil {
		t.log.add("socks: %v", err)
		return
	}
	c.SetDeadline(time.Time{})
	if iso != "" {
		t.connectIso(c, addr, iso)
		return
	}
	t.connect(c, addr, true)
}

func (t *Tunnel) connect(c net.Conn, addr string, socks bool, forward ...int) {
	t.connectWith(c, addr, "", socks, forward...)
}

// connectIso is connect for an app connection with an isolation id.
func (t *Tunnel) connectIso(c net.Conn, addr, iso string) {
	t.connectWith(c, addr, iso, true)
}

func (t *Tunnel) connectWith(c net.Conn, addr, iso string, socks bool, forward ...int) {
	t.mu.Lock()
	if t.clients[c] {
		t.clients[c] = false
		t.pending--
	}
	if socks && len(forward) == 0 && !(iso != "" && t.only == "my") {
		// A listed name on a web port, or an own site on any port, goes the
		// site way: no group, no probe, no stall statistic. Telegram (IP
		// only) and app groups come first.
		// Isolated connections pinned to the my route never leave it.
		if entry, host := t.listedSiteLocked(addr); entry != nil {
			t.mu.Unlock()
			t.connectSite(c, entry, host, addr, true, iso)
			return
		}
	}
	g := t.groupForLocked(addr)
	settle := g.kind == kindRelay && !g.carried
	if settle {
		g.used = t.timeNow()
		g.settling++
	}
	t.mu.Unlock()
	if !settle {
		t.learn(g, addr)
	}

	started := t.timeNow()
	remote, route, err := t.dialWithHistoryCtx(withIsolation(t.ctx, iso), g, addr, socks)
	if settle {
		t.settleRelay(g, addr, err, started)
	}
	if socks {
		c.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	}
	if err != nil {
		if g.kind == kindOther {
			t.recordOther(addr, otherOutcomeOf(err))
		}
		if len(forward) > 0 {
			t.logForwardDialFailure(forward[0], g, err)
		}
		if errors.Is(err, errNoIPv6Route) {
			if socks {
				socksReply(c, repNetworkUnreachable)
			}
			return
		}
		t.mu.Lock()
		t.stats[route].Fails++
		if route == RouteTunnel && !errors.Is(err, errDestinationRefused) && !errors.Is(err, errIsolationRefused) {
			g.tunnelFails++
		}
		t.mu.Unlock()
		if socks {
			t.log.add("%s dial %s failed: %v", route, logDest(g, addr), logErr(g, addr, err))
			socksReply(c, repHostUnreachable)
		}
		return
	}
	defer remote.Close()
	if len(forward) > 0 {
		t.mu.Lock()
		now := t.timeNow().UTC()
		t.forwards[forward[0]].status.LastConn = &now
		t.mu.Unlock()
	}
	if socks {
		if err := socksReply(c, repSucceeded); err != nil {
			return
		}
		c.SetDeadline(time.Time{})
	}

	trackedRemote := remote
	if tc, ok := remote.(*trialConn); ok {
		tc.local = c
		trackedRemote = tc.Conn.(*responseWatch).Conn
	}
	tr := &tracked{group: g, route: route, local: c, remote: trackedRemote, opened: time.Now()}
	t.mu.Lock()
	if t.ctx.Err() != nil {
		t.mu.Unlock()
		return
	}
	t.conns[tr] = struct{}{}
	t.stats[route].Conns++
	g.conns++
	if route == RouteTunnel {
		tr.via = t.viaOf(remote)
		tr.routeID = connRouteID(remote)
		g.via, g.routeID = tr.via, tr.routeID
	}
	t.mu.Unlock()

	start := time.Now()
	var up, down atomic.Int64
	raw := remote
	key := fmt.Sprint(t.feedbackSeq.Add(1))
	if route == RouteTunnel {
		key = addr
	}
	var firstEnd atomic.Int32        // 1: the client's side ended first, 2: the server's
	var plainEnded, plainDone func() // plain-start: the server closed first; the pipes are done
	var note func(otherOutcome)
	if tc, trial := raw.(*trialConn); trial {
		if plainStartRoute(g, addr, route) {
			w := tc.Conn.(*responseWatch)
			w.deferSuccess = true
			plainEnded, plainDone = t.plainStartWatch(w, &up, &down, start, &firstEnd, &tr.teardown, func() { tc.finish(false) }, func() {
				if plainCutHook != nil {
					plainCutHook(tc)
				}
				tc.finish(true)
			})
		}
	} else {
		var noted atomic.Bool
		note = func(o otherOutcome) {
			if g.kind == kindOther && noted.CompareAndSwap(false, true) {
				t.recordOther(addr, o)
			}
		}
		var kept atomic.Bool
		var watcher *responseWatch
		lateNote := func() string {
			age, sent, got := time.Since(start), up.Load(), down.Load()
			if watcher == nil {
				return fmt.Sprintf(" after %s, to server %d B, from server %d B", age.Round(time.Second), sent, got)
			}
			read, write := watcher.quiet()
			note := fmt.Sprintf(" after %s, last reply %s ago, last write %s ago, to server %d B, from server %d B", age.Round(time.Second), read.Round(time.Second), write.Round(time.Second), sent, got)
			if size, gap, ok := watcher.lastWriteInfo(); ok {
				note += fmt.Sprintf(", last write %d B", size)
				if gap > 0 {
					note += fmt.Sprintf(", %d ms after the last read", gap.Milliseconds())
				}
			}
			return note
		}
		plain := plainStartRoute(g, addr, route)
		// settled: the connection counted as ok or as a cut, whichever came first.
		var settled atomic.Bool
		okFn := func() {
			if plain && !settled.CompareAndSwap(false, true) {
				return
			}
			note(otherOK)
			poolFeedback(raw, false)
			t.connectionFeedbackVia(g, route, key, connectionRoute(raw, route), false)
		}
		// pendingTLS: a young, small plain-start connection that has not shown TLS yet.
		okDelay := plainStartOKDelay
		pendingTLS := func() bool {
			// The last write must fall in the open window; a cut is then
			// counted however long the stall periods take.
			return plain && !settled.Load() && down.Load() < plainStartMaxBytes &&
				up.Load() <= earlyFreezeUpload && time.Unix(0, watcher.lastWrite.Load()).Sub(start) < okDelay
		}
		remote = watchResponsesKeep(raw, okFn, func(first bool) {
			if pendingTLS() {
				if settled.CompareAndSwap(false, true) {
					t.plainStartCut(g, route, key, connectionRoute(raw, route))
				}
				c.Close()
				return
			}
			detail := ""
			if !first {
				detail = lateNote()
			} else {
				note(otherStalled)
			}
			poolFeedbackNote(raw, detail, true, first)
			t.connectionFeedbackNote(g, route, key, connectionRoute(raw, route), detail, true, first)
			if !first {
				t.noteLaterQueue(route, watcher.stallQueued)
			}
			c.Close()
		}, func() bool {
			age, got := time.Since(start), down.Load()
			if earlyFreeze(age, got, up.Load()) || pendingTLS() {
				return false
			}
			if kept.CompareAndSwap(false, true) {
				t.log.add("%s: no reply, connection kept open (later)%s", connectionRoute(raw, route), lateNote())
				t.mu.Lock()
				t.stats[route].Quiet++
				t.mu.Unlock()
			}
			return true
		})
		watcher, _ = remote.(*responseWatch)
		if plain {
			watcher.deferSuccess = true
			plainEnded, plainDone = t.plainStartWatch(watcher, &up, &down, start, &firstEnd, &tr.teardown, okFn,
				func() {
					if settled.CompareAndSwap(false, true) {
						t.plainStartCut(g, route, key, connectionRoute(raw, route))
					}
				})
		}
		logVerdict := stallVerdictFilter()
		watcher.decide = func(verdict string, written int64, queued int, quiet time.Duration, stuck *stuckQueue) {
			if !logVerdict(verdict) {
				return
			}
			line := stallCheckLine(connectionRoute(raw, route), verdict, written, queued, quiet)
			if stuck != nil {
				line += stuck.String()
			}
			t.log.add("%s", line)
		}
		watcher.watchFreeze(func(kb int64) {
			t.noteFreeze(freezeGroupName(g), route.String(), kb, raw, route == RouteTunnel)
			c.Close()
		})
	}
	defer remote.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pipeNotify(remote, c, &up, &t.upBytes[route], func() { firstEnd.CompareAndSwap(0, 1) })
	}()
	go func() {
		defer wg.Done()
		pipeNotify(c, remote, &down, &t.downBytes[route], func() {
			if firstEnd.CompareAndSwap(0, 2) && plainEnded != nil {
				plainEnded()
			}
		})
	}()
	wg.Wait()
	if plainDone != nil {
		plainDone()
	}
	// Closed after a request, before the first-reply timer: no reply either.
	if note != nil && up.Load() > 0 && down.Load() == 0 {
		note(otherStalled)
	}

	t.mu.Lock()
	delete(t.conns, tr)
	if route == RouteTunnel {
		t.updateViaLocked(g)
	}
	t.mu.Unlock()
	// A direct connection that died young with almost nothing received:
	// check now instead of at the next scheduled probe.
	if route == RouteDirect && time.Since(start) < suspiciousLifetime && down.Load() < suspiciousBytes {
		t.kickProbe()
	}
}

// learn marks g as used and records addr as its probe host: a relay its own
// name, Telegram the addresses it connects to (up to maxTelegramHosts).
func (t *Tunnel) learn(g *group, addr string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.timeNow()
	g.used = now
	switch g.kind {
	case kindRelay:
		if g.hostSeq == 0 {
			t.kickProbe()
		}
		g.hostSeq++
		g.hosts[g.name] = hostSeen{at: now, seq: g.hostSeq}
		g.ports[g.name] = probePort(addr)
	case kindTelegram:
		if !g.seen {
			g.seen = true
			t.kickProbe()
		}
		g.hostSeq++
		g.hosts[host] = hostSeen{at: now, seq: g.hostSeq}
		g.ports[host] = port
		for len(g.hosts) > maxTelegramHosts {
			oldest := ""
			for h, seen := range g.hosts {
				if oldest == "" || seen.at.Before(g.hosts[oldest].at) || (seen.at.Equal(g.hosts[oldest].at) && seen.seq < g.hosts[oldest].seq) {
					oldest = h
				}
			}
			delete(g.hosts, oldest)
			delete(g.ports, oldest)
		}
	}
}

// settleRelay finishes a new relay group's first dial. A name that does not
// exist and could not be reached any other way does not become a group;
// otherwise the group learns its host as usual.
func (t *Tunnel) settleRelay(g *group, addr string, err error, started time.Time) {
	t.mu.Lock()
	g.settling--
	if err == nil {
		g.carried = true
	} else if !g.carried && !g.pinned && g.settling == 0 && !g.noSuchNameAt.Before(started) && t.relays[g.name] == g && !t.hasConnsLocked(g) {
		delete(t.relays, g.name)
		t.mu.Unlock()
		return
	}
	t.mu.Unlock()
	t.learn(g, addr)
}

var errNoIPv6Route = errors.New("no IPv6 route available")

// dial opens addr on g's current route. In auto mode a failed dial falls
// through to the next usable route for this connection and triggers a probe.
// The error of the last route tried is returned for the caller to count.
func (t *Tunnel) dial(g *group, addr string) (net.Conn, Route, error) {
	return t.dialWithHistory(g, addr, true)
}

func (t *Tunnel) dialWithHistory(g *group, addr string, logFailures bool) (net.Conn, Route, error) {
	return t.dialWithHistoryCtx(t.ctx, g, addr, logFailures)
}

// dialWithHistoryCtx is dialWithHistory with a base context for the dials; it
// may carry an isolation id, which only the my route reads.
func (t *Tunnel) dialWithHistoryCtx(base context.Context, g *group, addr string, logFailures bool) (net.Conn, Route, error) {
	t.tick(t.timeNow())
	ipv6 := isIPv6Address(addr)
	localIPv6 := !ipv6 || t.hasIPv6Route()
	usable := func(r Route) bool {
		if !t.usableLocked(g, r) {
			return false
		}
		if !ipv6 {
			return true
		}
		if r == RouteTunnel {
			return t.cfg.TunnelIPv6
		}
		return localIPv6
	}
	t.mu.Lock()
	route, mode := g.route, t.mode
	if g.appOnly {
		route = RouteTunnel
	}
	if mode == ModeAuto && route != RouteTunnel && t.groupStalledLocked(g, route) {
		for n := RouteDirect; n < numRoutes; n++ {
			if usable(n) && !t.groupStalledLocked(g, n) {
				route = n
				break
			}
		}
	}
	if ipv6 && !usable(route) {
		if mode != ModeAuto {
			t.mu.Unlock()
			return nil, route, errNoIPv6Route
		}
		for route = RouteDirect; route < numRoutes && !usable(route); route++ {
		}
		if route == numRoutes {
			t.mu.Unlock()
			return nil, RouteDirect, errNoIPv6Route
		}
	}
	trial := t.startTrialLocked(g, usable, route)
	if trial != nil {
		route = trial.route
	}
	if trial == nil && route == RouteDirect && t.slowPreferLocked(g, usable) {
		route = RouteTunnel
	}
	t.mu.Unlock()
	tried := map[Route]bool{}
	for r := route; ; {
		tried[r] = true
		t.mu.Lock()
		t.tickLocked(t.timeNow())
		w := t.ways[r]
		if !usable(r) {
			w = way{}
		}
		next := t.nextUntriedLocked(g, r, tried, usable, mode)
		if trial != nil && r == trial.route {
			next = trial.fallback
			w.timeout = min(w.timeout, defaultFirstResponseTimeout)
		}
		var hedge way
		hedgeRoute, hedgeDelayFor := RouteDirect, hedgeDelay
		if trial == nil && w.dial != nil {
			switch {
			case r == RouteDirect && t.hedgeAllowedLocked(g, RouteTunnel, tried, usable):
				hedge, hedgeRoute = t.ways[RouteTunnel], RouteTunnel
			case r == RouteTunnel && t.slowPreferLocked(g, usable) && t.hedgeAllowedLocked(g, RouteDirect, tried, usable):
				hedge, hedgeRoute, hedgeDelayFor = t.ways[RouteDirect], RouteDirect, preferDelay
			}
		}
		if next == r && trial == nil && r == RouteTunnel && hedge.dial == nil && mode == ModeAuto && !tried[RouteDirect] && g.slow.active(t.timeNow()) && usable(RouteDirect) {
			next = RouteDirect
		}
		t.mu.Unlock()
		if w.dial == nil { // the smart route went away since the route was chosen
			if trial != nil && r == trial.route {
				trial.released.Store(true)
				trial = nil
			}
			if next == r {
				return nil, r, errors.New(r.String() + " route not available")
			}
			r = next
			continue
		}
		observed := false
		observe := func(ctx context.Context) context.Context {
			return context.WithValue(ctx, connectionObserverKey{}, func(via string, err error, waited time.Duration) {
				observed = true
				t.recordFailedDial(g, via, err, waited)
			})
		}
		var c net.Conn
		var err error
		var primaryTook time.Duration
		dialStart := time.Now()
		if hedge.dial != nil {
			primary := w.dial
			if r == RouteTunnel {
				primary = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return w.dial(observe(ctx), network, addr)
				}
			}
			o := raceDial(base, primary, hedge.dial, w.timeout, hedge.timeout, hedgeDelayFor, addr)
			t.noteRace(g, r, o)
			if o.hedged {
				tried[hedgeRoute] = true
			}
			c, err = o.conn, o.err
			primaryTook = o.primaryTook
			if err == nil {
				if g.kind == kindTelegram && r == RouteDirect && o.primary != nil && !errors.Is(o.primary, context.Canceled) {
					t.recordFailedDial(g, r.String(), o.primary, o.primaryTook)
					t.kickProbe()
				}
				if o.winner == 1 {
					r = hedgeRoute
				}
				return c, r, nil
			}
			err = cmp.Or(o.primary, err)
			// The route chosen before the race may be the hedge that has just
			// failed, and a primary that failed before the hedge started
			// leaves the hedge route as the natural fallback.
			t.mu.Lock()
			next = t.nextUntriedLocked(g, r, tried, usable, mode)
			if next == r && !o.hedged && hedgeRoute != r && !tried[hedgeRoute] && usable(hedgeRoute) {
				next = hedgeRoute
			}
			t.mu.Unlock()
		} else {
			ctx, cancel := context.WithTimeout(base, w.timeout)
			if r == RouteTunnel {
				ctx = observe(ctx)
			}
			c, err = w.dial(ctx, "tcp", addr)
			cancel()
		}
		if err == nil {
			if trial != nil && r == trial.route {
				return t.watchTrial(c, trial), r, nil
			}
			return c, r, nil
		}
		trialFailed := false
		if trial != nil && r == trial.route {
			var timeout net.Error
			if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
				t.finishTrial(trial, true)
				trialFailed = true
			} else {
				trial.released.Store(true)
			}
			trial = nil
		}
		if errors.Is(err, errNoIPv6Route) {
			// Every route of this kind answered no IPv6: nothing is at fault,
			// so no failure, probe or refresh; another route may still carry it.
			if trial != nil {
				trial.released.Store(true)
			}
			if next == r {
				return nil, r, err
			}
			r = next
			continue
		}
		if !observed && !trialFailed {
			waited := time.Since(dialStart)
			if primaryTook > 0 {
				waited = primaryTook
			}
			t.recordFailedDial(g, r.String(), err, waited)
		}
		if r == RouteDirect {
			t.noteLookupFailure(g, err)
		}
		if next == r {
			t.requestSubscriptionRefresh()
			return nil, r, err
		}
		t.kickProbe()
		if mode != ModeAuto {
			return nil, r, err
		}
		t.mu.Lock()
		if !trialFailed {
			t.stats[r].Fails++
		}
		t.mu.Unlock()
		if logFailures {
			t.log.add("%s dial %s failed (%v); trying %s", r, logDest(g, addr), logErr(g, addr, err), next)
		}
		r = next
	}
}

// noteLookupFailure puts a failed name lookup of a direct connect in the
// events, by kind, at most once in lookupLogEvery for a group. A name that
// does not exist and a lookup that gets no answer point to different causes.
func (t *Tunnel) noteLookupFailure(g *group, err error) {
	kind := lookupFailureKind(err)
	if g == nil || kind == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.timeNow()
	if kind == "no such name" {
		g.noSuchNameAt = now
	}
	if !g.dnsLogged.IsZero() && now.Sub(g.dnsLogged) < lookupLogEvery {
		return
	}
	g.dnsLogged = now
	t.log.addAt(now, "dns: %s lookup failed (%s)", holdUnit(g, RouteDirect), kind)
}

const lookupLogEvery = 10 * time.Minute

// lookupFailureKind names a failed name lookup: "no such name", "no answer"
// or "error"; it is empty when err is not a lookup failure.
func lookupFailureKind(err error) string {
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) {
		return ""
	}
	switch {
	case dnsErr.IsNotFound:
		return "no such name"
	case dnsErr.IsTimeout:
		return "no answer"
	}
	return "error"
}

// nextUntriedLocked is the route to try after r: the first usable route that
// is not tried yet and not on hold, then (automatic mode) one that is on hold,
// else r itself. Caller holds t.mu.
func (t *Tunnel) nextUntriedLocked(g *group, r Route, tried map[Route]bool, usable func(Route) bool, mode string) Route {
	for n := r + 1; n < numRoutes; n++ {
		if !tried[n] && usable(n) && !t.groupStalledLocked(g, n) {
			return n
		}
	}
	if mode == ModeAuto {
		for n := RouteDirect; n < numRoutes; n++ {
			if !tried[n] && usable(n) && t.groupStalledLocked(g, n) {
				return n
			}
		}
	}
	return r
}

// hedgeAllowedLocked: another route may be started alongside the current one
// for the messenger groups, in the automatic mode, when it is set up, not on
// hold and not tried yet. Caller holds t.mu.
func (t *Tunnel) hedgeAllowedLocked(g *group, other Route, tried map[Route]bool, usable func(Route) bool) bool {
	return t.mode == ModeAuto && !strings.HasPrefix(t.only, "route:") && g.kind != kindOther &&
		!tried[other] && usable(other) && t.ways[other].dial != nil && !t.groupStalledLocked(g, other)
}

// slowPreferLocked: direct connects have been slow, so the tunnel goes first.
func (t *Tunnel) slowPreferLocked(g *group, usable func(Route) bool) bool {
	return g.slow.active(t.timeNow()) && t.mode == ModeAuto && !strings.HasPrefix(t.only, "route:") && g.kind != kindOther &&
		usable(RouteTunnel) && t.ways[RouteTunnel].dial != nil && !t.groupStalledLocked(g, RouteTunnel)
}

// noteRace learns from a race that had direct as the primary: a hedge that
// won, or a direct connect that took too long, is a slow connect; a connect
// before the hedge started is a fast one.
func (t *Tunnel) noteRace(g *group, primary Route, o raceOutcome) {
	if primary != RouteDirect {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.timeNow()
	switch {
	case !o.hedged && o.err == nil:
		if g.slow.fastDial(now) {
			t.log.addAt(now, "%s", historyLine(historyTransition{prefix: "unblocked", unit: holdUnit(g, RouteDirect), reason: "connect speed back"}))
		}
	case o.hedged && (o.err == nil && (o.winner == 1 || o.took > slowConnect)):
		if d := g.slow.slow(now); d > 0 {
			t.log.addAt(now, "%s", historyLine(historyTransition{prefix: "slow", unit: holdUnit(g, RouteDirect), delay: d, count: int64(g.slow.step)}))
		}
	}
}

// Dials lists the routes the current mode allows, direct first, for the
// app's own connections.
func (t *Tunnel) Dials() []func(ctx context.Context, network, addr string) (net.Conn, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []func(ctx context.Context, network, addr string) (net.Conn, error)
	for r := RouteDirect; r < numRoutes; r++ {
		if t.ways[r].dial == nil || t.mode == ModeAlways && r != RouteTunnel || t.mode == ModeOff && r == RouteTunnel {
			continue
		}
		dial := t.ways[r].dial
		if r == RouteTunnel {
			dial = t.maintenanceTunnelDialLocked()
		}
		out = append(out, dial)
	}
	return out
}

// AppDials is the order for the app's own requests (update check and
// download). Auto and off follow Dials. With a pinned mode the mode's own
// route goes first, then direct, then the other routes, so a route whose exit
// refuses these hosts does not stop updates. User traffic is not affected.
func (t *Tunnel) AppDials() []func(ctx context.Context, network, addr string) (net.Conn, error) {
	t.mu.Lock()
	mode, dials := t.mode, []func(ctx context.Context, network, addr string) (net.Conn, error){}
	tun, direct := t.ways[RouteTunnel].dial, t.ways[RouteDirect].dial
	if tun != nil {
		tun = t.maintenanceTunnelDialLocked()
	}
	pool, _ := t.client.(*routePool)
	pinned := t.only != ""
	t.mu.Unlock()
	if mode != ModeAlways || tun == nil {
		return t.Dials()
	}
	dials = append(dials, tun)
	if direct != nil {
		dials = append(dials, direct)
	}
	if pool != nil && pinned {
		dials = append(dials, pool.anyRouteDialContext)
	}
	return dials
}

// maintenanceTunnelDialLocked keeps the normal route order for app requests.
func (t *Tunnel) maintenanceTunnelDialLocked() dialFunc {
	if p, ok := t.client.(*routePool); ok && t.ways[RouteTunnel].dial != nil {
		return p.maintenanceDialContext
	}
	return t.ways[RouteTunnel].dial
}

// nextRouteLocked is the next route after r usable for g, or r itself if
// there is none. Caller holds t.mu.
func (t *Tunnel) nextRouteLocked(g *group, r Route) Route {
	for n := r + 1; n < numRoutes; n++ {
		if t.usableLocked(g, n) {
			return n
		}
	}
	return r
}

// usableLocked: r is set up, and allowed for g (MTProto is not TLS, so the
// smart route's strategies don't apply to Telegram). Caller holds t.mu.
func (t *Tunnel) usableLocked(g *group, r Route) bool {
	return t.ways[r].dial != nil && !(g.kind == kindTelegram && r == RouteSmart) && !(g.appOnly && r != RouteTunnel)
}

func (t *Tunnel) strategyNameLocked() string {
	if t.strategy == nil {
		return ""
	}
	return t.strategy.name
}

// routes lists the set-up routes in order. Caller holds t.mu.
func (t *Tunnel) routes() []string {
	var out []string
	for r := Route(0); r < numRoutes; r++ {
		if t.ways[r].dial != nil {
			out = append(out, r.String())
		}
	}
	return out
}

// pipe copies src to dst, counting bytes into conn and route as they flow,
// then half-closes dst so the peer sees EOF.
func pipe(dst, src net.Conn, conn, route *atomic.Int64) {
	pipeNotify(dst, src, conn, route, nil)
}

// pipeNotify is pipe; ended runs when src has ended, before dst is closed.
func pipeNotify(dst, src net.Conn, conn, route *atomic.Int64, ended func()) {
	io.Copy(countingWriter{dst, conn, route}, src)
	if ended != nil {
		ended()
	}
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		dst.Close()
	}
}

type countingWriter struct {
	w           io.Writer
	conn, route *atomic.Int64
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.conn.Add(int64(n))
	c.route.Add(int64(n))
	return n, err
}

func (t *Tunnel) monitor() {
	defer t.wg.Done()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-t.kick:
		case <-time.After(t.nextProbeIn()):
		}
		t.mu.Lock()
		t.tickLocked(t.timeNow())
		mode, since := t.mode, t.timeNow().Sub(t.lastProbe)
		t.mu.Unlock()
		if mode != ModeAuto {
			continue
		}
		if since < minProbeGap && !t.urgent.Swap(false) {
			select {
			case <-t.ctx.Done():
				return
			case <-time.After(minProbeGap - since):
			}
		}
		t.check()
	}
}

// check is one monitor round: probe, then apply the verdict to each group
// that had probe hosts.
func (t *Tunnel) check() {
	res := t.probe()
	t.mu.Lock()
	t.lastProbe = t.timeNow()
	t.mu.Unlock()
	for g, r := range res {
		if r.Relays > 0 {
			t.applyProbe(g, t.confirmViaTunnel(g, r))
		}
	}
}

// nextProbeIn is the shortest wait any probed group asks for.
func (t *Tunnel) nextProbeIn() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.mode != ModeAuto {
		return time.Hour
	}
	next := time.Hour
	for _, g := range t.groupsLocked() {
		if g.seen {
			next = min(next, g.probeIn())
		}
	}
	return next
}

func (gs *group) probeIn() time.Duration {
	switch {
	case gs.probeBlind:
		return 5 * time.Minute
	case gs.state == "offline":
		return 30 * time.Second
	case gs.route != RouteDirect:
		return 30 * time.Second
	case gs.state == stateRelaysDown:
		return time.Minute // each check costs a handshake through the tunnel
	case gs.failStreak > 0:
		return 15 * time.Second
	case gs.state == "unknown":
		return time.Minute
	default:
		return 5 * time.Minute
	}
}

// targetsLocked lists the host:ports to probe for g, most recent first: a
// relay's own name, or Telegram's learned addresses (up to maxProbedRelays)
// and its data centers. Nothing until g has seen traffic. Caller holds t.mu.
func (t *Tunnel) targetsLocked(g *group) []string {
	gs := g
	if !gs.seen || gs.bare() {
		return nil
	}
	hosts := make([]string, 0, len(gs.hosts))
	for h := range gs.hosts {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool {
		a, b := gs.hosts[hosts[i]], gs.hosts[hosts[j]]
		if a.at.Equal(b.at) {
			return a.seq > b.seq
		}
		return a.at.After(b.at)
	})
	var out []string
	for _, h := range hosts {
		if len(out) == maxProbedRelays {
			break
		}
		port := gs.ports[h]
		if port == "" {
			port = "443"
		}
		if hp := net.JoinHostPort(h, port); !slices.Contains(telegramDCs, hp) {
			out = append(out, hp)
		}
	}
	if g.kind == kindTelegram {
		out = append(out, telegramDCs...)
	}
	return out
}

// tunnelTargets drops what the exits refuse: Telegram addresses are allowed
// on port 443 only, so a dial of one on port 80 only costs a refusal.
func tunnelTargets(g *group, hosts []string) []string {
	if g.kind != kindTelegram {
		return hosts
	}
	out := make([]string, 0, len(hosts))
	for _, hp := range hosts {
		if _, port, err := net.SplitHostPort(hp); err == nil && port == "80" {
			continue
		}
		out = append(out, hp)
	}
	return out
}

// probeHost checks one probe host of g, directly or through the tunnel:
// a TLS exchange for mail (a TCP connect alone proves little), an
// MTProto exchange for Telegram.
func (t *Tunnel) probeHost(ctx context.Context, g *group, viaTunnel bool, hostport string) error {
	host, _, _ := net.SplitHostPort(hostport)
	var err error
	switch {
	case g.kind == kindTelegram && viaTunnel:
		return t.probeMTTunnel(ctx, hostport)
	case g.kind == kindTelegram:
		return t.probeMT(ctx, hostport)
	case viaTunnel:
		err = t.probeTunnel(ctx, hostport, host)
	default:
		err = t.probeTLS(ctx, hostport, host)
	}
	if probeReachableFor(err, host) {
		return nil
	}
	return err
}

// probe checks targets, then canaries only if no target answered. Smart
// checks run for failed relays, one at a time since they share the strategy.
func (t *Tunnel) probe() map[*group]probeResult {
	t.mu.Lock()
	groups := t.groupsLocked()
	now := t.timeNow()
	groups = slices.DeleteFunc(groups, func(g *group) bool {
		return g != nil && g.probeBlind && !g.lastProbe.IsZero() && now.Sub(g.lastProbe) < g.probeIn()
	})
	groups = t.limitRelayProbesLocked(groups)
	auto := t.mode == ModeAuto
	t.mu.Unlock()
	res := make(map[*group]probeResult, len(groups))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, g := range groups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := t.probeGroup(g)
			mu.Lock()
			res[g] = r
			mu.Unlock()
		}()
	}
	wg.Wait()
	failed := func(r probeResult) bool { return r.Relays > 0 && !r.directOK() }
	anyFailed, networkOK, anyProbed := false, false, false
	for _, r := range res {
		anyProbed = anyProbed || r.Relays > 0
		anyFailed = anyFailed || failed(r)
		networkOK = networkOK || r.RelayOK > 0
	}
	canaryChecked, canaryOK := false, false
	refChecked, limited := false, false
	t.mu.Lock()
	haveCanaries := len(t.cfg.Canaries) > 0
	haveRefs := len(t.cfg.References) > 0
	t.mu.Unlock()
	if anyFailed && !networkOK && haveCanaries {
		canaryChecked = true
		canaryOK = t.probeCanaries()
		networkOK = canaryOK
		t.mu.Lock()
		t.canaryAt = time.Time{}
		if canaryOK {
			t.canaryAt = t.timeNow()
		}
		t.mu.Unlock()
	}
	if canaryOK && haveRefs {
		// Never waits: a stale verdict starts a background pass.
		refChecked, limited = t.referenceVerdict()
	} else if anyProbed {
		t.dropVerdict() // canaries flipped, or the network is open
	} // nothing probed: the cached verdict stands
	for g, r := range res {
		r.NetworkOK = networkOK
		if failed(r) {
			r.CanaryChecked, r.CanaryOK = canaryChecked, canaryOK
			r.ReferenceChecked, r.NetworkLimited = refChecked, limited
		}
		res[g] = r
	}
	if !auto || len(t.strategies) == 0 {
		return res
	}
	smartRan, smartWorks := false, false
	defer func() {
		if smartRan && !smartWorks {
			t.smartDown()
		}
	}()
	for _, g := range groups {
		r := res[g]
		if g.kind != kindRelay || !failed(r) || !r.NetworkOK {
			continue
		}
		t.mu.Lock()
		r.SmartKnown = t.strategy != nil
		t.mu.Unlock()
		r.SmartChecked = true
		r.SmartOK = t.smartCheck(r.hosts)
		smartRan, smartWorks = true, smartWorks || r.SmartOK
		if r.SmartOK {
			t.mu.Lock()
			r.Strategy = t.strategyNameLocked()
			t.mu.Unlock()
		}
		res[g] = r
	}
	return res
}
func (t *Tunnel) probeGroup(g *group) probeResult {
	t.mu.Lock()
	hosts := t.targetsLocked(g)
	t.mu.Unlock()
	if g.kind == kindTelegram && !t.hasIPv6Route() {
		hosts, _ = withoutIPv6(hosts)
	}
	res := probeResult{Relays: len(hosts), hosts: hosts}
	var ok, dcOK atomic.Int32
	var wg sync.WaitGroup
	for _, hp := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(t.ctx, probeTimeout)
			defer cancel()
			if t.probeHost(ctx, g, false, hp) == nil {
				ok.Add(1)
				if g.kind == kindTelegram && slices.Contains(telegramDCs, hp) {
					dcOK.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	res.RelayOK = int(ok.Load())
	if g.kind == kindTelegram && res.Relays > 0 {
		count := int(dcOK.Load())
		res.TelegramDCOK = &count
	}
	return res
}

// probeCanaries reports whether any canary completes a TLS handshake.
func (t *Tunnel) probeCanaries() bool {
	t.mu.Lock()
	list := slices.Clone(t.cfg.Canaries)
	t.mu.Unlock()
	return t.probeFirst(t.ctx, list, &t.lastCanary)
}

// probeFirst reports whether any of list completes a TLS handshake. They go
// one at a time, the one that answered last (*last, guarded by t.mu) first:
// the next starts when the previous fails or has had canaryStagger without
// an answer, and the first answer cancels the rest.
func (t *Tunnel) probeFirst(parent context.Context, list []string, last *string) bool {
	t.mu.Lock()
	order := slices.Clone(list)
	prev := *last
	t.mu.Unlock()
	if i := slices.Index(order, prev); i > 0 {
		order = append([]string{prev}, slices.Delete(order, i, i+1)...)
	}
	if len(order) == 0 {
		return false
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	type answer struct {
		target string
		ok     bool
	}
	answers := make(chan answer, len(order)) // buffered: late answers never block
	start := func(c string) {
		go func() {
			pctx, pcancel := context.WithTimeout(ctx, probeTimeout)
			defer pcancel()
			host, _, _ := net.SplitHostPort(c)
			answers <- answer{c, probeReachableFor(t.probeTLS(pctx, c, host), host)}
		}()
	}
	next, running := 1, 1
	start(order[0])
	for running > 0 {
		var stagger <-chan time.Time
		if next < len(order) {
			stagger = time.After(canaryStagger)
		}
		select {
		case a := <-answers:
			running--
			if a.ok {
				t.mu.Lock()
				*last = a.target
				t.mu.Unlock()
				return true
			}
		case <-stagger:
		case <-ctx.Done():
			return false
		}
		// A failure or a stagger tick: bring in the next one, if any.
		if next < len(order) {
			start(order[next])
			next++
			running++
		}
	}
	return false
}

// dropVerdict forgets the cached reference verdict and any pass in flight.
func (t *Tunnel) dropVerdict() {
	t.mu.Lock()
	t.dropVerdictLocked()
	t.mu.Unlock()
}

// dropVerdictLocked also cancels the pass in flight and frees the guard, so
// a new pass can start; the old one ends without a result. Caller holds t.mu.
func (t *Tunnel) dropVerdictLocked() {
	t.refGen++
	t.refSet = false
	if t.refCancel != nil {
		t.refCancel()
		t.refCancel = nil
	}
	t.refRunning = false
}

// freshVerdictLocked returns the cached verdict while it is fresh. Caller holds t.mu.
func (t *Tunnel) freshVerdictLocked() (limited, ok bool) {
	if !t.refSet || t.timeNow().Sub(t.refAt) >= refFresh {
		return false, false
	}
	return t.refLimited, true
}

// usableVerdictLocked is the cached verdict while it is fresh, and for refGrace
// longer while the pass that replaces it runs. Caller holds t.mu.
func (t *Tunnel) usableVerdictLocked() (limited, ok bool) {
	if !t.refSet || t.timeNow().Sub(t.refAt) >= refFresh+refGrace {
		return false, false
	}
	return t.refLimited, true
}

// referenceVerdict returns the cached verdict. A stale one starts at most one
// background pass and is kept meanwhile; without one it reports "unknown".
// The probe never waits.
func (t *Tunnel) referenceVerdict() (checked, limited bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if limited, ok := t.freshVerdictLocked(); ok {
		return true, limited
	}
	if !t.refRunning && t.ctx.Err() == nil && t.mode == ModeAuto {
		t.refRunning = true
		refs := t.cfg.References
		if len(refs) > maxReferences {
			refs = refs[:maxReferences]
		}
		gen := t.refGen
		ctx, cancel := context.WithCancel(t.ctx)
		t.refCancel = cancel
		t.wg.Add(1)
		go t.referencePass(ctx, slices.Clone(refs), gen)
	}
	limited, checked = t.usableVerdictLocked()
	return checked, limited
}

// referencePass tries the references one at a time and caches the verdict,
// unless it was dropped meanwhile or the router is stopping (unknown).
func (t *Tunnel) referencePass(ctx context.Context, refs []string, gen int) {
	defer t.wg.Done()
	ok := t.probeFirst(ctx, refs, &t.lastRef)
	t.mu.Lock()
	defer t.mu.Unlock()
	if gen != t.refGen { // dropped: a newer pass may own the guard
		return
	}
	t.refRunning = false
	if t.refCancel != nil {
		t.refCancel()
		t.refCancel = nil
	}
	if t.ctx.Err() != nil {
		return
	}
	t.refSet, t.refLimited, t.refAt = true, !ok, t.timeNow()
	if !t.refLogged || t.refLoggedLimited != t.refLimited {
		t.refLogged, t.refLoggedLimited = true, t.refLimited
		t.log.add("reference verdict: limited=%v", t.refLimited)
	}
}

// confirmViaTunnel checks before switching, and when nothing answers directly.
// A tunnel answer proves connectivity even when all direct access is filtered.
// With direct connectivity, failure through a live session means relays-down.
func (t *Tunnel) confirmViaTunnel(g *group, res probeResult) probeResult {
	t.mu.Lock()
	gs := g
	check := t.mode == ModeAuto && res.Relays > 0 && !res.SmartOK && !res.directOK() &&
		(gs.lastProbe.IsZero() || !res.NetworkOK || gs.route == RouteDirect &&
			(gs.failStreak+1 >= blockedAfter || gs.repeatedDirectFailures(t.timeNow())))
	t.mu.Unlock()
	canProbe := t.probeTunnel != nil
	if g.kind == kindTelegram {
		canProbe = t.probeMTTunnel != nil
	}
	if !check || !canProbe || t.established == nil {
		return res
	}
	hosts := res.hosts
	if !t.cfg.TunnelIPv6 {
		hosts, _ = withoutIPv6(hosts)
	}
	hosts = tunnelTargets(g, hosts)
	if len(hosts) == 0 {
		return res
	}
	var ok atomic.Bool
	var unchecked atomic.Int32
	var wg sync.WaitGroup
	for _, hp := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(t.ctx, tunnelProbeTimeout)
			defer cancel()
			err := t.probeHost(ctx, g, true, hp)
			if err == nil {
				ok.Store(true)
			} else if errors.Is(err, errNoProbeRoute) {
				unchecked.Add(1)
			}
		}()
	}
	wg.Wait()
	// No route was there to check: the tunnel is neither confirmed nor failed.
	if int(unchecked.Load()) == len(hosts) {
		return res
	}
	if ok.Load() || t.established() {
		res.TunnelChecked, res.TunnelOK = true, ok.Load()
	}
	return res
}

func (t *Tunnel) applyProbe(g *group, res probeResult) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tickGroupLocked(g, t.timeNow())
	gs := g
	probeResult := res
	now := t.timeNow()
	res.DirectHeld = t.groupStalledLocked(g, RouteDirect)
	if t.groupStalledLocked(g, RouteSmart) {
		res.SmartOK = false
	}
	first := gs.lastProbe.IsZero()
	gs.lastProbe = now
	gs.lastResult = probeResult
	t.logDisagreementLocked(gs)
	healthy := gs.tunnelFails == 0 && (t.client == nil || t.client.Established())
	failStreak := gs.failStreak
	directOK := res.directOK()
	repeatedFailures := res.Relays > 0 && !directOK && gs.repeatedDirectFailures(now)
	if !directOK && (first && res.TunnelOK || repeatedFailures) {
		failStreak = max(failStreak, blockedAfter-1)
	}
	recentReply := !gs.lastDirectConn.IsZero() && gs.lastDirectResult.Outcome == "ok" &&
		now.Sub(gs.lastDirectConn) < time.Minute
	if recentReply {
		failStreak = 0
	}
	route, fail, ok, state := decide(gs.route, res, failStreak, gs.okStreak, healthy)
	if recentReply {
		fail = 0
		if !directOK && !res.DirectHeld && (gs.route == RouteDirect || gs.route == RouteSmart) {
			route = gs.route
			if res.partialTelegram() {
				state = "direct"
			}
		}
	}
	if g.kind == kindTelegram && route == RouteSmart {
		route = RouteTunnel
	}
	if !t.usableLocked(g, route) { // no tunnel without a link, no smart without a strategy
		route = RouteDirect
	}
	if state != gs.state {
		via := fmt.Sprintf(", network ok=%v", res.NetworkOK)
		if res.CanaryChecked {
			via += fmt.Sprintf(", canary ok=%v", res.CanaryOK)
			if res.ReferenceChecked {
				via += fmt.Sprintf(", limited=%v", res.NetworkLimited)
			}
		}
		if res.SmartChecked {
			via += fmt.Sprintf(", smart ok=%v", res.SmartOK)
		}
		if res.TunnelChecked {
			via += fmt.Sprintf(", via tunnel ok=%v", res.TunnelOK)
		}
		t.log.add("%s state %s -> %s (probe hosts %d/%d ok%s)", g.historyUnit(), gs.state, state, res.RelayOK, res.Relays, via)
	}
	if res.DirectHeld && directOK {
		ok = gs.okStreak + 1
	}
	if directOK && !gs.failedTrialAt.IsZero() {
		gs.goodSinceTrial = true
	}
	gs.failStreak, gs.okStreak, gs.state = fail, ok, state
	t.tickGroupLocked(g, t.timeNow())
	if route == RouteDirect && t.hasTrialHoldLocked(g) {
		route = gs.route
	}
	if route == RouteSmart && gs.route != RouteSmart {
		if h := g.stalls[RouteSmart]; h != nil && (h.state == Held || h.state == Trial) {
			route = gs.route
		}
	}
	if t.mode != ModeAuto || g.bare() {
		return
	}
	if repeatedFailures && gs.route == RouteDirect && route == RouteTunnel && !t.hasTrialHoldLocked(g) &&
		!strings.HasPrefix(t.only, "route:") {
		h := gs.stalls[RouteDirect]
		if h == nil {
			h = &hold{groupHold: true}
			gs.stalls[RouteDirect] = h
		}
		h.enterHeld(now)
		h.count = max(h.count, telegramDirectFailureMin)
		t.log.stalled(now, h, holdUnit(g, RouteDirect), "repeated failures", h.until.Sub(now), h.count)
	}
	t.setRouteLocked(g, route, state)
	if directOK {
		t.releaseDNSForTrialLocked(g)
	}
	// Keep verdicts and route changes in the same order.
	switch {
	case state == "blocked" && route == RouteTunnel && !directOK && !probeResult.SmartOK &&
		(probeResult.NetworkOK || probeResult.TunnelOK) && !(probeResult.TunnelChecked && !probeResult.TunnelOK):
		rememberBlockedAt(t.cfg, g.name, true, t.timeNow())
	case state == "direct" && route == RouteDirect && directOK && t.cleanMemoryAllowedLocked(g):
		rememberBlockedAt(t.cfg, g.name, false, t.timeNow())
	}
}

func (t *Tunnel) cleanMemoryAllowedLocked(g *group) bool {
	if h := g.stalls[RouteDirect]; h != nil && h.state != Open {
		return false
	}
	if g.lastDirectConn.IsZero() || t.timeNow().Sub(g.lastDirectConn) >= 10*time.Minute {
		return true
	}
	switch g.lastDirectResult.Outcome {
	case "stall", "later", "refused", "timeout":
		return false
	default:
		return true
	}
}

// decide is the monitor's state machine, kept pure for tests.
//   - a successful direct probe means the network is open; leaving
//     the tunnel takes recoveredAfter such probes, or one if it is failing;
//   - a failed direct probe while the network is reachable means "filtered": the
//     smart route if a strategy works, else the tunnel, unless the relays
//     fail through a live tunnel too: then they are down ("relays-down")
//     and the route stays;
//   - a tunnel answer also proves direct access is filtered;
//   - everything failing means "offline": change nothing.
func decide(route Route, res probeResult, failStreak, okStreak int, tunnelHealthy bool) (Route, int, int, string) {
	switch {
	case res.Stalled:
		failStreak++
		if route == RouteSmart || route == RouteDirect && failStreak >= blockedAfter {
			route = RouteTunnel
			if res.SmartOK {
				route = RouteSmart
			}
		}
		return route, failStreak, 0, "blocked"
	case res.Relays == 0:
		return route, failStreak, okStreak, "unknown"
	case res.directOK():
		if res.DirectHeld {
			return route, 0, 0, "direct"
		}
		okStreak++
		// Leaving smart or a working tunnel waits for recoveredAfter good
		// probes (no flapping); a failing tunnel is left after the first.
		if route != RouteDirect && (okStreak >= recoveredAfter || route == RouteTunnel && !tunnelHealthy) {
			route = RouteDirect
		}
		return route, 0, okStreak, "direct"
	case res.NetworkOK || res.TunnelOK:
		failStreak++
		switch {
		case res.SmartOK && (route != RouteDirect || failStreak >= blockedAfter || res.SmartKnown):
			route = RouteSmart
		case route == RouteDirect && failStreak >= blockedAfter:
			if res.TunnelChecked && !res.TunnelOK {
				return route, failStreak, 0, stateRelaysDown
			}
			route = RouteTunnel
		case route == RouteSmart: // its strategy stopped working
			route = RouteTunnel
		}
		return route, failStreak, 0, "blocked"
	default:
		return route, failStreak, 0, "offline"
	}
}

// probePort is the port to TLS-probe a host on: the one the client connects to
// when it starts with TLS (IMAPS 993, SMTPS 465, ALPN 443). Plain-start ports
// (143/587 use STARTTLS) can't be TLS-probed directly; chatmail relays serve
// TLS on 443 for those.
func probePort(addr string) string {
	if _, port, err := net.SplitHostPort(addr); err == nil {
		switch port {
		case "993", "465", "443", whatsappChatPort:
			return port
		}
	}
	return "443"
}

// stateRelaysDown: the relays fail directly and through the tunnel.
const stateRelaysDown = "relays-down"

// A private root is not evidence of a block; interception still fails real connections, tracked separately.
func probeReachable(err error) bool { return probeReachableFor(err, "") }

// probeReachableFor also checks the host name when it is known.
func probeReachableFor(err error, host string) bool {
	if err == nil {
		return true
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		return false
	}
	var verification *tls.CertificateVerificationError
	if !errors.As(err, &verification) || len(verification.UnverifiedCertificates) == 0 {
		return false
	}
	{
		certs := verification.UnverifiedCertificates
		// A lone certificate that vouches for itself is what an interceptor
		// presents; one issued by a private authority (the server sends only
		// its own certificate) is a real server.
		if len(certs) == 1 && certs[0].CheckSignature(certs[0].SignatureAlgorithm, certs[0].RawTBSCertificate, certs[0].Signature) == nil {
			return false
		}
		roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(certs[len(certs)-1])
		for _, cert := range certs[1:] {
			intermediates.AddCert(cert)
		}
		// Check the supplied chain for other errors even when its root is unknown.
		_, err = certs[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates})
		return err == nil
	}
}

// whatsappChatPort carries a protocol that does not start with TLS, so probes
// of it only connect.
const whatsappChatPort = "5222"

func connectOnly(hostport string) bool {
	_, port, _ := net.SplitHostPort(hostport)
	return port == whatsappChatPort
}

// probeTLSVia completes a TLS handshake with hostport over a connection from dial.
// Certificate errors are retained for diagnosis; routing uses probeReachable.
func probeTLSVia(ctx context.Context, dial dialFunc, hostport, sni string) error {
	c, err := dial(ctx, "tcp", hostport)
	if err != nil {
		return err
	}
	defer c.Close()
	if connectOnly(hostport) {
		return nil
	}
	return tls.Client(c, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, RootCAs: probeRoots}).HandshakeContext(ctx)
}

// probeRoots verifies probe handshakes; nil means the system roots. Tests set it.
var probeRoots *x509.CertPool

// probeTLS retains certificate errors for diagnosis; routing uses probeReachable.
func probeTLS(ctx context.Context, hostport, sni string) error {
	if connectOnly(hostport) {
		c, err := (&net.Dialer{Timeout: probeTimeout}).DialContext(ctx, "tcp", hostport)
		if err != nil {
			return err
		}
		return c.Close()
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: probeTimeout},
		Config:    &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, RootCAs: probeRoots},
	}
	c, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return err
	}
	return c.Close()
}

// hasIPv6Route reports whether this device can reach the IPv6 internet:
// connecting a UDP socket only asks the kernel for a route (no packet is
// sent), and fails at once without one.
func hasIPv6Route() bool {
	c, err := net.Dial("udp6", "[2001:4860:4860::8888]:53")
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func (t *Tunnel) hasIPv6Route() bool {
	if t.ipv6Route != nil {
		return t.ipv6Route()
	}
	return hasIPv6Route()
}

func isIPv6Address(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

// withoutForeignPrivate drops resolvers on private addresses (RFC 1918,
// CGNAT 100.64/10, IPv6 ULA) unless the current network handed them out.
func withoutForeignPrivate(resolvers, network []string) ([]string, int) {
	own := map[string]bool{}
	for _, r := range network {
		own[r] = true
	}
	out := make([]string, 0, len(resolvers))
	for _, r := range resolvers {
		if !own[r] && isPrivateResolver(r) {
			continue
		}
		out = append(out, r)
	}
	return out, len(resolvers) - len(out)
}

var cgnat = net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func isPrivateResolver(r string) bool {
	host, _, err := net.SplitHostPort(r)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsPrivate() || cgnat.Contains(ip))
}

// ipv4First moves IPv6 resolvers after the IPv4 ones, keeping each group's
// order: soar sends its first hellos down the first paths.
func ipv4First(resolvers []string) []string {
	var v4, v6 []string
	for _, r := range resolvers {
		host, _, err := net.SplitHostPort(r)
		if ip := net.ParseIP(host); err == nil && ip != nil && ip.To4() == nil {
			v6 = append(v6, r)
		} else {
			v4 = append(v4, r)
		}
	}
	return append(v4, v6...)
}

// withoutIPv6 drops IPv6 addresses, returning how many it dropped.
func withoutIPv6(resolvers []string) ([]string, int) {
	out := make([]string, 0, len(resolvers))
	for _, r := range resolvers {
		if isIPv6Address(r) {
			continue
		}
		out = append(out, r)
	}
	return out, len(resolvers) - len(out)
}

// isDoT reports DNS-over-TLS resolvers (port 853): they speak TCP+TLS only.
func isDoT(resolver string) bool {
	_, port, err := net.SplitHostPort(resolver)
	return err == nil && port == "853"
}

// dialResolver opens soar's TCP paths: TLS for port 853 (DNS-over-TLS uses
// the same 2-byte length framing as soar's TCP/53 paths), plain TCP otherwise.
func dialResolver(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	if port != "853" {
		return d.DialContext(ctx, network, addr)
	}
	td := &tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	return td.DialContext(ctx, network, addr)
}

// Status is the diagnostics snapshot shown in the app and sent in reports.
type Status struct {
	Forwards      []ForwardStatus      `json:"forwards,omitempty"`
	Subscriptions []SubscriptionStatus `json:"subscriptions,omitempty"`
	ConfigChanged bool                 `json:"config_changed,omitempty"`
	// NetworkLimited: canaries answer, no reference does; from the cached
	// verdict, in auto mode only.
	NetworkLimited bool `json:"network_limited"`
	RouteCount     int  `json:"route_count"`
	// SubscriptionCount is always reported: 0 means fixed routes that never update.
	SubscriptionCount int                   `json:"subscription_count"`
	Zone              string                `json:"zone"`
	TunnelIPv6        bool                  `json:"tunnel_ipv6"`
	Mode              string                `json:"mode"`
	Route             string                `json:"route"`
	Via               string                `json:"via,omitempty"`      // route type under "tunnel": iroh, soar
	Strategy          string                `json:"strategy,omitempty"` // the smart route's, when it works
	Routes            []string              `json:"routes"`             // set-up routes, in fallback order
	RouteSince        time.Time             `json:"route_since"`
	State             string                `json:"state"`
	Resolvers         int                   `json:"resolvers"`
	Network           []string              `json:"network_resolvers"`
	Operator          string                `json:"operator"`
	Relays            []string              `json:"relays"`
	LastProbe         time.Time             `json:"last_probe"`
	LastResult        probeResult           `json:"last_result"`
	Active            map[string]int        `json:"active"`
	Stats             map[string]routeStats `json:"stats"`
	Soar              string                `json:"soar"`
	Helper            *HelperInfo           `json:"helper,omitempty"`
	Memory            MemoryStatus          `json:"memory"`
	// Tunnels has one row per configured tunnel route, in priority order.
	Tunnels []RouteState `json:"tunnels"`
	// Session is whether the soar session with the server is up; Paths is
	// one row per resolver path (which resolvers carry the tunnel here).
	Session bool `json:"session"`
	// DNSIntercepted: this network redirects port 53; DNSEgress: who
	// resolves for it, with the address masked.
	DNSIntercepted bool            `json:"dns_intercepted"`
	DNSEgress      string          `json:"dns_egress,omitempty"`
	Paths          []soar.PathStat `json:"paths"`
	Events         []Event         `json:"events"`
	// Groups has each group's verdict, by relay host name, "telegram" or "other". The
	// top-level route, state and last probe are the most recently used
	// relay's, or Telegram's when there are no relays.
	Groups map[string]GroupStatus `json:"groups"`
	// RelayEvictions counts relay groups dropped to stay under the limit.
	RelayEvictions int `json:"relay_evictions,omitempty"`
	// OtherNetworks sums up the "other" group by network and port, never by address.
	OtherNetworks *OtherSummary `json:"other_networks,omitempty"`
	// Strategies rates the smart strategies per network over 7 days: names, counts, never sites.
	Strategies *StrategyReport `json:"strategies,omitempty"`
	// SmartOff: the user switched smart strategies off.
	SmartOff bool `json:"smart_off,omitempty"`
	// SmartStrategies is the report line for it: "disabled by user".
	SmartStrategies string `json:"smart_strategies,omitempty"`
	// Frozen counts connections that stopped inside a TLS record early on.
	Frozen *FreezeSummary `json:"frozen,omitempty"`
	// Started is when the router started; Health is the plain verdict for the windows.
	Started time.Time `json:"started"`
	Health  Health    `json:"health"`
	// Browser is set while the browser listener runs; it counts sites, never names them.
	Browser *BrowserStatus `json:"browser,omitempty"`
	// SiteGroups counts attempts and replies per route for each group of the
	// site list, by group number.
	SiteGroups []SiteRouteStats `json:"site_groups,omitempty"`
	// SiteExits says which tunnel route served which listed site and when.
	SiteExits []SiteExitRun `json:"site_exits,omitempty"`
	// OwnSites is the last result of each of the user's sites, by number.
	OwnSites []OwnSiteStatus `json:"own_sites,omitempty"`
}

// GroupStatus is one group's part of Status.
type GroupStatus struct {
	App            string            `json:"app,omitempty"`
	Kind           string            `json:"kind"` // relay, telegram, other or app
	Route          string            `json:"route"`
	Via            string            `json:"via,omitempty"`
	RouteID        string            `json:"route_id,omitempty"`
	RouteSince     time.Time         `json:"route_since"`
	State          string            `json:"state"`
	LastProbe      time.Time         `json:"last_probe"`
	LastResult     probeResult       `json:"last_result"`
	LastConn       *time.Time        `json:"last_conn,omitempty"`
	LastConnResult *connectionResult `json:"last_conn_result,omitempty"`
	// LastConnOK is the last successful connection, kept so one later failure does not flip the verdict.
	LastConnOK *time.Time `json:"last_conn_ok,omitempty"`
	// DirectSlowUntil is set while the tunnel is preferred because direct connects are slow.
	DirectSlowUntil *time.Time `json:"direct_slow_until,omitempty"`
	Targets         []string   `json:"targets"` // what the next probe checks
	// Conns counts the connections an app group has carried since the start.
	Conns  int `json:"conns,omitempty"`
	active bool
}

func (t *Tunnel) groupRouteIDLocked(g *group) string {
	if g.shownRouteLocked() != RouteTunnel {
		return ""
	}
	if id, ok := strings.CutPrefix(cmp.Or(t.only, t.mode), "route:"); ok {
		return id
	}
	return g.routeID
}

// Status returns a snapshot with the last n events.
func (t *Tunnel) Status(n int) Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.statusLocked(n)
}

func (t *Tunnel) statusLocked(n int) Status {
	// Follow the most recently used relay, or Telegram when used alone.
	mail := t.other
	for _, g := range t.relays {
		if mail == t.other || g.used.After(mail.used) {
			mail = g
		}
	}
	if mail == t.other && t.telegram.seen {
		mail = t.telegram
	}
	var subscriptions []SubscriptionStatus
	changed := false
	if t.subs != nil {
		t.subs.mu.Lock()
		subscriptions = subscriptionStatuses(t.subs.cfg)
		changed = t.subs.changed.Load()
		t.subs.mu.Unlock()
	}
	s := Status{
		Subscriptions: subscriptions, ConfigChanged: changed, SubscriptionCount: len(subscriptions),
		Zone:           t.cfg.Zone,
		RouteCount:     len(t.cfg.Routes),
		TunnelIPv6:     t.cfg.HasTunnel() && t.cfg.TunnelIPv6,
		Mode:           cmp.Or(t.only, t.mode),
		Route:          mail.route.String(),
		Via:            mail.viaLocked(),
		RouteSince:     mail.routeSince.UTC(),
		State:          mail.state,
		Resolvers:      len(t.resolvers),
		Network:        t.cfg.SystemResolvers,
		DNSIntercepted: t.intercepted,
		DNSEgress:      t.dnsEgress,
		Operator:       t.cfg.Operator,
		LastProbe:      mail.lastProbe.UTC(),
		LastResult:     mail.lastResult,
		NetworkLimited: t.networkLimitedLocked(),
		Routes:         t.routes(),
		Strategy:       t.strategyNameLocked(),
		Active:         map[string]int{},
		Stats:          map[string]routeStats{},
		Soar:           SoarVersion(),
		Helper:         t.helper.Load(),
		Memory:         readMemory(),
		Groups:         map[string]GroupStatus{},
		RelayEvictions: t.evictions,
		OtherNetworks:  t.others.summary(otherReportTop),
		Strategies:     t.strategyReport(t.timeNow()),
		SmartOff:       t.cfg.SmartOff,
		Frozen:         t.freezes.summary(),
	}
	s.SmartStrategies = smartStrategiesLine(t.cfg.SmartOff)
	for _, f := range t.forwards {
		row := f.status
		if t.mode != ModeOff {
			if r := t.apps.match(row.Target); r != nil {
				row.Target = "app:" + r.label
			}
		}
		if row.LastConn != nil {
			stamp := *row.LastConn
			row.LastConn = &stamp
		}
		s.Forwards = append(s.Forwards, row)
	}
	for _, gs := range t.groupsLocked() {
		if gs.bare() && gs.lastConn.IsZero() {
			continue
		}
		var lastConn *time.Time
		var lastConnResult *connectionResult
		if !gs.lastConn.IsZero() {
			stamp, result := gs.lastConn.UTC(), gs.lastConnResult
			lastConn, lastConnResult = &stamp, &result
		}
		var lastConnOK *time.Time
		if !gs.lastConnOK.IsZero() {
			stamp := gs.lastConnOK.UTC()
			lastConnOK = &stamp
		}
		var slowUntil *time.Time
		if gs.slow.active(t.timeNow()) {
			stamp := gs.slow.until.UTC()
			slowUntil = &stamp
		}
		s.Groups[gs.name] = GroupStatus{
			DirectSlowUntil: slowUntil,
			Kind:            gs.kind.String(),
			App:             groupApp(gs.kind.String(), gs.name),
			Conns:           gs.appConns(),
			Route:           gs.shownRouteLocked().String(),
			Via:             gs.viaLocked(),
			RouteID:         t.groupRouteIDLocked(gs),
			RouteSince:      gs.routeSince.UTC(),
			State:           gs.state,
			LastProbe:       gs.lastProbe.UTC(),
			LastResult:      gs.lastResult,
			LastConn:        lastConn,
			LastConnResult:  lastConnResult,
			LastConnOK:      lastConnOK,
			Targets:         append([]string{}, t.targetsLocked(gs)...),
		}
	}
	for r := Route(0); r < numRoutes; r++ {
		s.Active[r.String()] = 0
		s.Stats[r.String()] = t.routeStatsLocked(r)
	}
	for name := range t.relays {
		s.Relays = append(s.Relays, name)
	}
	sort.Strings(s.Relays)
	for c := range t.conns {
		s.Active[c.route.String()]++
		if g, ok := s.Groups[c.group.name]; ok {
			g.active = true
			s.Groups[c.group.name] = g
		}
	}
	s.Tunnels = []RouteState{}
	if p, ok := t.client.(*routePool); ok {
		s.Tunnels = p.states()
	} else if t.client != nil {
		s.Tunnels = append(s.Tunnels, RouteState{ID: "dns", Type: "soar", State: routeIdle})
		if t.client.Established() {
			s.Tunnels[0].State = routeUp
		}
		if sc, ok := t.client.(*lazySoar); ok {
			s.Tunnels[0].Streams = sc.streams()
		}
	}
	if t.client != nil {
		s.Session = t.client.Established()
		s.Paths = t.client.PathStats()
		for i, p := range s.Paths {
			// DoT paths are soar TCP paths to port 853 (dialResolver wraps TLS).
			if _, port, err := net.SplitHostPort(p.Resolver); err == nil && port == "853" && p.Transport == "tcp" {
				s.Paths[i].Transport = "dot"
			}
		}
	}
	s.Events = t.log.last(n)
	s.Started = t.started.UTC()
	s.Browser = t.browserStatus()
	s.SiteGroups = t.siteStats()
	s.SiteExits = t.siteExits()
	s.OwnSites = t.ownSiteStatus()
	s.Health = t.healthLocked(health(s, t.timeNow()), t.timeNow())
	return s
}

func (t *Tunnel) monitorHealth() {
	defer t.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	released := time.Now()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-ticker.C:
			t.settleHealth()
			t.releaseMemoryIfIdle(&released)
		}
	}
}

func (t *Tunnel) settleHealth() {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.timeNow()
	t.settleHealthLocked(health(t.statusLocked(0), now), now)
}

func goodHealth(h Health) bool { return h.State == "working" || h.State == "limited" }

// healthLocked keeps a working verdict for 10 s before a setback shows.
func (t *Tunnel) healthLocked(h Health, now time.Time) Health {
	if (h.State == "problem" || h.State == "starting") && goodHealth(t.health) && now.Sub(t.healthGood) < 10*time.Second {
		h = t.health
	}
	if h.State != t.health.State || h.Reason != t.health.Reason || t.health.Since.IsZero() {
		h.Since = now.UTC()
	} else {
		h.Since = t.healthSince.UTC()
	}
	return h
}

func (t *Tunnel) settleHealthLocked(h Health, now time.Time) Health {
	if goodHealth(h) {
		t.healthGood = now
	}
	h = t.healthLocked(h, now)
	t.health, t.healthSince = h, h.Since
	return h
}

func (t *Tunnel) routeStatsLocked(r Route) routeStats {
	s := t.stats[r]
	s.Up, s.Down = t.upBytes[r].Load(), t.downBytes[r].Load()
	for _, g := range t.groupsLocked() {
		if t.groupHoldBlockedLocked(g, r) {
			s.State, s.Reason = routeFailed, "stalled"
			break
		}
	}
	return s
}

// SoarVersion is the soar module version this binary was built with.
func SoarVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/getlantern/soar" {
				if d.Replace != nil {
					return d.Replace.Path + "@" + d.Replace.Version
				}
				return d.Version
			}
		}
	}
	return "unknown"
}

// RandomCredentials returns a fresh SOCKS5 username/password pair.
func RandomCredentials() (string, string) {
	b := make([]byte, 16)
	rand.Read(b)
	return "passage", hex.EncodeToString(b)
}

// logHandler forwards soar's warnings and errors into the event log.
type logHandler struct {
	log   *eventLog
	attrs []slog.Attr
}

func (h *logHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelInfo }

func (h *logHandler) Handle(_ context.Context, r slog.Record) error {
	msg := "soar: " + r.Message
	r.Attrs(func(a slog.Attr) bool {
		msg += " " + a.String()
		return true
	})
	for _, a := range h.attrs {
		msg += " " + a.String()
	}
	h.log.add("%s", msg)
	return nil
}

func (h *logHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return &logHandler{log: h.log, attrs: append(append([]slog.Attr(nil), h.attrs...), as...)}
}

func (h *logHandler) WithGroup(string) slog.Handler { return h }

func (t *Tunnel) groupStalledLocked(g *group, r Route) bool {
	if g == nil || g.bare() && r != RouteTunnel {
		return false
	}
	// A plain-start cut moved the relay to the tunnel because smart cannot
	// help after the greeting: smart stays out while direct is held or on trial.
	if r == RouteSmart && g.plainCut {
		if h := g.stalls[RouteDirect]; h != nil && (h.state == Held || h.state == Trial) {
			return true
		}
	}
	return t.groupHoldBlockedLocked(g, r)
}

// groupHoldBlockedLocked: the route's own hold blocks it for g.
func (t *Tunnel) groupHoldBlockedLocked(g *group, r Route) bool {
	if g == nil || g.bare() && r != RouteTunnel {
		return false
	}
	h := g.stalls[r]
	if r == RouteTunnel {
		h = t.tunnelStall
	}
	return h.blocked()
}
func (t *Tunnel) connectionFeedback(g *group, r Route, key string, stalled bool, first ...bool) {
	t.connectionFeedbackVia(g, r, key, r.String(), stalled, first...)
}

func (t *Tunnel) connectionFeedbackVia(g *group, r Route, key, via string, stalled bool, first ...bool) {
	t.connectionFeedbackNote(g, r, key, via, "", stalled, first...)
}

// connectionFeedbackNote is connectionFeedbackVia with a note about the
// connection (age, bytes) for the event line of a late stall.
func (t *Tunnel) connectionFeedbackNote(g *group, r Route, key, via, note string, stalled bool, first ...bool) {
	t.connectionFeedbackOpts(g, r, key, via, note, stalled, false, first...)
}

// plainStartCut counts a plain-start TLS connection cut before any TLS as a
// first-reply stall; the move it causes goes to the tunnel.
func (t *Tunnel) plainStartCut(g *group, r Route, key, via string) {
	t.connectionFeedbackOpts(g, r, key, via, "", true, true, true)
}

// plainStartRoute: a relay connection on a port that starts in plain text and
// upgrades with STARTTLS, on a route that dials the server itself.
func plainStartRoute(g *group, addr string, r Route) bool {
	if g == nil || g.kind != kindRelay || r != RouteDirect && r != RouteSmart {
		return false
	}
	_, port, err := net.SplitHostPort(addr)
	return err == nil && (port == "143" || port == "587" || port == "25")
}

// plainStartOKAfter: a plain-start connection that stays open this long
// without a stall counts as working. Plain-start connections do not count a
// reply as ok at the first byte (the greeting) but at the first TLS record.
const (
	plainStartOKAfter  = 20 * time.Second
	plainStartMaxBytes = 2 << 10
)

var plainStartOKDelay = plainStartOKAfter

// plainCutHook is for tests: it runs just before a plain-start trial is failed.
var plainCutHook func(*trialConn)

// plainStartRecheck is the wait before the open-time check runs again.
var plainStartRecheck = time.Second

// plainStartWatch arms the two ways a plain-start connection ends before it
// is known to work, for a normal connection and for a trial alike. ok runs
// when the connection has stayed open plainStartOKDelay, got server bytes and
// has no reply outstanding. serverEnded is called the moment the server's
// side has closed first, before the connection is closed on the other side
// (which would release a trial): it runs cut when the connection is young,
// little was received, the client wrote and a reply was awaited; not for a
// router teardown or a clean short session whose last reply had arrived.
// done, called once the pipes are done, stops the open-time check.
func (t *Tunnel) plainStartWatch(w *responseWatch, up, down *atomic.Int64, start time.Time, firstEnd *atomic.Int32, teardown *atomic.Bool, ok, cut func()) (serverEnded, done func()) {
	delay, recheck := plainStartOKDelay, plainStartRecheck
	stop := make(chan struct{})
	go func() {
		wait := delay
		for {
			select {
			case <-stop:
				return
			case <-time.After(wait):
			}
			if firstEnd.Load() != 0 {
				return
			}
			if w.awaiting() || down.Load() == 0 {
				wait = recheck // not yet: a command is in flight, or nothing came
				continue
			}
			ok()
			return
		}
	}()
	serverEnded = func() {
		if !teardown.Load() && t.ctx.Err() == nil && w.awaiting() &&
			time.Since(start) < delay && down.Load() < plainStartMaxBytes {
			cut()
		}
	}
	return serverEnded, func() { close(stop) }
}

func (t *Tunnel) connectionFeedbackOpts(g *group, r Route, key, via, note string, stalled, noSmart bool, first ...bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.rememberGroupHoldLocked(g)
	t.tickGroupLocked(g, t.timeNow())
	outcome := "ok"
	if stalled {
		outcome = "stall"
		if len(first) > 0 && !first[0] {
			outcome = "later"
		}
	}
	t.recordConnectionLocked(g, outcome, via)
	if !stalled {
		if r == RouteTunnel {
			g.tunnelFails = 0
		} else {
			g.failStreak = 0
		}
	}
	h := g.stalls[r]
	if r == RouteTunnel {
		// Pool routes keep their own evidence.
		if _, pooled := t.client.(*routePool); pooled {
			if stalled {
				t.countStallLocked(r, len(first) == 0 || first[0])
			}
			return
		}
		h = t.tunnelStall
	}
	if h == nil {
		h = &hold{}
		if r == RouteTunnel {
			t.tunnelStall = h
		} else {
			g.stalls[r] = h
		}
	}
	h.groupHold = !g.bare() && r != RouteTunnel
	if !stalled {
		if r != RouteTunnel && h.state != Open {
			g.okStreak = 0
		}
		h.onReply(t.log, holdUnit(g, r))
		return
	}
	isFirst := len(first) == 0 || first[0]
	t.countStallLocked(r, isFirst)
	h.note = note
	corroborated := h.onStall(t.timeNow(), t.log, holdUnit(g, r), isFirst, key, r == RouteTunnel && strings.HasPrefix(t.only, "route:"))
	h.note = ""
	if !isFirst {
		return
	}
	if corroborated && !g.bare() && g.route == r && r != RouteTunnel {
		// Smart strategies only touch a ClientHello at the start of a
		// connection: a cut after the greeting needs the tunnel.
		smartOK := t.usableLocked(g, RouteSmart) && !t.groupStalledLocked(g, RouteSmart) && !(noSmart && t.usableLocked(g, RouteTunnel))
		next, fail, ok, state := decide(r, probeResult{Stalled: true, SmartOK: smartOK}, max(g.failStreak, blockedAfter-1), g.okStreak, true)
		g.failStreak, g.okStreak, g.state = fail, ok, state
		if t.mode == ModeAuto && t.usableLocked(g, next) {
			if noSmart && next == RouteTunnel {
				g.plainCut = r == RouteDirect
				t.log.add("%s: plain-start TLS port cut after the greeting, moving to the tunnel", g.historyUnit())
			}
			t.setRouteLocked(g, next, "stalled")
		}
	}
	if !corroborated && !g.bare() && t.mode == ModeAuto && r != RouteTunnel && !strings.HasPrefix(t.only, "route:") {
		now := t.timeNow()
		if g.lastUrgent.IsZero() || now.Sub(g.lastUrgent) >= minProbeGap {
			g.lastUrgent = now
			// Wake the monitor, keeping the minimum gap between rounds.
			t.kickProbe()
		}
	}
}

// noteLaterQueue records, next to Later, what the send queue held when a
// connection was closed after a later quiet period (queued -1: unknown).
func (t *Tunnel) noteLaterQueue(r Route, queued int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case queued > 0:
		t.stats[r].LaterUnacked++
	case queued < 0:
		t.stats[r].LaterQueueUnknown++
	}
}

// countStallLocked counts a stall: a first-reply stall is a fail, a later one
// is counted separately.
func (t *Tunnel) countStallLocked(r Route, first bool) {
	t.stats[r].Stalls++
	if first {
		t.stats[r].Fails++
	} else {
		t.stats[r].Later++
	}
}

func (t *Tunnel) newGroup(name string, kind groupKind, route Route) *group {
	g := newGroup(name, kind, route, t.timeNow)
	t.loadGroupHoldLocked(g)
	return g
}

func holdUnit(g *group, r Route) string {
	if r == RouteTunnel {
		return r.String()
	}
	return g.historyUnit() + " " + r.String()
}

func (t *Tunnel) tick(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tickLocked(now)
}

func (t *Tunnel) tickGroupLocked(g *group, now time.Time) {
	if g == nil {
		return
	}
	defer t.rememberGroupHoldLocked(g)
	blindExpired := g.probeBlind && now.Sub(g.probeBlindAt) >= holdMemory
	if blindExpired {
		g.probeBlind = false
	}
	if blindExpired || !g.failedTrialAt.IsZero() && now.Sub(g.failedTrialAt) >= holdMemory {
		g.failedTrialAt = time.Time{}
		g.goodSinceTrial = false
	}
	if h := g.stalls[RouteDirect]; g.plainCut && (h == nil || h.state != Held && h.state != Trial) {
		g.plainCut = false // the hold that caused it is over
	}
	for r, h := range g.stalls {
		if h == nil {
			continue
		}
		h.groupHold = !g.bare() && Route(r) != RouteTunnel
		step := h.step
		h.tick(now, t.log, holdUnit(g, Route(r)))
		if Route(r) == RouteDirect && step > 0 && h.step == 0 {
			g.failedTrialAt = time.Time{}
			g.goodSinceTrial = false
		}
		if h.groupHold && h.state == Held && !now.Before(h.until) &&
			(Route(r) == RouteSmart || g.okStreak >= recoveredAfter || g.probeBlind || g.lastResult.partialTelegram()) &&
			t.mode == ModeAuto && !strings.HasPrefix(t.only, "route:") {
			expired := h.until
			h.until = time.Time{}
			h.trialUntil = now.Add(groupTrialWindow)
			h.state = Trial
			t.log.addAt(expired, "%s", historyLine(historyTransition{prefix: "unblocked", unit: holdUnit(g, Route(r)), reason: "cooldown ended, trial next"}))
		}
		if h.state == Trial && !h.trialUntil.IsZero() && !now.Before(h.trialUntil) {
			if g.trial != nil && g.trial.hold == h {
				g.trial.released.Store(true)
				g.trial = nil
			}
			t.log.addAt(now, "%s", historyLine(historyTransition{prefix: "trial skipped", unit: holdUnit(g, Route(r))}))
			h.holdForStep(now)
		}
	}
}

func (t *Tunnel) tickLocked(now time.Time) {
	t.logOther(now)
	for _, g := range t.groupsLocked() {
		t.tickGroupLocked(g, now)
	}
	t.tunnelStall.tick(now, t.log, RouteTunnel.String())
	if p, ok := t.client.(*routePool); ok {
		p.tick(now)
	}
}

func (g *group) historyUnit() string {
	if g.kind == kindRelay {
		return fmt.Sprintf("relay-%d", g.ordinal)
	}
	return g.kind.String()
}

// networkLimitedLocked is the cached verdict, shown only in auto mode while
// it is usable and the last canary round that ran answered. It does not depend
// on which group is shown. Caller holds t.mu.
func (t *Tunnel) networkLimitedLocked() bool {
	limited, ok := t.usableVerdictLocked()
	canary := !t.canaryAt.IsZero() && t.timeNow().Sub(t.canaryAt) < refFresh+refGrace
	return ok && limited && t.mode == ModeAuto && canary
}

// readHelper asks the helper file for its version once and logs it.
func (t *Tunnel) readHelper() {
	h := ReadHelperContext(t.ctx, t.cfg.IrohBinary)
	if t.ctx.Err() != nil {
		return
	}
	t.helper.Store(&h)
	switch h.Problem() {
	case "missing":
		t.log.add("helper: not found (expected %s)", h.Expected)
	case "unreadable":
		t.log.add("helper: no version answer (%s), expected %s", cmp.Or(h.Error, "?"), h.Expected)
	case "differs":
		t.log.add("helper: %s differs from this build (expected %s)", h.Label, h.Expected)
	default:
		t.log.add("helper: %s", h.Label)
	}
}

func smartStrategiesLine(off bool) string {
	if off {
		return "disabled by user"
	}
	return ""
}

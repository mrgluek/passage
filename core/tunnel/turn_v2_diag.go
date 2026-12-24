package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/mpath"
)

// What a report says about the paths of a turn-v2 route and the errors of its
// providers: fixed words and counts, never an address, name or credential.

// relayTransport is how a client reaches the relay.
type relayTransport int

const (
	transportUDP relayTransport = iota
	transportTCP
	transportTLS
	numTransports
)

var transportNames = [numTransports]string{"udp", "tcp", "tls"}

// transportOf is the transport of a relay URI, as openTURNTarget dials it.
func transportOf(relay string) relayTransport {
	u, err := links.TURNURL(relay)
	switch {
	case err != nil:
		return transportUDP
	case u.Scheme == "turns":
		return transportTLS
	case u.Query().Get("transport") == "tcp":
		return transportTCP
	}
	return transportUDP
}

// pathFault says why a path, or an attempt to open one, ended.
type pathFault int32

const (
	faultNone            pathFault = iota
	faultAllocateRefused           // the relay said no to the allocation or the binding
	faultAuth                      // the relay rejected the credentials
	faultOpenTimeout               // no reply from the relay while opening
	faultNetwork                   // a network error
	faultRelayClosed               // the relay ended the connection
	faultNoData                    // nothing ever came back from the exit
	faultTimeout                   // idle or keepalive timeout after data
	faultExitClosed                // the exit ended the session
	faultStopped                   // closed by this app
	numFaults
)

var faultNames = [numFaults]string{"", "allocate_refused", "auth", "open_timeout", "network", "relay_closed", "no_data", "timeout", "exit_closed", "stopped"}

// noNetwork reports an error that says this device has no way out, or cannot
// resolve a name: it tells nothing about one transport.
func noNetwork(err error) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return true
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.ENETUNREACH, syscall.ENETDOWN, syscall.EADDRNOTAVAIL:
		return true
	}
	return errno == 10049 || errno == 10050 || errno == 10051 // the same three on Windows
}

// openFault classes a failed allocation from its raw error; faultNone when
// this app stopped the attempt.
func openFault(err error, t relayTransport) pathFault {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return faultNone
	case errors.Is(err, errTURNAuth):
		return faultAuth
	case errors.Is(err, errTURNTimeout), errors.Is(err, context.DeadlineExceeded):
		return faultOpenTimeout
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
		return faultRelayClosed
	case errors.Is(err, net.ErrClosed): // the read side ended under the request
		if t == transportUDP {
			return faultNetwork
		}
		return faultRelayClosed
	case errors.As(err, &ne):
		if ne.Timeout() {
			return faultOpenTimeout
		}
		return faultNetwork
	case strings.Contains(err.Error(), "tls:"):
		return faultNetwork
	}
	return faultAllocateRefused
}

// readFault classes what ended the read loop of a wire; faultNone when this
// app closed it.
func readFault(err error) pathFault {
	switch {
	case errors.Is(err, net.ErrClosed):
		return faultNone
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
		return faultRelayClosed
	}
	return faultNetwork
}

// turnDiag counts the paths of a route by transport and by how they ended,
// since the app started. Its size is fixed.
type turnDiag struct {
	mu          sync.Mutex
	up          [numTransports]int
	opened      [numTransports]int64
	answered    [numTransports]int64 // paths the exit answered on
	died        [numTransports][2]int64
	faults      [2][numFaults]int64 // [0] before the first data, [1] after
	lastDeath   time.Time
	lastTried   relayTransport
	haveAttempt bool
}

func (d *turnDiag) noteOpened(t relayTransport) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.opened[t]++
	d.lastTried, d.haveAttempt = t, true
}

func (d *turnDiag) noteOpenFailed(t relayTransport, f pathFault) {
	if f == faultNone {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastTried, d.haveAttempt = t, true
	d.dieLocked(t, f, false)
}

func (d *turnDiag) noteDeath(t relayTransport, f pathFault, hadData bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dieLocked(t, f, hadData)
}

func (d *turnDiag) dieLocked(t relayTransport, f pathFault, hadData bool) {
	when := 0
	if hadData {
		when = 1
	}
	d.died[t][when]++
	d.faults[when][f]++
	if f != faultStopped {
		d.lastDeath = time.Now()
	}
}

func (d *turnDiag) noteAnswered(t relayTransport) {
	d.mu.Lock()
	d.answered[t]++
	d.mu.Unlock()
}

func (d *turnDiag) noteUp(t relayTransport, n int) {
	d.mu.Lock()
	d.up[t] += n
	d.mu.Unlock()
}

// TURNTransportStats is what a route did over one transport to its relays.
type TURNTransportStats struct {
	Offered   int   `json:"offered,omitempty"` // relay addresses in the current credentials
	Up        int   `json:"up,omitempty"`
	Opened    int64 `json:"opened,omitempty"`     // allocations made
	Answered  int64 `json:"answered,omitempty"`   // of those, the exit answered
	DiedEarly int64 `json:"died_early,omitempty"` // failed to open, or ended before any data
	DiedLate  int64 `json:"died_late,omitempty"`  // ended after data
}

// TURNPathDeaths says why paths ended, by class.
type TURNPathDeaths struct {
	Early    map[string]int64 `json:"early,omitempty"`
	Late     map[string]int64 `json:"late,omitempty"`
	LastAgeS *int             `json:"last_age_s,omitempty"` // of the last one this app did not stop
}

// report fills the transport and death fields of s; offered counts the relay
// addresses of the credentials by transport.
func (d *turnDiag) report(s *TURNPathStats, offered [numTransports]int, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var inUse []string
	for t := range numTransports {
		ts := TURNTransportStats{Offered: offered[t], Up: d.up[t], Opened: d.opened[t], Answered: d.answered[t], DiedEarly: d.died[t][0], DiedLate: d.died[t][1]}
		if ts.Up > 0 {
			inUse = append(inUse, transportNames[t])
		}
		if ts != (TURNTransportStats{}) {
			if s.Transports == nil {
				s.Transports = map[string]TURNTransportStats{}
			}
			s.Transports[transportNames[t]] = ts
		}
	}
	if s.Transport = strings.Join(inUse, "+"); s.Transport == "" && d.haveAttempt {
		s.Transport = transportNames[d.lastTried]
	}
	var by [2]map[string]int64
	for when := range by {
		for f := range numFaults {
			if n := d.faults[when][f]; n > 0 {
				if by[when] == nil {
					by[when] = map[string]int64{}
				}
				by[when][faultNames[f]] = n
			}
		}
	}
	if by[0] == nil && by[1] == nil {
		return
	}
	s.Deaths = &TURNPathDeaths{Early: by[0], Late: by[1]}
	if !d.lastDeath.IsZero() {
		age := max(0, int(now.Sub(d.lastDeath).Seconds()))
		s.Deaths.LastAgeS = &age
	}
}

// deathOf says why the path of l ended. ended is its session's state.
func (l *turnLease) deathOf(ended bool) pathFault {
	if f := pathFault(l.p.fault.Load()); f != faultNone {
		return f
	}
	never := !l.p.answered.Load()
	silent := faultTimeout
	if never {
		silent = faultNoData
	}
	select {
	case <-l.p.wire.done:
		if f := pathFault(l.p.wire.fault.Load()); f != faultNone {
			return f
		}
	default:
	}
	if ended {
		l.s.mu.Lock()
		c := l.s.conn
		l.s.mu.Unlock()
		switch err := c.Err(); {
		case errors.Is(err, mpath.ErrReset):
			return faultExitClosed
		case errors.Is(err, mpath.ErrNoPaths), errors.Is(err, mpath.ErrHandshake):
			return silent
		}
	} else if !l.dropped.Load() {
		return silent // the transport gave the path up: no answer on it
	}
	// Closed by this app. A path that had time to be answered and was not
	// is still one that brought no data.
	if never && time.Since(l.since) >= pathConfirmWait {
		return faultNoData
	}
	return faultStopped
}

// offered counts the relay addresses of the cached credentials by transport.
func (m *credManager) offered(n *[numTransports]int) {
	m.mu.Lock()
	var relays []string
	if m.cur != nil {
		relays = m.cur.Relays
	}
	m.mu.Unlock()
	for _, r := range relays {
		n[transportOf(r)]++
	}
}

// providerFault is the last error of a provider.
type providerFault struct {
	class, step string
	at          time.Time
	status      int
	reply       string
	code        int
	hasCode     bool
	kept        bool
}

// noteFaultLocked keeps the last error the service or the network caused.
// Our own pauses and cancelled requests are none. Callers hold m.mu.
func (m *credManager) noteFaultLocked(err error, now time.Time) {
	if errors.Is(err, context.Canceled) {
		return
	}
	f := providerFault{class: providerClassText[classNetwork], at: now}
	var pe *providerError
	if errors.As(err, &pe) {
		if pe.class == classPaced || pe.cancelled || pe.step == "backoff" && m.fault.class != "" {
			return
		}
		f.class, f.step = providerClassText[pe.class], pe.step
		f.status, f.reply, f.code, f.hasCode, f.kept = pe.status, pe.reply, pe.code, pe.hasCode, pe.kept
	}
	m.fault = f
}

// lastFault is the last provider error and its age; class is empty when
// there was none.
func (m *credManager) lastFault() (providerFault, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fault.class == "" {
		return providerFault{}, 0
	}
	return m.fault, max(0, m.now().Sub(m.fault.at))
}

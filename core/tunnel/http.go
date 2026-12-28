package tunnel

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/handshake"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const httpChunk = 3072
const httpUploadWindow = 6
const (
	httpSessionHeader = "X-Request-Token"
	// httpLegacySessionHeader is still accepted by the exit for older clients.
	httpLegacySessionHeader = "X-Passage-Session"
	// httpReadBuffer is the download read size.
	httpReadBuffer = 64 << 10
)

// The exit sends an empty chunk every httpKeepAlive. A session that hears
// nothing for httpSilence is dead: the connection can stall without closing.
const (
	httpKeepAlive = 20 * time.Second
	httpSilence   = 50 * time.Second
)

// NewHTTPClient carries encrypted streams through bodyless HTTPS GET requests.
// It takes the exit_pub of the route, nil for a route without one.
func NewHTTPClient(params links.HTTPParams, exitKey links.ExitKey) (*WSSClient, error) {
	r := links.Route{ID: "http", Type: "http", Wire: "http-v1", Params: map[string]any{"endpoint": params.Endpoint, "key": params.Key, "dial_ip": params.DialIP, "sni": params.SNI}}
	if _, err := links.ValidateRoute(r); err != nil {
		return nil, err
	}
	c, err := NewWSSClient(links.WSSParams{Endpoint: "wss://" + params.Endpoint[len("https://"):], Key: params.Key}, exitKey)
	if err != nil {
		return nil, err
	}
	c.params.Endpoint = params.Endpoint
	// Without an exit key, separate authentication and record keys from wss-v1.
	// The keyed handshake separates transports itself and uses routeKey.
	c.params.Key = wssKey(params.Key, nil, "http-v1")
	c.httpMode = true
	c.httpSilence = httpSilence
	tr := c.httpClient.Transport.(*http.Transport)
	tr.DisableCompression = true
	tr.ResponseHeaderTimeout = 10 * time.Second
	// Keep the download and every upload in flight on reusable connections.
	tr.MaxIdleConnsPerHost = httpUploadWindow + 2
	if params.SNI != "" {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		} else {
			tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		}
		tr.TLSClientConfig.ServerName = params.SNI
	}
	tr.ForceAttemptHTTP2 = true
	tr.DialTLSContext = nil // this route keeps h2
	if params.DialIP != "" {
		var host string
		if u, err := url.Parse(params.Endpoint); err == nil {
			host = u.Hostname()
		}
		c.pin = newPinnedAddr(params.DialIP, host)
		c.pin.httpMode = true
		tr.DialContext = notingDial(countingDial(func(ctx context.Context, network, address string) (net.Conn, error) {
			return c.pin.DialContext(ctx, network, address)
		}), c.dialed)
	}
	return c, nil
}
func httpRequest(ctx context.Context, client *http.Client, endpoint, token string, query url.Values) (*http.Response, error) {
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errHTTPFailed
	}
	req.Header.Set(httpSessionHeader, token)
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return nil, failed(errHTTPFailed, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, refusedWith(errHTTPRefused, resp.StatusCode)
	}
	return resp, nil
}

var errHTTPFailed = errors.New("HTTP request failed")

// errHTTPRefused: the server answered with a status other than 200.
var errHTTPRefused = errors.New("HTTP request refused")

// errHTTPEnded: the request was answered but the stream ended before the exit's
// first message, which a node that no longer serves the resource also does.
var errHTTPEnded = errors.New("HTTP session refused")

// dialHTTPSession opens a session. A transport failure moves a pinned route to
// its next address and tries again; a refusal does not.
func (c *WSSClient) dialHTTPSession(ctx context.Context) (*wssSession, error) {
	for {
		var addr string
		attempt, cancel := ctx, context.CancelFunc(func() {})
		heard := c.received()
		if c.pin != nil {
			addr = c.pin.current()
			if c.pin.canMove() {
				attempt, cancel = attemptContext(ctx)
			}
		}
		s, err := c.openHTTPSession(attempt)
		timedOut := attempt.Err() != nil
		cancel()
		if err != nil && timedOut && c.received() > heard {
			return s, err // other sessions are still receiving: the address serves, the path is slow
		}
		if err == nil || !errors.Is(err, errHTTPFailed) && !errors.Is(err, errHTTPEnded) && !timedOut || c.pin == nil || ctx.Err() != nil || !c.pin.next(ctx, addr) {
			return s, err
		}
		c.httpClient.CloseIdleConnections()
	}
}
func (c *WSSClient) openHTTPSession(ctx context.Context) (*wssSession, error) {
	rec := &wssRecords{}
	token, prepare, err := c.authenticate(handshake.HTTP, rec)
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(c.life)
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	var wire *countingConn
	trace := httptrace.WithClientTrace(life, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if secure, ok := info.Conn.(*tls.Conn); ok {
			wire, _ = secure.NetConn().(*countingConn)
		}
	}})
	resp, err := httpRequest(trace, c.httpClient, c.params.Endpoint, token, nil)
	if err != nil {
		cancel()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && errors.Is(err, errHTTPFailed) {
			err = failed(errHTTPFailed, ctx.Err())
		} else if ctx.Err() != nil {
			err = ctx.Err() // cancelled by the caller: not a network failure
		}
		return nil, err
	}
	local, bridge := net.Pipe()
	rec.conn = local
	s := newWSSSession(c.life, nil, rec, 1, nil, c.forget)
	s.wire = wire
	stopSession := context.AfterFunc(s.life, cancel)
	go func() {
		defer cancel()
		defer resp.Body.Close()
		defer bridge.Close()
		silent := time.AfterFunc(c.httpSilence, cancel)
		defer silent.Stop()
		s.fail(httpDownload(resp.Body, bridge, func() { silent.Reset(c.httpSilence) }))
	}()
	go func() {
		var uploads sync.WaitGroup
		defer func() {
			cancel()
			stopSession()
			bridge.Close()
			uploads.Wait()
		}()
		var pending []<-chan struct{}
		buf := make([]byte, httpChunk)
		for seq := uint64(0); ; seq++ {
			if len(pending) == httpUploadWindow {
				select {
				case <-pending[0]:
					pending = pending[1:]
				case <-life.Done():
					s.fail(life.Err())
					return
				}
			}
			n, err := bridge.Read(buf)
			if err != nil {
				s.fail(err)
				return
			}
			query := url.Values{"n": {strconv.FormatUint(seq, 10)}, "d": {base64.RawURLEncoding.EncodeToString(buf[:n])}}
			finished := make(chan struct{})
			pending = append(pending, finished)
			uploads.Add(1)
			go func() {
				defer uploads.Done()
				defer close(finished)
				upload, done := context.WithTimeout(life, 10*time.Second)
				defer done()
				response, err := httpRequest(upload, c.httpClient, c.params.Endpoint, token, query)
				if err == nil {
					var ack [1]byte
					_, readErr := io.ReadFull(response.Body, ack[:])
					response.Body.Close()
					if readErr != nil || ack[0] != 1 {
						err = errors.New("HTTP upload not acknowledged")
					}
				}
				if err != nil {
					s.fail(err)
					cancel()
				}
			}()
		}
	}()
	go s.run(prepare)
	select {
	case <-s.ready:
		if !stop() { // the deadline cancelled the session just now
			s.fail(ctx.Err())
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, failed(errHTTPFailed, ctx.Err())
			}
			return nil, ctx.Err()
		}
		return s, nil
	case <-s.done:
		cancel()
		// The deadline or a cancel ends the session too: it wins over "refused".
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, failed(errHTTPFailed, ctx.Err())
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errHTTPEnded
	case <-ctx.Done():
		s.fail(ctx.Err())
		cancel()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, failed(errHTTPFailed, ctx.Err())
		}
		return nil, ctx.Err()
	}
}
func httpDownload(body io.Reader, dst io.Writer, alive func()) error {
	// Large reads let the HTTP/2 client refresh its receive window less often.
	src := bufio.NewReaderSize(body, httpReadBuffer)
	var head [2]byte
	for {
		if _, err := io.ReadFull(src, head[:]); err != nil {
			return err
		}
		alive()
		n := int(binary.BigEndian.Uint16(head[:]))
		if n > httpChunk {
			return errors.New("invalid HTTP chunk")
		}
		if _, err := io.CopyN(dst, src, int64(n)); err != nil {
			return err
		}
	}
}

// HTTPExit serves http-v1, and http-v2 when it has an exit key. Dial must
// enforce the deployment's destination policy.
// It returns status 1 for a policy refusal and 2 for a connection failure.
type HTTPExit struct {
	key                          []byte
	keyed                        *handshake.Responder // nil without an exit key
	required                     bool                 // only sessions with the exit key are served
	sessionsPlain, sessionsKeyed atomic.Uint64
	path                         string
	dial                         func(string, uint16) (net.Conn, byte)
	mu                           sync.Mutex
	sessions                     map[string]*httpExitSession
	used                         map[string]time.Time
	closed                       bool
}
type httpExitSession struct {
	conn    net.Conn
	mu      sync.Mutex
	next    uint64
	pending map[uint64][]byte
	hashes  map[uint64][32]byte
	cancel  context.CancelFunc
}

// NewHTTPExit takes the exit's own keys: none, one, or two while a key is
// being replaced. Clients of routes without an exit key are served either way.
func NewHTTPExit(key []byte, path string, exitKeys []handshake.PrivateKey, dial func(string, uint16) (net.Conn, byte)) (*HTTPExit, error) {
	u, err := url.Parse(path)
	if len(key) != 32 || dial == nil || err != nil || len(path) < 2 || path[0] != '/' || u.Host != "" || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "" || u.ForceQuery {
		return nil, errors.New("invalid HTTP exit configuration")
	}
	e := &HTTPExit{key: wssKey(key, nil, "http-v1"), path: path, dial: dial, sessions: map[string]*httpExitSession{}, used: map[string]time.Time{}}
	if len(exitKeys) > 0 {
		if e.keyed, err = handshake.NewResponder(key, handshake.HTTP, exitKeys...); err != nil {
			return nil, err
		}
	}
	return e, nil
}

const (
	httpExitSessions = 128
	httpExitTokens   = 4096 // tokens remembered at once
)

// refusedLocked reports whether no session can start with token: it was used,
// there is no room, or the exit is closed.
func (e *HTTPExit) refusedLocked(token string) bool {
	if _, used := e.used[token]; used || e.closed || len(e.sessions) >= httpExitSessions {
		return true
	}
	if len(e.used) >= httpExitTokens {
		e.expireLocked()
	}
	return len(e.used) >= httpExitTokens
}

func (e *HTTPExit) expireLocked() {
	now := time.Now()
	for token, until := range e.used {
		if now.After(until) {
			delete(e.used, token)
		}
	}
}

// HTTPExitSessions counts the sessions an HTTP exit has started, without and
// with its exit key.
type HTTPExitSessions struct{ Plain, Keyed uint64 }

// Sessions returns the counts since the exit was made.
func (e *HTTPExit) Sessions() HTTPExitSessions {
	return HTTPExitSessions{Plain: e.sessionsPlain.Load(), Keyed: e.sessionsKeyed.Load()}
}

// RequireExitKey refuses clients that do not use the exit key. Call it before
// the exit serves.
func (e *HTTPExit) RequireExitKey() error {
	if e.keyed == nil {
		return errNoExitKey
	}
	e.required = true
	return nil
}

var errNoExitKey = errors.New("no exit key to require")

func (e *HTTPExit) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	for _, s := range e.sessions {
		s.cancel()
		s.conn.Close()
	}
	return nil
}
func (e *HTTPExit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-cache, private, max-age=0")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Content-Type", "application/octet-stream")
	if r.Method != http.MethodGet || r.URL.Path != e.path || r.ContentLength != 0 || len(r.TransferEncoding) > 0 || len(r.URL.RawQuery) > 5000 {
		http.NotFound(w, r)
		return
	}
	token := r.Header.Get(httpSessionHeader)
	if token == "" {
		token = r.Header.Get(httpLegacySessionHeader)
	}
	if r.URL.RawQuery != "" {
		e.upload(w, r, token)
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != token {
		http.NotFound(w, r)
		return
	}
	var request *handshake.Request // nil: the token of a route without an exit key
	var expires time.Time          // until when the token has to be remembered
	switch {
	case len(raw) == 40 && !e.required:
		sent := time.Unix(int64(binary.BigEndian.Uint64(raw[16:24])), 0)
		expires = sent.Add(5 * time.Minute)
		mac := hmac.New(sha256.New, wssKey(e.key, nil, "auth"))
		mac.Write(raw[:24])
		if time.Since(sent).Abs() > 5*time.Minute || !hmac.Equal(mac.Sum(nil)[:wssTag], raw[24:]) {
			http.NotFound(w, r)
			return
		}
	case e.keyed != nil:
		// What would be refused anyway is dropped before the key agreement.
		e.mu.Lock()
		refused := e.refusedLocked(token)
		e.mu.Unlock()
		if refused {
			http.NotFound(w, r)
			return
		}
		if request, err = e.keyed.Accept(raw, nil, time.Now()); err != nil {
			http.NotFound(w, r)
			return
		}
		expires = request.Expires
	default:
		http.NotFound(w, r)
		return
	}
	e.mu.Lock()
	e.expireLocked()
	if e.refusedLocked(token) {
		e.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	life, cancel := context.WithCancel(r.Context())
	local, bridge := net.Pipe()
	entry := &httpExitSession{conn: bridge, cancel: cancel}
	e.sessions[token] = entry
	e.used[token] = expires
	e.mu.Unlock()
	if request == nil {
		e.sessionsPlain.Add(1)
	} else {
		e.sessionsKeyed.Add(1)
	}
	defer func() {
		cancel()
		local.Close()
		bridge.Close()
		e.mu.Lock()
		delete(e.sessions, token)
		e.mu.Unlock()
	}()
	rec := &wssRecords{conn: local}
	var first []byte // sent ahead of the first record
	if request == nil {
		first = make([]byte, wssSalt)
		rand.Read(first)
		nonce := raw[:16]
		rec.open, rec.seal = wssAEAD(wssKey(e.key, nonce, "c2s")), wssAEAD(wssKey(e.key, slices.Concat(nonce, first), "s2c"))
	} else {
		response, keys, err := request.Reply()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		first = response
		rec.open, rec.seal = wssAEAD(keys.ClientToExit[:]), wssAEAD(keys.ExitToClient[:])
	}
	s := newWSSSession(life, nil, rec, 32, e.dial, nil)
	defer s.fail(net.ErrClosed)
	go func() {
		if _, err := local.Write(first); err != nil {
			s.fail(err)
			return
		}
		if err := s.send(frameHello, 0, []byte{0, 32}); err != nil {
			return
		}
		timer := time.AfterFunc(10*time.Second, cancel)
		s.run(func() error {
			frame, err := s.rec.read()
			timer.Stop()
			if err != nil {
				return err
			}
			return s.handle(frame)
		})
	}()
	stop := context.AfterFunc(life, func() { local.Close(); bridge.Close() })
	defer stop()
	chunks := make(chan []byte)
	go func() {
		defer close(chunks)
		for {
			buf := make([]byte, httpChunk)
			n, err := bridge.Read(buf)
			if err != nil {
				return
			}
			select {
			case chunks <- buf[:n]:
			case <-life.Done():
				return
			}
		}
	}()
	ticker := time.NewTicker(httpKeepAlive)
	defer ticker.Stop()
	rc := http.NewResponseController(w)
	for {
		var data []byte
		select {
		case b, ok := <-chunks:
			if !ok {
				return
			}
			data = b
		case <-ticker.C:
		case <-life.Done():
			return
		}
		rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		packet := binary.BigEndian.AppendUint16(nil, uint16(len(data)))
		packet = append(packet, data...)
		if _, err := w.Write(packet); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			return
		}
	}
}
func (e *HTTPExit) upload(w http.ResponseWriter, r *http.Request, token string) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 2 || len(q["n"]) != 1 || len(q["d"]) != 1 {
		http.NotFound(w, r)
		return
	}
	seq, err := strconv.ParseUint(q.Get("n"), 10, 64)
	data, decodeErr := base64.RawURLEncoding.DecodeString(q.Get("d"))
	if err != nil || decodeErr != nil || len(data) == 0 || len(data) > httpChunk {
		http.NotFound(w, r)
		return
	}
	e.mu.Lock()
	entry := e.sessions[token]
	e.mu.Unlock()
	if entry == nil {
		http.NotFound(w, r)
		return
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	sum := sha256.Sum256(data)
	if seq < entry.next && entry.next-seq > httpUploadWindow || seq >= entry.next && seq-entry.next >= httpUploadWindow {
		http.NotFound(w, r)
		return
	}
	if previous, ok := entry.hashes[seq]; ok {
		if sum == previous {
			w.Write([]byte{1})
			return
		}
		http.NotFound(w, r)
		return
	}
	if seq < entry.next {
		http.NotFound(w, r)
		return
	}
	if entry.pending == nil {
		entry.pending = make(map[uint64][]byte)
		entry.hashes = make(map[uint64][32]byte)
	}
	entry.pending[seq] = data
	entry.hashes[seq] = sum
	for data, ok := entry.pending[entry.next]; ok; data, ok = entry.pending[entry.next] {
		entry.conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
		if _, err := entry.conn.Write(data); err != nil {
			entry.cancel()
			entry.conn.Close()
			http.NotFound(w, r)
			return
		}
		delete(entry.pending, entry.next)
		entry.next++
		if entry.next > httpUploadWindow {
			delete(entry.hashes, entry.next-httpUploadWindow-1)
		}
	}
	w.Write([]byte{1})
}

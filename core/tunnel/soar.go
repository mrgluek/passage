package tunnel

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/soar"
)

type soarClient interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	Established() bool
	PathStats() []soar.PathStat
	Close() error
}

// lazySoar starts the transport on demand and releases it after an idle period.
type lazySoar struct {
	newClient func() (soarClient, error)
	idle      time.Duration
	mu        sync.Mutex
	client    soarClient
	users     int
	open      int // users with a connection, not counting dials in progress
	timer     *time.Timer
	idleGen   uint64
	closed    bool
	// snap is the last answer of the client's own Established and PathStats.
	// Those wait for the client's lock, which its send loop can hold for as
	// long as a socket write blocks, so callers read the snapshot instead.
	snap       atomic.Pointer[soarSnap]
	refreshing atomic.Bool
	wait       time.Duration // how long a read waits for a fresh snapshot
}

type soarSnap struct {
	client      soarClient
	established bool
	paths       []soar.PathStat
}

const soarSnapWait = 20 * time.Millisecond

func newLazySoar(cfg soar.Config) *lazySoar {
	return &lazySoar{
		newClient: func() (soarClient, error) { return soar.NewClient(cfg) },
		idle:      90 * time.Second,
	}
}

func (c *lazySoar) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if c.client == nil {
		client, err := c.newClient()
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		c.client = client
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.idleGen++
	c.users++
	client := c.client
	c.mu.Unlock()
	conn, err := client.DialContext(ctx, network, addr)
	if err != nil {
		c.release()
		return nil, err
	}
	c.mu.Lock()
	closed := c.closed
	if !closed {
		c.open++
	}
	c.mu.Unlock()
	if closed {
		conn.Close()
		c.release()
		return nil, net.ErrClosed
	}
	return &soarConn{Conn: conn, release: c.closeStream}, nil
}

func (c *lazySoar) closeStream() {
	c.mu.Lock()
	c.open--
	c.mu.Unlock()
	c.release()
}

// streams is the number of open connections.
func (c *lazySoar) streams() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.open
}

func (c *lazySoar) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.users--
	if !c.closed && c.users == 0 {
		c.idleGen++
		gen := c.idleGen
		c.timer = time.AfterFunc(c.idle, func() { c.closeIdle(gen) })
	}
}

func (c *lazySoar) closeIdle(gen uint64) {
	c.mu.Lock()
	if c.closed || c.idleGen != gen || c.users != 0 || c.client == nil {
		c.mu.Unlock()
		return
	}
	client := c.client
	c.client = nil
	c.timer = nil
	c.mu.Unlock()
	client.Close()
}

// snapshot returns the client's last known state without ever blocking on it
// for longer than c.wait: a refresh runs in the background, one at a time.
func (c *lazySoar) snapshot() *soarSnap {
	c.mu.Lock()
	client := c.client
	c.mu.Unlock()
	if client == nil {
		return nil
	}
	var done chan struct{}
	if c.refreshing.CompareAndSwap(false, true) {
		done = make(chan struct{})
		go func() {
			defer close(done)
			defer c.refreshing.Store(false)
			s := &soarSnap{client: client, established: client.Established(), paths: client.PathStats()}
			c.snap.Store(s)
		}()
	}
	if done != nil {
		wait := c.wait
		if wait == 0 {
			wait = soarSnapWait
		}
		t := time.NewTimer(wait)
		select {
		case <-done:
		case <-t.C:
		}
		t.Stop()
	}
	if s := c.snap.Load(); s != nil && s.client == client {
		return s
	}
	return &soarSnap{client: client}
}

func (c *lazySoar) Established() bool {
	s := c.snapshot()
	return s != nil && s.established
}

func (c *lazySoar) PathStats() []soar.PathStat {
	s := c.snapshot()
	if s == nil {
		return nil
	}
	return s.paths
}

func (c *lazySoar) Close() error {
	c.mu.Lock()
	c.closed = true
	c.idleGen++
	if c.timer != nil {
		c.timer.Stop()
	}
	client := c.client
	c.client = nil
	c.mu.Unlock()
	if client != nil {
		return client.Close()
	}
	return nil
}

type soarConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *soarConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func (c *soarConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}

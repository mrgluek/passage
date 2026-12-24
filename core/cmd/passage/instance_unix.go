//go:build !windows

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// One Passage per settings folder: the running one holds a lock in the folder
// and answers on a socket in a folder only its user can open. The lock file
// says where the socket is.
const (
	instanceLock   = "passage.lock"
	instanceSocket = "open.sock"
	instancePrefix = "passage-"
	// A link with every byte escaped in JSON, and the rest of the request.
	maxInstanceMessage = 6*maxLaunchLink + 256
)

// errNotRunning: no process holds the folder.
var errNotRunning = errors.New("Passage is not running")

type instanceRequest struct {
	Cmd  string `json:"cmd"` // "open", "url" or "quit"
	Link string `json:"link,omitempty"`
}

type instanceReply struct {
	URL   string `json:"url,omitempty"`
	Error string `json:"error,omitempty"`
}

type instance struct {
	lock     *os.File
	listener net.Listener
	dir      string // the socket's folder
	serving  sync.WaitGroup
	once     sync.Once
}

// claimInstance returns nil and no error when another process holds dir.
// The socket goes to a new folder under runtimeDir, or /tmp.
func claimInstance(dir, runtimeDir string) (*instance, error) {
	lock, err := os.OpenFile(filepath.Join(dir, instanceLock), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, nil
		}
		return nil, err
	}
	removeStaleSocket(readEndpoint(lock))
	// Until the new socket is there, the old address must not be tried.
	if err = lock.Truncate(0); err != nil {
		lock.Close()
		return nil, err
	}
	i := &instance{lock: lock}
	// A socket path has a length limit; a long runtime folder is not used.
	if runtimeDir == "" || !filepath.IsAbs(runtimeDir) || len(runtimeDir) > 64 {
		runtimeDir = "/tmp"
	}
	i.dir, err = os.MkdirTemp(runtimeDir, instancePrefix)
	if err != nil && runtimeDir != "/tmp" {
		i.dir, err = os.MkdirTemp("/tmp", instancePrefix)
	}
	if err == nil {
		i.listener, err = net.Listen("unix", filepath.Join(i.dir, instanceSocket))
	}
	if err == nil {
		_, err = lock.WriteAt([]byte(filepath.Join(i.dir, instanceSocket)), 0)
	}
	if err != nil {
		i.close()
		return nil, err
	}
	return i, nil
}

func readEndpoint(lock *os.File) string {
	var b [256]byte
	n, _ := lock.ReadAt(b[:], 0)
	return strings.TrimSpace(string(b[:n]))
}

// privateSocket reports whether path is a socket of ours in a folder that
// only this user can open, so the lock file cannot point us elsewhere.
func privateSocket(path string) bool {
	dir := filepath.Dir(path)
	if filepath.Base(path) != instanceSocket || !strings.HasPrefix(filepath.Base(dir), instancePrefix) {
		return false
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// removeStaleSocket removes what a run that crashed left behind.
func removeStaleSocket(path string) {
	if privateSocket(path) {
		os.Remove(path)
		os.Remove(filepath.Dir(path)) // only when empty
	}
}

// serve answers requests until close. quit runs after the answer to "quit".
func (i *instance) serve(handle func(instanceRequest) instanceReply, quit func()) {
	i.serving.Add(1)
	go func() {
		defer i.serving.Done()
		for {
			conn, err := i.listener.Accept()
			if err != nil {
				return
			}
			i.serving.Add(1)
			go func() {
				defer i.serving.Done()
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				var req instanceRequest
				if json.NewDecoder(io.LimitReader(conn, maxInstanceMessage)).Decode(&req) != nil {
					return
				}
				json.NewEncoder(conn).Encode(handle(req))
				if req.Cmd == "quit" {
					quit()
				}
			}()
		}
	}()
}

func (i *instance) close() {
	i.once.Do(func() {
		if i.listener != nil {
			i.listener.Close()
		}
		i.serving.Wait()
		if i.dir != "" {
			os.RemoveAll(i.dir)
		}
		i.lock.Close()
	})
}

// askInstance sends a request to the Passage that holds dir, waiting up to
// limit for one that is still starting. errNotRunning: nothing holds it.
func askInstance(dir string, req instanceRequest, limit time.Duration) (instanceReply, error) {
	deadline := time.Now().Add(limit)
	for {
		reply, sent, err := tryInstance(dir, req, deadline)
		if err == nil {
			if reply.Error != "" {
				return reply, errors.New(reply.Error)
			}
			return reply, nil
		}
		// The holder left without answering, such as -restore-proxy does: the
		// caller takes its place. It closes its socket before it lets go of
		// the folder, so after a request that reached it, give it a moment.
		var wait time.Duration
		if sent {
			wait = 2 * time.Second
		}
		if instanceGone(dir, wait) {
			return instanceReply{}, errNotRunning
		}
		// A request that reached the other side is not sent twice.
		if sent || !time.Now().Before(deadline) {
			return instanceReply{}, errors.New("could not contact the running Passage")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func tryInstance(dir string, req instanceRequest, deadline time.Time) (reply instanceReply, sent bool, err error) {
	lock, err := os.Open(filepath.Join(dir, instanceLock))
	if err != nil {
		return reply, false, err
	}
	path := readEndpoint(lock)
	lock.Close()
	if !privateSocket(path) {
		return reply, false, errors.New("no socket yet")
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return reply, false, err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	if err = json.NewEncoder(conn).Encode(req); err != nil {
		return reply, false, err
	}
	err = json.NewDecoder(io.LimitReader(conn, maxInstanceMessage)).Decode(&reply)
	return reply, true, err
}

// instanceGone waits until no process holds dir.
func instanceGone(dir string, limit time.Duration) bool {
	lock, err := os.OpenFile(filepath.Join(dir, instanceLock), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return false
	}
	defer lock.Close()
	for deadline := time.Now().Add(limit); ; time.Sleep(100 * time.Millisecond) {
		if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
	}
}

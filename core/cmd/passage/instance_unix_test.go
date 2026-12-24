//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstance(t *testing.T) {
	dir, runtimeDir := t.TempDir(), shortDir(t)
	first, err := claimInstance(dir, runtimeDir)
	if err != nil || first == nil {
		t.Fatal(first, err)
	}
	defer first.close()
	if second, err := claimInstance(dir, runtimeDir); err != nil || second != nil {
		t.Fatal("a second Passage for the same folder:", second, err)
	}
	socket := filepath.Join(first.dir, instanceSocket)
	if !strings.HasPrefix(socket, runtimeDir) || !privateSocket(socket) {
		t.Fatal("socket not private in the runtime folder:", socket)
	}
	if fi, err := os.Stat(filepath.Join(dir, instanceLock)); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("lock file:", fi, err)
	}

	got := make(chan instanceRequest, 4)
	quit := make(chan struct{}, 1)
	// A request made before the server answers waits for it.
	answered := make(chan instanceReply, 1)
	go func() {
		r, err := askInstance(dir, instanceRequest{Cmd: "open", Link: "passage://x"}, 5*time.Second)
		if err != nil {
			t.Error(err)
		}
		answered <- r
	}()
	time.Sleep(50 * time.Millisecond)
	first.serve(func(r instanceRequest) instanceReply {
		got <- r
		return instanceReply{URL: "http://127.0.0.1:1/?t=a"}
	}, func() { quit <- struct{}{} })
	if r := <-answered; r.URL != "http://127.0.0.1:1/?t=a" {
		t.Fatal(r)
	}
	if r := <-got; r.Cmd != "open" || r.Link != "passage://x" {
		t.Fatal(r)
	}
	// The longest link a launch accepts gets through, escaped or not.
	long := "passage://add/#" + strings.Repeat("<", maxLaunchLink-15)
	if _, err := askInstance(dir, instanceRequest{Cmd: "open", Link: long}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if r := <-got; r.Link != long {
		t.Fatal("long link cut:", len(r.Link))
	}
	if _, err := askInstance(dir, instanceRequest{Cmd: "quit"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	select {
	case <-quit:
	case <-time.After(5 * time.Second):
		t.Fatal("quit not called")
	}
	if instanceGone(dir, 0) {
		t.Fatal("gone while it holds the folder")
	}
	first.close()
	if _, err := askInstance(dir, instanceRequest{Cmd: "url"}, 5*time.Second); !errors.Is(err, errNotRunning) {
		t.Fatal("asking nobody:", err)
	}
	if !instanceGone(dir, time.Second) {
		t.Fatal("still held after close")
	}
	if _, err := os.Stat(filepath.Dir(socket)); !os.IsNotExist(err) {
		t.Fatal("socket folder left behind")
	}
}

// What a crash leaves: the lock file and a socket folder, no lock held.
func TestInstanceAfterCrash(t *testing.T) {
	dir, runtimeDir := t.TempDir(), shortDir(t)
	stale := filepath.Join(runtimeDir, instancePrefix+"old")
	if err := os.Mkdir(stale, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(stale, instanceSocket)
	os.WriteFile(socket, nil, 0600)
	os.WriteFile(filepath.Join(dir, instanceLock), []byte(socket), 0600)
	if _, err := askInstance(dir, instanceRequest{Cmd: "url"}, 5*time.Second); !errors.Is(err, errNotRunning) {
		t.Fatal("a dead socket answered:", err)
	}
	i, err := claimInstance(dir, runtimeDir)
	if err != nil || i == nil {
		t.Fatal("the lock of a crashed run is kept:", err)
	}
	defer i.close()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale socket folder kept")
	}
}

// A lock file must not send a link anywhere but to our own private socket.
func TestPrivateSocket(t *testing.T) {
	base := shortDir(t)
	open := filepath.Join(base, instancePrefix+"open")
	os.Mkdir(open, 0700)
	os.Chmod(open, 0777)
	other := filepath.Join(base, "other")
	os.Mkdir(other, 0700)
	link := filepath.Join(base, instancePrefix+"link")
	os.Symlink(other, link)
	for _, path := range []string{
		"", "open.sock", filepath.Join(open, instanceSocket), filepath.Join(other, instanceSocket),
		filepath.Join(link, instanceSocket), filepath.Join(base, instancePrefix+"none", instanceSocket),
	} {
		if privateSocket(path) {
			t.Errorf("accepted %q", path)
		}
	}
}

// shortDir keeps socket paths below the platform's limit.
func shortDir(t *testing.T) string {
	dir, err := os.MkdirTemp("/tmp", "pt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// A holder that leaves without answering, as -restore-proxy does, leaves the
// folder to the one that asked.
func TestInstanceHolderThatDoesNotAnswer(t *testing.T) {
	dir := t.TempDir()
	holder, err := claimInstance(dir, shortDir(t))
	if err != nil || holder == nil {
		t.Fatal(holder, err)
	}
	time.AfterFunc(300*time.Millisecond, holder.close)
	if _, err := askInstance(dir, instanceRequest{Cmd: "open"}, 5*time.Second); !errors.Is(err, errNotRunning) {
		t.Fatal(err)
	}
}

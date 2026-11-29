package main

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStallGuardDumpsOncePerStall(t *testing.T) {
	a := newApp(t.TempDir(), "test", "", "en", &fakePlatform{})
	a.stall.limit = 50 * time.Millisecond
	a.mu.Lock() // another goroutine is stuck holding the lock
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); a.tick() }()
	time.Sleep(300 * time.Millisecond)
	a.mu.Unlock()
	wg.Wait()
	b, err := os.ReadFile(a.path(stallName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "goroutine ") || !strings.Contains(string(b), "tick ran longer") {
		t.Fatalf("no stacks written: %.200s", b)
	}
	if n := strings.Count(a.log.text(100), "stall: tick over"); n != 1 {
		t.Fatalf("%d stall lines, want 1:\n%s", n, a.log.text(100))
	}
}

func TestStallGuardQuietWhenFast(t *testing.T) {
	a := newApp(t.TempDir(), "test", "", "en", &fakePlatform{})
	a.stall.limit = 200 * time.Millisecond
	a.tick()
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(a.path(stallName)); err == nil {
		t.Fatal("stacks written for a fast tick")
	}
}

func TestStallDumpIsCapped(t *testing.T) {
	g := &stallGuard{limit: time.Millisecond, path: t.TempDir() + "/s.txt"}
	var stop sync.WaitGroup
	quit := make(chan struct{})
	for i := 0; i < 2000; i++ {
		stop.Add(1)
		go func() { defer stop.Done(); <-quit }()
	}
	g.dump("test")
	close(quit)
	stop.Wait()
	fi, err := os.Stat(g.path)
	if err != nil || fi.Size() > stallMax+64 {
		t.Fatalf("size %v err %v, want at most %d", fi, err, stallMax)
	}
}

func TestWaitDone(t *testing.T) {
	done := make(chan struct{})
	if waitDone(done, 20*time.Millisecond) {
		t.Fatal("reported done")
	}
	close(done)
	if !waitDone(done, time.Second) {
		t.Fatal("missed done")
	}
}

func TestLongestLockWait(t *testing.T) {
	dump := "goroutine 7 [sync.Mutex.Lock, 3 minutes]:\nsync.runtime_SemacquireMutex(0x1)\n\truntime/sema.go:95 +0x1\nsync.(*Mutex).Lock(0x2)\n\tsync/mutex.go:90 +0x2\ngithub.com/x/soar.(*Client).linkDown(0xc0)\n\t/m/soar/client.go:633 +0x3\n\n" +
		"goroutine 8 [sync.Mutex.Lock]:\nsync.(*Mutex).Lock(0x2)\n\tsync/mutex.go:90 +0x2\nmain.(*App).tick(0xc1)\n\t/src/app.go:10 +0x3\n\n" +
		"goroutine 9 [IO wait]:\nmain.other()\n\t/src/o.go:1 +0x1\n"
	got := longestLockWait(dump)
	if !strings.Contains(got, "linkDown") || !strings.Contains(got, "client.go:633") || !strings.Contains(got, "3 min") {
		t.Fatalf("got %q", got)
	}
	if longestLockWait("goroutine 1 [running]:\nmain.main()\n\t/a.go:1 +0x1\n") != "" {
		t.Fatal("named a waiter when none waits")
	}
}

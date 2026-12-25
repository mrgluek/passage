package exitcli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestGenKeyAndReadKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exit.key")
	var out bytes.Buffer
	if err := GenKey([]string{path}, &out); err != nil {
		t.Fatal(err)
	}
	keys, err := ReadKeys([]string{path})
	if err != nil || len(keys) != 1 {
		t.Fatal(len(keys), err)
	}
	// Only the public half is printed, marked as such; the file has no mark.
	if out.String() != "exit-public:"+keys[0].Public().String()+"\n" || strings.Contains(out.String(), keys[0].Encode()) {
		t.Fatalf("printed %q", out.String())
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != keys[0].Encode()+"\n" {
		t.Fatal("key file", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	// A key is never overwritten.
	if err := GenKey([]string{path}, io.Discard); err == nil {
		t.Fatal("overwrote a key")
	}
	if again, _ := ReadKeys([]string{path}); len(again) != 1 || again[0].Public() != keys[0].Public() {
		t.Fatal("the key changed")
	}
	for _, args := range [][]string{nil, {""}, {"-config"}, {path, path}} {
		if err := GenKey(args, io.Discard); err == nil {
			t.Error("accepted", args)
		}
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadKeys(nil); err != nil || got != nil {
		t.Fatal(len(got), err)
	}
	for _, path := range []string{bad, filepath.Join(dir, "missing")} {
		if _, err := ReadKeys([]string{path}); err == nil {
			t.Fatal("accepted", path)
		}
	}
}

type writes chan string

func (w writes) Write(b []byte) (int, error) {
	select {
	case w <- string(b):
	default:
	}
	return len(b), nil
}

func TestReport(t *testing.T) {
	Report(context.Background(), 0, nil, nil) // off: returns at once
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(writes, 1)
	go Report(ctx, time.Millisecond, out, func() string { return "sessions" })
	select {
	case got := <-out:
		if got != "sessions\n" {
			t.Fatalf("%q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no line")
	}
}

package mpath

import (
	"bytes"
	"testing"
	"time"
)

func TestWireRoundTripAndTamper(t *testing.T) {
	id := [16]byte{9, 8, 7}
	mac := newMac(bytes.Repeat([]byte{5}, 32), "c2s", id)
	for _, typ := range []byte{typeHello, typeData} {
		in := packet{typ: typ, flags: flagFin | flagPing, session: id, pseq: 7, seq: 11, cum: 5, wnd: 512, echo: 3,
			sack: []rng{{6, 8}, {10, 11}}, pathID: [8]byte{1, 2, 3}, unix: 1700000000, rate: 123456, payload: []byte("payload")}
		if typ == typeData {
			in.pathID, in.unix, in.rate = [8]byte{}, 0, 0
		}
		b := in.marshal(nil, mac)
		out, ok := parse(b, mac)
		if !ok || out.typ != in.typ || out.seq != 11 || out.cum != 5 || len(out.sack) != 2 || out.sack[1] != (rng{10, 11}) ||
			string(out.payload) != "payload" || out.pathID != in.pathID || out.unix != in.unix || out.rate != in.rate || out.flags != in.flags {
			t.Fatalf("round trip failed: %+v ok=%v", out, ok)
		}
		for i := range b {
			c := bytes.Clone(b)
			c[i] ^= 1
			if _, ok := parse(c, mac); ok {
				t.Fatalf("flipped byte %d accepted", i)
			}
		}
		if _, ok := parse(b, newMac(bytes.Repeat([]byte{5}, 32), "s2c", id)); ok {
			t.Fatal("wrong direction key accepted")
		}
		if _, ok := parse(b[:len(b)-1], mac); ok {
			t.Fatal("truncated packet accepted")
		}
	}
}

func TestV1TypesRejected(t *testing.T) {
	b := make([]byte, 100)
	for _, typ := range []byte{0, 1, 2, 5} {
		b[0] = typ
		if _, _, ok := peek(b); ok {
			t.Fatalf("type %d accepted", typ)
		}
	}
}

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	for _, n := range []uint32{1, 2, 5, 3} {
		if !w.accept(n) {
			t.Fatalf("%d refused", n)
		}
	}
	for _, n := range []uint32{1, 2, 3, 5} {
		if w.accept(n) {
			t.Fatalf("replayed %d accepted", n)
		}
	}
	w.accept(200)
	if w.accept(100) {
		t.Fatal("very old value accepted")
	}
	if !w.accept(199) || w.accept(199) {
		t.Fatal("window edge")
	}
}

func TestPacerRate(t *testing.T) {
	p := pacer{rate: 200000}
	start := time.Now()
	now := start
	sent := 0
	for now.Sub(start) < 5*time.Second {
		if !p.readyAt().After(now) {
			p.take(1100, now)
			sent += 1100
		}
		now = now.Add(time.Millisecond)
	}
	got := float64(sent) / 5
	if got < 195000 || got > 205000 {
		t.Fatalf("paced %.0f B/s, want 200000", got)
	}
}

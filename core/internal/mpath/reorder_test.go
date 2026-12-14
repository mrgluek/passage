package mpath

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

// checkReorder drives a reorder buffer with an arbitrary insert sequence and
// checks the invariants: bounded size, in-order exactly-once delivery, and
// consistent selective-ack ranges.
func checkReorder(t testing.TB, max int, seqs []uint32) {
	r := newReorder(max)
	seen := map[uint32]bool{}
	var delivered uint32
	for _, seq := range seqs {
		res := r.insert(seq, rpkt{payload: binary.BigEndian.AppendUint32(nil, seq)})
		switch {
		case seq < delivered:
			if res != insertStale {
				t.Fatalf("seq %d below next %d: %v", seq, delivered, res)
			}
		case uint64(seq) >= uint64(delivered)+uint64(max):
			if res != insertOutside {
				t.Fatalf("seq %d outside window: %v", seq, res)
			}
		case seen[seq]:
			if res != insertDup {
				t.Fatalf("seq %d duplicate: %v", seq, res)
			}
		default:
			if res != insertOK {
				t.Fatalf("seq %d: %v", seq, res)
			}
			seen[seq] = true
		}
		if r.len() > max {
			t.Fatalf("buffer holds %d > %d", r.len(), max)
		}
		held := 0
		prevEnd := uint32(0)
		for i, g := range r.ranges(1 << 20) {
			if g.end <= g.start || i > 0 && g.start <= prevEnd {
				t.Fatalf("bad ranges %v", g)
			}
			prevEnd = g.end
			held += int(g.end - g.start)
		}
		if held != r.len() {
			t.Fatalf("ranges cover %d, buffer holds %d", held, r.len())
		}
		for {
			p, ok := r.pop()
			if !ok {
				break
			}
			if got := binary.BigEndian.Uint32(p.payload); got != delivered {
				t.Fatalf("delivered %d, want %d", got, delivered)
			}
			delivered++
		}
		if delivered != r.next {
			t.Fatalf("next %d, delivered %d", r.next, delivered)
		}
	}
}

func TestReorderProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 300; round++ {
		max := 1 + rng.Intn(64)
		n := 1 + rng.Intn(400)
		seqs := make([]uint32, 0, n*2)
		// A shuffled run with duplicates, stale and far-future values.
		perm := rng.Perm(n)
		for _, p := range perm {
			seqs = append(seqs, uint32(p))
			switch rng.Intn(10) {
			case 0:
				seqs = append(seqs, uint32(p))
			case 1:
				seqs = append(seqs, uint32(rng.Intn(n+max*2)))
			case 2:
				seqs = append(seqs, rng.Uint32())
			}
		}
		checkReorder(t, max, seqs)
	}
}

func TestReorderDeliversEverythingInWindow(t *testing.T) {
	r := newReorder(32)
	order := rand.New(rand.NewSource(2)).Perm(32)
	for _, s := range order {
		if r.insert(uint32(s), rpkt{}) != insertOK {
			t.Fatal("insert refused")
		}
	}
	n := 0
	for {
		if _, ok := r.pop(); !ok {
			break
		}
		n++
	}
	if n != 32 || r.len() != 0 {
		t.Fatalf("delivered %d, left %d", n, r.len())
	}
}

func FuzzReorder(f *testing.F) {
	f.Add(uint8(8), []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 3, 255, 255, 255, 255})
	f.Add(uint8(1), []byte{0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, max uint8, raw []byte) {
		var seqs []uint32
		for len(raw) >= 4 {
			seqs = append(seqs, binary.BigEndian.Uint32(raw)%300)
			raw = raw[4:]
		}
		checkReorder(t, int(max%64)+1, seqs)
	})
}

func FuzzParse(f *testing.F) {
	id := [16]byte{1}
	mac := newMac(make([]byte, 32), "c2s", id)
	pk := packet{typ: typeHello, session: id, pseq: 1, seq: 2, sack: []rng{{3, 5}}, payload: []byte("x")}
	f.Add(pk.marshal(nil, mac))
	f.Fuzz(func(t *testing.T, b []byte) {
		parse(b, mac) // must not panic
		peek(b)
	})
}

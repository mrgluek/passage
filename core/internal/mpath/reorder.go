package mpath

import "slices"

type rpkt struct {
	payload []byte
	fin     bool
}

type insertResult int

const (
	insertOK insertResult = iota
	insertDup
	insertStale
	insertOutside
)

// reorder holds out-of-order packets inside a fixed window starting at next.
// Memory is bounded by max packets, whatever the peer sends.
type reorder struct {
	next uint32
	max  int
	buf  map[uint32]rpkt
}

func newReorder(max int) *reorder { return &reorder{max: max, buf: map[uint32]rpkt{}} }

func (r *reorder) insert(seq uint32, p rpkt) insertResult {
	switch {
	case seq < r.next:
		return insertStale
	case uint64(seq) >= uint64(r.next)+uint64(r.max):
		return insertOutside
	}
	if _, ok := r.buf[seq]; ok {
		return insertDup
	}
	r.buf[seq] = p
	return insertOK
}

// pop returns the packet at next, if present, and advances.
func (r *reorder) pop() (rpkt, bool) {
	p, ok := r.buf[r.next]
	if !ok {
		return rpkt{}, false
	}
	delete(r.buf, r.next)
	r.next++
	return p, true
}

func (r *reorder) len() int { return len(r.buf) }

// ranges returns up to n held ranges, lowest first, each [start, end).
func (r *reorder) ranges(n int) []rng {
	if len(r.buf) == 0 {
		return nil
	}
	keys := make([]uint32, 0, len(r.buf))
	for k := range r.buf {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var out []rng
	for _, k := range keys {
		if m := len(out); m > 0 && out[m-1].end == k {
			out[m-1].end++
			continue
		}
		if len(out) == n {
			break
		}
		out = append(out, rng{k, k + 1})
	}
	return out
}

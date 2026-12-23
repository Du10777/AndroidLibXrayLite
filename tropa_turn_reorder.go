package libv2ray

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// Receive reorder buffer of the bridge (downlink: core -> Xray WireGuard).
//
// The 16-30 TURN connections of the core shuffle 30-45% of the downlink WireGuard packets (up to
// tens deep, task 10). The TCP inside the tunnel then answers with duplicate ACKs and the sender
// (the WG inbound of Xray on the server) keeps cutting its window. Here transport-data messages
// (WireGuard type 4: receiver index and a 64-bit counter in the clear header) are held per
// receiver index until the missing counter comes, at most `wait`; then the held ones go out in
// order and the hole is skipped. Handshakes and cookies (types 1-3), late packets and repeats go
// through at once (WireGuard has its own replay window). A new receiver index (rekey) gets its own
// queue.

const (
	tropaTurnReorderWindow  = 256 // counters a queue may hold ahead of the expected one
	tropaTurnReorderQueues  = 4   // receiver indexes kept at once (the current key and the previous ones)
	tropaTurnReorderSlotCap = 2048
	tropaTurnReorderMaxMs   = 1000
	tropaTurnWGHeader       = 16 // type(1) reserved(3) receiver(4) counter(8)
)

type tropaTurnReorderSlot struct {
	buf []byte // reused, cap tropaTurnReorderSlotCap (bigger packets get their own)
	at  time.Time
	ok  bool
}

type tropaTurnReorderQueue struct {
	used     bool
	idx      uint32
	next     uint64 // the expected counter
	held     int
	deadline time.Time // when the oldest held packet must go
	use      uint64    // last use, for eviction
	slots    []tropaTurnReorderSlot
}

type tropaTurnReorderStats struct {
	held     atomic.Int64 // packets held for a missing counter
	inOrder  atomic.Int64 // held packets released because the gap filled
	timedOut atomic.Int64 // held packets released by the timeout, the buffer limit or a rekey eviction
	late     atomic.Int64 // packets below the expected counter or repeats, passed at once
	skipped  atomic.Int64 // counters given up (holes skipped)
}

type tropaTurnReorder struct {
	wait time.Duration // 0: off, everything passes at once
	emit func([]byte)  // called under mu (except on the pass-through path): keeps the order

	mu      sync.Mutex
	qs      [tropaTurnReorderQueues]tropaTurnReorderQueue
	tick    uint64
	timer   *time.Timer
	timerAt time.Time // zero: not armed
	closed  bool

	st tropaTurnReorderStats
}

func newTropaTurnReorder(waitMs int, emit func([]byte)) *tropaTurnReorder {
	if waitMs > tropaTurnReorderMaxMs {
		waitMs = tropaTurnReorderMaxMs
	}
	r := &tropaTurnReorder{emit: emit}
	if waitMs > 0 {
		r.wait = time.Duration(waitMs) * time.Millisecond
		r.timer = time.AfterFunc(time.Hour, r.onTimer)
		r.timer.Stop()
	}
	return r
}

// tropaTurnWGData returns the receiver index and counter of a WireGuard transport-data message.
func tropaTurnWGData(b []byte) (uint32, uint64, bool) {
	if len(b) < tropaTurnWGHeader || b[0] != 4 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(b[4:8]), binary.LittleEndian.Uint64(b[8:16]), true
}

// push takes one datagram from the core; b is reused by the caller after push returns.
func (r *tropaTurnReorder) push(b []byte) {
	if r.wait == 0 {
		r.emit(b)
		return
	}
	idx, c, ok := tropaTurnWGData(b)
	if !ok {
		r.emit(b)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.tick++
	q := r.queue(idx)
	q.use = r.tick
	if !q.used { // a new receiver index: this packet sets the start
		q.used, q.idx, q.next = true, idx, c+1
		r.emit(b)
		return
	}
	if c < q.next {
		r.st.late.Add(1)
		r.emit(b)
		return
	}
	if c-q.next >= tropaTurnReorderWindow {
		// Too far ahead for the buffer: give up the holes, send what is held, resync on c.
		r.flush(q, &r.st.timedOut)
		r.st.skipped.Add(int64(c - q.next))
		q.next = c
	}
	if c == q.next {
		r.emit(b)
		q.next++
		if q.held > 0 {
			r.drain(q, &r.st.inOrder)
			r.reDeadline(q)
		}
		return
	}
	s := &q.slots[c%tropaTurnReorderWindow]
	if s.ok { // a repeat of a held counter
		r.st.late.Add(1)
		r.emit(b)
		return
	}
	if cap(s.buf) < len(b) {
		n := tropaTurnReorderSlotCap
		if len(b) > n {
			n = len(b)
		}
		s.buf = make([]byte, 0, n)
	}
	s.buf = append(s.buf[:0], b...)
	now := time.Now()
	s.at, s.ok = now, true
	q.held++
	r.st.held.Add(1)
	if q.held == 1 {
		q.deadline = now.Add(r.wait)
		r.arm(q.deadline, now)
	}
}

// queue returns the queue of idx, a free one, or the least recently used one emptied for idx.
func (r *tropaTurnReorder) queue(idx uint32) *tropaTurnReorderQueue {
	var free, lru *tropaTurnReorderQueue
	for i := range r.qs {
		q := &r.qs[i]
		if q.used && q.idx == idx {
			return q
		}
		if !q.used {
			if free == nil {
				free = q
			}
		} else if lru == nil || q.use < lru.use {
			lru = q
		}
	}
	q := free
	if q == nil {
		q = lru
		r.flush(q, &r.st.timedOut)
		q.used = false
	}
	if q.slots == nil {
		q.slots = make([]tropaTurnReorderSlot, tropaTurnReorderWindow)
	}
	return q
}

// drain sends the held run that starts at next.
func (r *tropaTurnReorder) drain(q *tropaTurnReorderQueue, cnt *atomic.Int64) {
	for q.held > 0 {
		s := &q.slots[q.next%tropaTurnReorderWindow]
		if !s.ok {
			return
		}
		r.emit(s.buf)
		s.ok = false
		q.held--
		q.next++
		cnt.Add(1)
	}
}

// skipHole moves next to the first held counter, counting the skipped ones.
func (r *tropaTurnReorder) skipHole(q *tropaTurnReorderQueue) {
	for q.held > 0 && !q.slots[q.next%tropaTurnReorderWindow].ok {
		q.next++
		r.st.skipped.Add(1)
	}
}

// flush sends everything held in order.
func (r *tropaTurnReorder) flush(q *tropaTurnReorderQueue, cnt *atomic.Int64) {
	for q.held > 0 {
		r.skipHole(q)
		r.drain(q, cnt)
	}
	q.deadline = time.Time{}
}

// reDeadline sets the deadline of q from its oldest held packet.
func (r *tropaTurnReorder) reDeadline(q *tropaTurnReorderQueue) {
	if q.held == 0 {
		q.deadline = time.Time{}
		return
	}
	var oldest time.Time
	left := q.held
	for i := uint64(0); left > 0 && i < tropaTurnReorderWindow; i++ {
		s := &q.slots[(q.next+i)%tropaTurnReorderWindow]
		if s.ok {
			left--
			if oldest.IsZero() || s.at.Before(oldest) {
				oldest = s.at
			}
		}
	}
	q.deadline = oldest.Add(r.wait)
}

// arm makes the timer fire by at (mu held).
func (r *tropaTurnReorder) arm(at, now time.Time) {
	if !r.timerAt.IsZero() && !at.Before(r.timerAt) {
		return
	}
	r.timerAt = at
	d := at.Sub(now)
	if d < 0 {
		d = 0
	}
	r.timer.Reset(d)
}

func (r *tropaTurnReorder) onTimer() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.timerAt = time.Time{}
	if r.closed {
		return
	}
	now := time.Now()
	var next time.Time
	for i := range r.qs {
		q := &r.qs[i]
		for q.held > 0 && !q.deadline.After(now) {
			r.skipHole(q)
			r.drain(q, &r.st.timedOut)
			r.reDeadline(q)
		}
		if q.held > 0 && (next.IsZero() || q.deadline.Before(next)) {
			next = q.deadline
		}
	}
	if !next.IsZero() {
		r.arm(next, now)
	}
}

// close drops what is held and stops the timer.
func (r *tropaTurnReorder) close() {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	if r.timer != nil {
		r.timer.Stop()
	}
}

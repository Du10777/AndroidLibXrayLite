package libv2ray

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// wgData builds a WireGuard transport-data message: receiver idx, counter c, payload tag.
func wgData(idx uint32, c uint64) []byte {
	b := make([]byte, tropaTurnWGHeader+4)
	b[0] = 4
	binary.LittleEndian.PutUint32(b[4:8], idx)
	binary.LittleEndian.PutUint64(b[8:16], c)
	copy(b[16:], "data")
	return b
}

type reorderSink struct {
	mu  sync.Mutex
	got []string
}

func (s *reorderSink) emit(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx, c, ok := tropaTurnWGData(b); ok {
		s.got = append(s.got, fmt.Sprintf("%d:%d", idx, c))
	} else {
		s.got = append(s.got, fmt.Sprintf("t%d", b[0]))
	}
}

func (s *reorderSink) list() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprint(s.got)
}

func newReorderT(t *testing.T, ms int) (*tropaTurnReorder, *reorderSink) {
	s := &reorderSink{}
	r := newTropaTurnReorder(ms, s.emit)
	t.Cleanup(r.close)
	return r, s
}

func pushAll(r *tropaTurnReorder, idx uint32, cs ...uint64) {
	for _, c := range cs {
		r.push(wgData(idx, c))
	}
}

func TestReorderPutsInOrder(t *testing.T) {
	r, s := newReorderT(t, 5000)
	pushAll(r, 7, 0, 1, 3, 4, 2, 5, 7, 6)
	if got := s.list(); got != "[7:0 7:1 7:2 7:3 7:4 7:5 7:6 7:7]" {
		t.Fatalf("order: %s", got)
	}
	if h, io, to := r.st.held.Load(), r.st.inOrder.Load(), r.st.timedOut.Load(); h != 3 || io != 3 || to != 0 {
		t.Fatalf("held %d inOrder %d timeout %d", h, io, to)
	}
	// late and repeat: at once
	pushAll(r, 7, 3, 7)
	if r.st.late.Load() != 2 {
		t.Fatalf("late %d", r.st.late.Load())
	}
}

func TestReorderTimeoutSkipsTheHole(t *testing.T) {
	r, s := newReorderT(t, 40)
	pushAll(r, 1, 10, 12, 13, 16)
	if got := s.list(); got != "[1:10]" {
		t.Fatalf("before the timeout: %s", got)
	}
	time.Sleep(20 * time.Millisecond)
	pushAll(r, 1, 18) // arrived 20 ms later: goes 20 ms after 16
	waitFor(t, "timeout release", func() bool { return r.st.timedOut.Load() >= 4 })
	if got := s.list(); got != "[1:10 1:12 1:13 1:16 1:18]" {
		t.Fatalf("after the timeout: %s", got)
	}
	if sk := r.st.skipped.Load(); sk != 4 { // 11, 14, 15, 17
		t.Fatalf("skipped %d", sk)
	}
	pushAll(r, 1, 11, 19)
	if got := s.list(); got != "[1:10 1:12 1:13 1:16 1:18 1:11 1:19]" {
		t.Fatalf("late after skip: %s", got)
	}
}

func TestReorderSecondHoleWaitsItsOwnTime(t *testing.T) {
	r, s := newReorderT(t, 60)
	pushAll(r, 1, 0, 2)
	time.Sleep(40 * time.Millisecond)
	pushAll(r, 1, 4)
	waitFor(t, "first release", func() bool { return r.st.timedOut.Load() >= 1 })
	if got := s.list(); got != "[1:0 1:2]" {
		t.Fatalf("4 must still wait: %s", got)
	}
	waitFor(t, "second release", func() bool { return r.st.timedOut.Load() >= 2 })
	if got := s.list(); got != "[1:0 1:2 1:4]" {
		t.Fatalf("%s", got)
	}
}

func TestReorderNewIndexNewQueue(t *testing.T) {
	r, s := newReorderT(t, 5000)
	pushAll(r, 1, 100, 102)
	pushAll(r, 2, 0, 1, 3, 2) // rekey: own counters from 0
	pushAll(r, 1, 101)
	if got := s.list(); got != "[1:100 2:0 2:1 2:2 2:3 1:101 1:102]" {
		t.Fatalf("%s", got)
	}
	// more indexes than queues: the least recently used one is flushed, nothing is lost
	pushAll(r, 3, 0, 2)
	pushAll(r, 4, 0)
	pushAll(r, 5, 0)
	pushAll(r, 6, 0) // evicts 1 (nothing held)
	pushAll(r, 7, 0) // evicts 3: its held 2 goes first
	got := s.list()
	if got != "[1:100 2:0 2:1 2:2 2:3 1:101 1:102 3:0 4:0 5:0 6:0 3:2 7:0]" {
		t.Fatalf("eviction: %s", got)
	}
}

func TestReorderHandshakesPassThrough(t *testing.T) {
	r, s := newReorderT(t, 5000)
	pushAll(r, 1, 0, 2)
	for _, typ := range []byte{1, 2, 3} {
		b := make([]byte, 64)
		b[0] = typ
		r.push(b)
	}
	r.push([]byte{4, 0, 0}) // too short for data: through
	if got := s.list(); got != "[1:0 t1 t2 t3 t4]" {
		t.Fatalf("%s", got)
	}
}

func TestReorderBufferLimit(t *testing.T) {
	r, s := newReorderT(t, 5000)
	pushAll(r, 1, 0)
	for c := uint64(2); c < 1+tropaTurnReorderWindow; c++ { // 255 held: c-next stays below the window
		pushAll(r, 1, c)
	}
	if got := s.list(); got != "[1:0]" {
		t.Fatalf("held all: %s", got)
	}
	pushAll(r, 1, 1+tropaTurnReorderWindow+5) // beyond the window: flush, resync
	s.mu.Lock()
	n := len(s.got)
	last := s.got[n-1]
	s.mu.Unlock()
	if n != 1+tropaTurnReorderWindow || last != fmt.Sprintf("1:%d", 1+tropaTurnReorderWindow+5) {
		t.Fatalf("n %d last %s", n, last)
	}
	if r.st.timedOut.Load() != tropaTurnReorderWindow-1 || r.st.skipped.Load() != 1+5 {
		t.Fatalf("timeout %d skipped %d", r.st.timedOut.Load(), r.st.skipped.Load())
	}
}

func TestReorderOffAtZero(t *testing.T) {
	r, s := newReorderT(t, 0)
	pushAll(r, 1, 0, 3, 1, 2)
	if got := s.list(); got != "[1:0 1:3 1:1 1:2]" {
		t.Fatalf("%s", got)
	}
	if r.timer != nil || r.st.held.Load() != 0 {
		t.Fatal("off must keep nothing")
	}
}

func TestReorderNoAllocsPerPacket(t *testing.T) {
	if tropaTurnRaceOn {
		t.Skip("the race detector allocates; run without -race")
	}
	var out int
	r := newTropaTurnReorder(5000, func(b []byte) { out += len(b) })
	defer r.close()
	pkts := [][]byte{wgData(1, 0), wgData(1, 2), wgData(1, 1)}
	r.push(pkts[0])
	var c uint64 = 1
	step := func() {
		binary.LittleEndian.PutUint64(pkts[1][8:16], c+1)
		binary.LittleEndian.PutUint64(pkts[2][8:16], c)
		r.push(pkts[1])
		r.push(pkts[2])
		c += 2
	}
	for i := 0; i < tropaTurnReorderWindow; i++ { // every slot gets its buffer once
		step()
	}
	allocs := testing.AllocsPerRun(200, step)
	if allocs != 0 {
		t.Fatalf("allocs per run %v", allocs)
	}
}

func TestReorderConcurrentTimerAndPush(t *testing.T) {
	r, s := newReorderT(t, 1)
	var c uint64
	for i := 0; i < 2000; i++ {
		pushAll(r, 1, c+1, c) // swap pairs; some go by the timer
		c += 2
		if i%3 == 0 {
			c++ // a hole
		}
	}
	waitFor(t, "drain", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.qs[0].held == 0
	})
	s.mu.Lock()
	n := len(s.got)
	s.mu.Unlock()
	if n != 4000 {
		t.Fatalf("emitted %d of 4000", n)
	}
}

func TestTurnRelayReordersDownlink(t *testing.T) {
	addr := freeUDP(t)
	r, err := newTropaTurnRelay(addr, 5000)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f := newFakePipe()
	r.attach(f)
	c.Write([]byte{1, 0, 0, 0, 'h'}) // Xray's handshake sets the peer address
	<-f.sent
	for _, k := range []uint64{0, 2, 1} {
		f.recv <- wgData(9, k)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	for want := uint64(0); want < 3; want++ {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, got, _ := tropaTurnWGData(buf[:n]); got != want {
			t.Fatalf("got %d want %d", got, want)
		}
	}
}

func TestTurnParamsReorderMs(t *testing.T) {
	p := TropaTurnParams{Server: "1.2.3.4:5", CacheDir: "x"}
	if err := p.normalize(); err != nil || *p.ReorderMs != tropaTurnDefaultReorderMs {
		t.Fatalf("default: %v %v", err, p.ReorderMs)
	}
	zero := 0
	p = TropaTurnParams{Server: "1.2.3.4:5", CacheDir: "x", ReorderMs: &zero}
	if err := p.normalize(); err != nil || *p.ReorderMs != 0 {
		t.Fatalf("explicit 0 must stay off: %v %v", err, *p.ReorderMs)
	}
	for _, bad := range []int{-1, tropaTurnReorderMaxMs + 1} {
		v := bad
		p = TropaTurnParams{Server: "1.2.3.4:5", CacheDir: "x", ReorderMs: &v}
		if p.normalize() == nil {
			t.Fatalf("reorder_ms %d accepted", bad)
		}
	}
}

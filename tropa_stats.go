package libv2ray

// Tropa: what the core sees per outbound (server) of the running config — bytes up and down, and how
// many connections went there and how many of them failed — so the app can tell a server that
// carries traffic from one that drops connections without sending test requests of its own.

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"

	applog "github.com/xtls/xray-core/app/log"
	corecommlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	corestats "github.com/xtls/xray-core/features/stats"
)

// tropaNodeCounter is one outbound in the JSON of TropaNodeCounters.
type tropaNodeCounter struct {
	Up    int64 `json:"up"`
	Down  int64 `json:"down"`
	Conns int64 `json:"conns"`
	Fails int64 `json:"fails"`
}

// Sessions remembered to tie a failure to the outbound its connection was routed to.
const tropaSessionMemory = 4096

// tropaLogTap sits in front of the core's logger: it reads the routing and failure messages of every
// connection (at the info level, whatever level the user picked) and passes on to the logger exactly
// what it would have got. Nothing is written by the tap itself.
type tropaLogTap struct {
	inner corecommlog.Handler
	// Connections no routing rule matched go to the first outbound; its message has no tag.
	defaultTag string

	mu       sync.Mutex
	sessions map[uint32]string
	order    []uint32
	next     int
	counters map[string]*tropaNodeCounter
}

func (t *tropaLogTap) Handle(msg corecommlog.Message) {
	if general, ok := msg.(*corecommlog.GeneralMessage); ok && general.Severity <= corecommlog.Severity_Info {
		t.observe(fmt.Sprint(general.Content))
	}
	if t.inner != nil {
		t.inner.Handle(msg)
	}
}

// Severity lets the core produce info messages for the tap; the logger still filters by its own level.
func (t *tropaLogTap) Severity() corecommlog.Severity {
	level := corecommlog.Severity_Info
	if inner, ok := t.inner.(corecommlog.SeverityLogger); ok && inner.Severity() > level {
		level = inner.Severity()
	}
	return level
}

const (
	tropaDetourPrefix  = "app/dispatcher: "
	tropaDetourMark    = "taking detour ["
	tropaDefaultMark   = "default route for "
	tropaForcedMark    = "taking platform initialized detour"
	tropaFailurePrefix = "app/proxyman/outbound: "
	tropaFailureMark   = "failed to process"
)

// observe reads "[<session>] app/dispatcher: … taking detour [<tag>] for [<destination>]" (or
// "default route for <destination>") and "[<session>] app/proxyman/outbound: [app/proxyman/outbound: ]
// failed to process … outbound traffic > …" (the handler logs an error that names it already).
func (t *tropaLogTap) observe(text string) {
	if !strings.HasPrefix(text, "[") {
		return
	}
	end := strings.IndexByte(text, ']')
	if end < 2 || end+2 > len(text) {
		return
	}
	id, err := strconv.ParseUint(text[1:end], 10, 32)
	if err != nil {
		return
	}
	rest := text[end+2:]
	switch {
	case strings.HasPrefix(rest, tropaDetourPrefix):
		body := rest[len(tropaDetourPrefix):]
		// The app's own checks force their outbound: they are counted by the checks themselves.
		if strings.HasPrefix(body, tropaForcedMark) {
			return
		}
		if strings.HasPrefix(body, tropaDefaultMark) {
			if t.defaultTag != "" {
				t.routed(uint32(id), t.defaultTag)
			}
			return
		}
		at := strings.Index(body, tropaDetourMark)
		if at < 0 {
			return
		}
		tag := body[at+len(tropaDetourMark):]
		close := strings.IndexByte(tag, ']')
		if close <= 0 {
			return
		}
		t.routed(uint32(id), tag[:close])
	case strings.HasPrefix(rest, tropaFailurePrefix):
		head := rest[len(tropaFailurePrefix):]
		head = strings.TrimPrefix(head, tropaFailurePrefix)
		if strings.HasPrefix(head, tropaFailureMark) {
			t.failed(uint32(id))
		}
	}
}

func (t *tropaLogTap) routed(id uint32, tag string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.order) < tropaSessionMemory {
		t.order = append(t.order, id)
	} else {
		delete(t.sessions, t.order[t.next])
		t.order[t.next] = id
		t.next = (t.next + 1) % tropaSessionMemory
	}
	t.sessions[id] = tag
	t.counter(tag).Conns++
}

func (t *tropaLogTap) failed(id uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tag, ok := t.sessions[id]
	if !ok {
		return
	}
	// One failure per connection, even if more messages follow.
	delete(t.sessions, id)
	t.counter(tag).Fails++
}

func (t *tropaLogTap) counter(tag string) *tropaNodeCounter {
	c := t.counters[tag]
	if c == nil {
		c = &tropaNodeCounter{}
		t.counters[tag] = c
	}
	return c
}

// tropaStats keeps the tap and the traffic totals of the running core instance.
type tropaStats struct {
	mu   sync.Mutex
	inst *core.Instance
	tap  *tropaLogTap
	// Traffic counters may be reset by the speed notification of v2rayNG: totals follow the deltas.
	last  map[string]int64
	total map[string]int64
}

var tropaStatsState tropaStats

// attach puts the tap in front of the logger of inst (a new core instance registers its own logger).
func (s *tropaStats) attach(inst *core.Instance) {
	if s.inst == inst {
		return
	}
	s.inst = inst
	s.last = map[string]int64{}
	s.total = map[string]int64{}
	var inner corecommlog.Handler
	if logger, ok := inst.GetFeature((*applog.Instance)(nil)).(*applog.Instance); ok && logger != nil {
		inner = logger
	}
	s.tap = &tropaLogTap{
		inner:    inner,
		sessions: map[uint32]string{},
		counters: map[string]*tropaNodeCounter{},
	}
	if manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager); ok && manager != nil {
		if handler := manager.GetDefaultHandler(); handler != nil {
			s.tap.defaultTag = handler.Tag()
		}
	}
	corecommlog.RegisterHandler(s.tap)
}

// TropaNodeCounters returns what the core counted per outbound since it started (JSON object by
// tag): bytes up and down (needs stats and the outbound policy flags in the config), connections
// routed to it and the ones that failed. The first call after a core start begins the counting of
// connections, so the watchdog calls it as soon as the core runs.
func (x *CoreController) TropaNodeCounters() string {
	inst := x.instance()
	if inst == nil {
		return "{}"
	}
	s := &tropaStatsState
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attach(inst)

	result := map[string]*tropaNodeCounter{}
	get := func(tag string) *tropaNodeCounter {
		c := result[tag]
		if c == nil {
			c = &tropaNodeCounter{}
			result[tag] = c
		}
		return c
	}
	if manager, ok := inst.GetFeature(corestats.ManagerType()).(corestats.Manager); ok && manager != nil {
		manager.VisitCounters(func(name string, counter corestats.Counter) bool {
			parts := strings.Split(name, ">>>")
			if len(parts) != 4 || parts[0] != "outbound" || parts[2] != "traffic" {
				return true
			}
			value := counter.Value()
			last := s.last[name]
			if value >= last {
				s.total[name] += value - last
			} else {
				// Reset by someone else since the last look: what is there now is new.
				s.total[name] += value
			}
			s.last[name] = value
			switch parts[3] {
			case "uplink":
				get(parts[1]).Up = s.total[name]
			case "downlink":
				get(parts[1]).Down = s.total[name]
			}
			return true
		})
	}
	s.tap.mu.Lock()
	for tag, c := range s.tap.counters {
		n := get(tag)
		n.Conns = c.Conns
		n.Fails = c.Fails
	}
	s.tap.mu.Unlock()
	data, _ := json.Marshal(result)
	return string(data)
}

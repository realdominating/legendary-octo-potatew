package core

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultRecorderOutput = "/root/svrn/.config/bounced.json"
)

type bounceEntry struct {
	Count int    `json:"count"`
	First string `json:"first"`
	Last  string `json:"last"`
}

type BounceReport struct {
	GeneratedAt string                  `json:"generated_at"`
	Cloak       map[string]*bounceEntry `json:"cloak"`
	Gate        map[string]*bounceEntry `json:"gate"`
}

type bounceRecorder struct {
	mu      sync.Mutex
	cloak   map[string]*bounceEntry
	gate    map[string]*bounceEntry
	output  string
	pending chan struct{}
}

var (
	recorderMu sync.Mutex
	recorder   *bounceRecorder
)

func getRecorder() *bounceRecorder {
	recorderMu.Lock()
	defer recorderMu.Unlock()
	if recorder == nil {
		recorder = &bounceRecorder{
			cloak:   make(map[string]*bounceEntry),
			gate:    make(map[string]*bounceEntry),
			output:  defaultRecorderOutput,
			pending: make(chan struct{}, 1),
		}
		go recorder.run(30 * time.Second)
	}
	return recorder
}

// RecordBounce adds a bounce event for the given client IP.
// reason is one of: "cloak", "cloak_parked", "cloak_redirect",
//                   "gate_verify_fail", "gate_bot_redirect".
// Anything cloak* lands in the "cloak" section, anything gate* in "gate".
func RecordBounce(ip, reason string) {
	ip = normalizeRecorderIP(ip)
	if ip == "" {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)

	r := getRecorder()
	r.mu.Lock()
	var bucket map[string]*bounceEntry
	if strings.HasPrefix(reason, "gate") {
		bucket = r.gate
	} else {
		bucket = r.cloak
	}
	e, ok := bucket[ip]
	if !ok {
		e = &bounceEntry{First: now}
		bucket[ip] = e
	}
	e.Count++
	e.Last = now
	r.mu.Unlock()

	select {
	case r.pending <- struct{}{}:
	default:
	}
}

func SnapshotBounces() *BounceReport {
	r := getRecorder()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buildReport()
}

func (r *bounceRecorder) run(interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			_ = r.save()
		case <-r.pending:
			_ = r.save()
		}
	}
}

func (r *bounceRecorder) save() error {
	r.mu.Lock()
	rep := r.buildReport()
	r.mu.Unlock()

	buf, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	tmp := r.output + ".tmp"
	if err := os.WriteFile(tmp, buf, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, r.output)
}

func (r *bounceRecorder) buildReport() *BounceReport {
	cloakCopy := make(map[string]*bounceEntry, len(r.cloak))
	for k, v := range r.cloak {
		e := *v
		cloakCopy[k] = &e
	}
	gateCopy := make(map[string]*bounceEntry, len(r.gate))
	for k, v := range r.gate {
		e := *v
		gateCopy[k] = &e
	}
	return &BounceReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Cloak:       cloakCopy,
		Gate:        gateCopy,
	}
}

func normalizeRecorderIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return s[1 : len(s)-1]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}
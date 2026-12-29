package watch

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"guardlab/internal/cidr"
	"guardlab/internal/config"
)

const (
	MaxTrackedIPs    = 16384
	EventRingCap     = 500
	BanRingCap       = 200
	MaxDatagramBytes = 4096

	maxURILen             = 160
	maxHostLen            = 128
	maxMethodLen          = 16
	maxLimitLen           = 32
	maxTimeLen            = 64
	maxIPCLineBytes       = 4096
	maxConcurrentIPC      = 16
	ipcIOTimeout          = 5 * time.Second
	gcInterval            = 30 * time.Second
	defaultBanTimeoutSec  = 3600
	defaultNginxSockPath  = "/var/run/guardlab/nginx.sock"
	defaultWatchSockPath  = "/var/run/guardlab/watch.sock"
)

// SecEvent represents a sanitized security access log event received from Nginx.
type SecEvent struct {
	Time   string `json:"time"`
	IP     string `json:"ip"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Status int    `json:"status"`
	Method string `json:"method"`
	URI    string `json:"uri"`
	Probe  int    `json:"probe"`
	Limit  string `json:"limit"`
	Action string `json:"action,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// BanRecord captures a triggered linkage ban or monitor-only detection record.
type BanRecord struct {
	IP          string `json:"ip"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Reason      string `json:"reason"`
	Time        string `json:"time"`
	ExpiresAt   int64  `json:"expires_at"`
	MonitorOnly bool   `json:"monitor_only"`
}

// Stats exposes runtime counters and health state for the watch engine.
type Stats struct {
	Running      bool     `json:"running"`
	MonitorOnly  bool     `json:"monitor_only"`
	Received     int64    `json:"received"`
	DroppedParse int64    `json:"dropped_parse"`
	Exempted     int64    `json:"exempted"`
	Triggered    int64    `json:"triggered"`
	MonitorBans  int64    `json:"monitor_bans"`
	TrackedIPs   int      `json:"tracked_ips"`
	WanIPs       []string `json:"wan_ips"`
}

// Options configures socket paths, clock, and external hooks for Engine.
type Options struct {
	UCIPath         string
	NginxSockPath   string
	WatchSockPath   string
	BanFunc         func(ip string, timeoutSec int) error
	LoadWanIPs      func() []netip.Addr
	FirewallEnabled func() bool
	Now             func() time.Time
}

type flexPort int

func (p *flexPort) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*p = 0
		return nil
	}
	var rawStr string
	if trimmed[0] == '"' {
		if err := json.Unmarshal(trimmed, &rawStr); err != nil {
			return err
		}
		rawStr = strings.TrimSpace(rawStr)
		if rawStr == "" {
			*p = 0
			return nil
		}
		n, err := strconv.Atoi(rawStr)
		if err != nil || n < 0 || n > 65535 {
			return fmt.Errorf("invalid port string: %q", rawStr)
		}
		*p = flexPort(n)
		return nil
	}
	var n int
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return fmt.Errorf("invalid port value: %s", string(trimmed))
	}
	if n < 0 || n > 65535 {
		return fmt.Errorf("port out of range: %d", n)
	}
	*p = flexPort(n)
	return nil
}

type rawSyslogEvent struct {
	Time   string   `json:"time"`
	IP     string   `json:"ip"`
	Host   string   `json:"host"`
	Port   flexPort `json:"port"`
	Status int      `json:"status"`
	Method string   `json:"method"`
	URI    string   `json:"uri"`
	Probe  int      `json:"probe"`
	Limit  string   `json:"limit"`
}

// ParseSyslogJSON strips an optional RFC3164/RFC5424 prefix up to the first '{',
// validates datagram length and IP address (unmapping IPv4-mapped IPv6),
// strips control characters, and truncates variable-length fields.
func ParseSyslogJSON(raw []byte) (SecEvent, bool) {
	if len(raw) == 0 || len(raw) > MaxDatagramBytes {
		return SecEvent{}, false
	}
	idx := bytes.IndexByte(raw, '{')
	if idx < 0 {
		return SecEvent{}, false
	}
	payload := bytes.TrimRight(raw[idx:], "\x00\r\n\t ")
	var parsed rawSyslogEvent
	if err := json.Unmarshal(payload, &parsed); err != nil {
		return SecEvent{}, false
	}
	addr, ok := parseNormalizedIP(parsed.IP)
	if !ok {
		return SecEvent{}, false
	}
	return SecEvent{
		Time:   sanitizeString(parsed.Time, maxTimeLen),
		IP:     addr.String(),
		Host:   sanitizeString(parsed.Host, maxHostLen),
		Port:   int(parsed.Port),
		Status: parsed.Status,
		Method: sanitizeString(parsed.Method, maxMethodLen),
		URI:    sanitizeString(parsed.URI, maxURILen),
		Probe:  parsed.Probe,
		Limit:  sanitizeString(parsed.Limit, maxLimitLen),
	}, true
}

func parseNormalizedIP(s string) (netip.Addr, bool) {
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func sanitizeString(s string, maxLen int) string {
	if s == "" || maxLen <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		n := utf8.RuneLen(r)
		if b.Len()+n > maxLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

type ringBuf[T any] struct {
	items []T
	head  int
	count int
}

func newRingBuf[T any](capacity int) ringBuf[T] {
	return ringBuf[T]{items: make([]T, capacity)}
}

func (r *ringBuf[T]) push(v T) {
	if len(r.items) == 0 {
		return
	}
	r.items[r.head] = v
	r.head = (r.head + 1) % len(r.items)
	if r.count < len(r.items) {
		r.count++
	}
}

// snapshot returns up to limit items ordered newest-first.
func (r *ringBuf[T]) snapshot(limit int) []T {
	n := r.count
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]T, n)
	capLen := len(r.items)
	for i := 0; i < n; i++ {
		idx := (r.head - 1 - i + capLen) % capLen
		out[i] = r.items[idx]
	}
	return out
}

type ipState struct {
	ip        string
	lastSeen  time.Time
	banUntil  int64
	banGen    uint64
	probeHits []time.Time
	burstHits []time.Time
}

// Engine tracks sliding-window probe/burst violations and manages IPC queries.
type Engine struct {
	opts    Options
	now     func() time.Time
	running atomic.Bool

	ipcMu    sync.Mutex
	ipcConns map[net.Conn]struct{}
	ipcDone  bool

	mu            sync.Mutex
	cfg           config.Config
	burstStatuses map[int]bool
	allowPrefixes []netip.Prefix
	wanAddrs      []netip.Addr
	wanPrefixes   []netip.Prefix
	wanIPStrings  []string

	trackers map[string]*list.Element
	order    *list.List
	events   ringBuf[SecEvent]
	bans     ringBuf[BanRecord]

	received     int64
	droppedParse int64
	exempted     int64
	triggered    int64
	monitorBans  int64
}

// NewEngine constructs a watch Engine initialized with cfg and optional WAN IPs.
func NewEngine(cfg config.Config, opts Options) *Engine {
	if opts.NginxSockPath == "" {
		opts.NginxSockPath = defaultNginxSockPath
	}
	if opts.WatchSockPath == "" {
		opts.WatchSockPath = defaultWatchSockPath
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	var wanIPs []netip.Addr
	if opts.LoadWanIPs != nil {
		wanIPs = opts.LoadWanIPs()
	}
	e := &Engine{
		opts:     opts,
		now:      nowFn,
		ipcConns: make(map[net.Conn]struct{}),
		trackers: make(map[string]*list.Element),
		order:    list.New(),
		events:   newRingBuf[SecEvent](EventRingCap),
		bans:     newRingBuf[BanRecord](BanRingCap),
	}
	e.ReloadConfig(cfg, wanIPs)
	return e
}

// ReloadConfig atomically replaces linkage thresholds, allowlist CIDRs, and dynamic WAN IPs.
func (e *Engine) ReloadConfig(cfg config.Config, wanIPs []netip.Addr) {
	cfgCopy := cloneConfig(cfg)
	burstMap := make(map[int]bool, len(cfgCopy.Linkage.BurstStatuses))
	for _, st := range cfgCopy.Linkage.BurstStatuses {
		burstMap[st] = true
	}
	allowPrefixes := compileAllowPrefixes(cfgCopy.Allowlist)
	addrs, prefixes, names := compileWanIPs(wanIPs)

	e.mu.Lock()
	e.cfg = cfgCopy
	e.burstStatuses = burstMap
	e.allowPrefixes = allowPrefixes
	e.wanAddrs = addrs
	e.wanPrefixes = prefixes
	e.wanIPStrings = names
	e.mu.Unlock()
}

func cloneConfig(cfg config.Config) config.Config {
	out := cfg
	out.Allowlist = append([]string(nil), cfg.Allowlist...)
	out.Linkage.ExtraProbePaths = append([]string(nil), cfg.Linkage.ExtraProbePaths...)
	out.Linkage.BurstStatuses = append([]int(nil), cfg.Linkage.BurstStatuses...)
	return out
}

func compileAllowPrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, raw := range list {
		p, ok := cidr.ParseToken(raw)
		if ok {
			out = append(out, p)
		}
	}
	return out
}

func compileWanIPs(raw []netip.Addr) ([]netip.Addr, []netip.Prefix, []string) {
	seen := make(map[netip.Addr]bool, len(raw))
	addrs := make([]netip.Addr, 0, len(raw))
	for _, a := range raw {
		if !a.IsValid() || a.Zone() != "" {
			continue
		}
		a = a.Unmap()
		if seen[a] {
			continue
		}
		seen[a] = true
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool {
		return addrs[i].Compare(addrs[j]) < 0
	})
	prefixes := make([]netip.Prefix, len(addrs))
	names := make([]string, len(addrs))
	for i, a := range addrs {
		prefixes[i] = netip.PrefixFrom(a, a.BitLen())
		names[i] = a.String()
	}
	return addrs, prefixes, names
}

func isStaticExempt(addr netip.Addr) bool {
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

func (e *Engine) isExemptLocked(addr netip.Addr) bool {
	if isStaticExempt(addr) {
		return true
	}
	for _, p := range e.wanPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range e.allowPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (e *Engine) isMonitorOnly() bool {
	if e.opts.FirewallEnabled == nil {
		return false
	}
	return !e.opts.FirewallEnabled()
}

func (e *Engine) getOrCreateTrackerLocked(ip string, now time.Time) *ipState {
	if elem, ok := e.trackers[ip]; ok {
		st := elem.Value.(*ipState)
		st.lastSeen = now
		e.order.MoveToBack(elem)
		return st
	}
	for len(e.trackers) >= MaxTrackedIPs {
		oldest := e.order.Front()
		if oldest == nil {
			break
		}
		e.order.Remove(oldest)
		delete(e.trackers, oldest.Value.(*ipState).ip)
	}
	st := &ipState{ip: ip, lastSeen: now}
	elem := e.order.PushBack(st)
	e.trackers[ip] = elem
	return st
}

func pruneHits(hits []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(hits) && hits[i].Before(cutoff) {
		i++
	}
	if i == 0 {
		return hits
	}
	if i >= len(hits) {
		return hits[:0]
	}
	return append(hits[:0], hits[i:]...)
}

// ProcessEvent evaluates a single security event against exemptions and sliding windows.
// Returns (true, reason) when an active ban succeeds, or (false, reason) in monitor-only mode.
func (e *Engine) ProcessEvent(ev SecEvent) (banned bool, reason string) {
	monitorOnly := e.isMonitorOnly()

	e.mu.Lock()
	now := e.now()
	e.received++

	addr, ok := parseNormalizedIP(strings.TrimSpace(ev.IP))
	if !ok {
		e.droppedParse++
		e.mu.Unlock()
		return false, ""
	}
	ev.IP = addr.String()
	ev.Host = sanitizeString(ev.Host, maxHostLen)
	ev.Method = sanitizeString(ev.Method, maxMethodLen)
	ev.URI = sanitizeString(ev.URI, maxURILen)
	ev.Limit = sanitizeString(ev.Limit, maxLimitLen)
	ev.Time = sanitizeString(ev.Time, maxTimeLen)
	if ev.Time == "" {
		ev.Time = now.UTC().Format(time.RFC3339)
	}

	if e.isExemptLocked(addr) {
		e.exempted++
		ev.Action = "exempt"
		ev.Reason = "exempt"
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}

	l := e.cfg.Linkage
	if !l.Enabled {
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}

	probeEligible := l.ProbeEnabled && l.ProbeThreshold > 0 && l.ProbeWindow > 0 && ev.Probe > 0
	burstEligible := l.BurstEnabled && l.BurstThreshold > 0 && l.BurstWindow > 0 && e.burstStatuses[ev.Status]

	if elem, exists := e.trackers[ev.IP]; exists {
		st := elem.Value.(*ipState)
		if st.banUntil > 0 && now.Unix() < st.banUntil {
			ev.Action = "cooldown"
			e.events.push(ev)
			e.mu.Unlock()
			return false, ""
		}
		if !probeEligible && !burstEligible {
			e.events.push(ev)
			e.mu.Unlock()
			return false, ""
		}
	} else if !probeEligible && !burstEligible {
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}

	st := e.getOrCreateTrackerLocked(ev.IP, now)
	st.banUntil = 0

	var timeoutSec int
	if probeEligible {
		cutoff := now.Add(-time.Duration(l.ProbeWindow) * time.Second)
		st.probeHits = append(pruneHits(st.probeHits, cutoff), now)
		if len(st.probeHits) >= l.ProbeThreshold {
			if ev.URI != "" {
				reason = "probe:" + ev.URI
			} else {
				reason = "probe"
			}
			timeoutSec = l.ProbeBanSec
		}
	}

	if reason == "" && burstEligible {
		cutoff := now.Add(-time.Duration(l.BurstWindow) * time.Second)
		st.burstHits = append(pruneHits(st.burstHits, cutoff), now)
		if len(st.burstHits) >= l.BurstThreshold {
			reason = fmt.Sprintf("burst:%d", ev.Status)
			timeoutSec = l.BurstBanSec
		}
	}

	if reason == "" {
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}

	if timeoutSec <= 0 {
		timeoutSec = defaultBanTimeoutSec
	}
	expiresAt := now.Unix() + int64(timeoutSec)
	st.banGen++
	myGen := st.banGen
	st.banUntil = expiresAt

	rec := BanRecord{
		IP:          ev.IP,
		Host:        ev.Host,
		Port:        ev.Port,
		Reason:      reason,
		Time:        ev.Time,
		ExpiresAt:   expiresAt,
		MonitorOnly: monitorOnly,
	}
	ev.Reason = reason

	if monitorOnly {
		st.probeHits = nil
		st.burstHits = nil
		ev.Action = "monitor_ban"
		e.monitorBans++
		e.bans.push(rec)
		e.events.push(ev)
		e.mu.Unlock()
		return false, reason
	}

	banFn := e.opts.BanFunc
	if banFn == nil {
		st.probeHits = nil
		st.burstHits = nil
		ev.Action = "ban"
		e.triggered++
		e.bans.push(rec)
		e.events.push(ev)
		e.mu.Unlock()
		return true, reason
	}

	savedProbeHits := append([]time.Time(nil), st.probeHits...)
	savedBurstHits := append([]time.Time(nil), st.burstHits...)
	st.probeHits = nil
	st.burstHits = nil

	e.mu.Unlock()
	err := banFn(ev.IP, timeoutSec)
	e.mu.Lock()
	if err != nil {
		if elem, exists := e.trackers[ev.IP]; exists {
			cur := elem.Value.(*ipState)
			if cur.banGen == myGen {
				cur.banUntil = 0
				cur.probeHits = savedProbeHits
				cur.burstHits = savedBurstHits
			}
		}
		ev.Action = "ban_error"
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}
	if elem, exists := e.trackers[ev.IP]; exists && elem.Value.(*ipState).banGen != myGen {
		ev.Action = "ban_cleared"
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}
	ev.Action = "ban"
	e.triggered++
	e.bans.push(rec)
	e.events.push(ev)
	e.mu.Unlock()
	return true, reason
}

// ClearBan removes the active cooldown and hit windows for ip so future violations can re-ban.
func (e *Engine) ClearBan(ip string) {
	addr, ok := parseNormalizedIP(strings.TrimSpace(ip))
	if !ok {
		return
	}
	key := addr.String()
	e.mu.Lock()
	if elem, exists := e.trackers[key]; exists {
		st := elem.Value.(*ipState)
		st.banGen++
		st.banUntil = 0
		st.probeHits = nil
		st.burstHits = nil
	}
	e.mu.Unlock()
}

// Stats returns a point-in-time snapshot of engine counters and WAN exemptions.
func (e *Engine) Stats() Stats {
	monitorOnly := e.isMonitorOnly()
	e.mu.Lock()
	wan := make([]string, len(e.wanIPStrings))
	copy(wan, e.wanIPStrings)
	st := Stats{
		Running:      e.running.Load(),
		MonitorOnly:  monitorOnly,
		Received:     e.received,
		DroppedParse: e.droppedParse,
		Exempted:     e.exempted,
		Triggered:    e.triggered,
		MonitorBans:  e.monitorBans,
		TrackedIPs:   len(e.trackers),
		WanIPs:       wan,
	}
	e.mu.Unlock()
	return st
}

// Events returns up to limit recent events (capped at EventRingCap), newest first.
func (e *Engine) Events(limit int) []SecEvent {
	if limit <= 0 || limit > EventRingCap {
		limit = EventRingCap
	}
	e.mu.Lock()
	out := e.events.snapshot(limit)
	e.mu.Unlock()
	return out
}

// Bans returns recent ban records (capped at BanRingCap), newest first.
func (e *Engine) Bans() []BanRecord {
	e.mu.Lock()
	out := e.bans.snapshot(BanRingCap)
	e.mu.Unlock()
	return out
}

func (e *Engine) gc(now time.Time) {
	e.mu.Lock()
	probeWin := e.cfg.Linkage.ProbeWindow
	burstWin := e.cfg.Linkage.BurstWindow
	maxWin := max(60, max(probeWin, burstWin))
	idleCutoff := now.Add(-time.Duration(maxWin) * time.Second)
	probeCutoff := now.Add(-time.Duration(max(0, probeWin)) * time.Second)
	burstCutoff := now.Add(-time.Duration(max(0, burstWin)) * time.Second)
	nowUnix := now.Unix()

	for elem := e.order.Front(); elem != nil; {
		next := elem.Next()
		st := elem.Value.(*ipState)
		if probeWin > 0 {
			st.probeHits = pruneHits(st.probeHits, probeCutoff)
		} else {
			st.probeHits = nil
		}
		if burstWin > 0 {
			st.burstHits = pruneHits(st.burstHits, burstCutoff)
		} else {
			st.burstHits = nil
		}
		if st.banUntil <= nowUnix && len(st.probeHits) == 0 && len(st.burstHits) == 0 && st.lastSeen.Before(idleCutoff) {
			e.order.Remove(elem)
			delete(e.trackers, st.ip)
		}
		elem = next
	}
	e.mu.Unlock()
}

// Run binds NginxSockPath (unixgram, 0600) and WatchSockPath (unix stream, 0600),
// processes syslog datagrams and JSON-line IPC requests, runs periodic GC, and
// removes both socket files on exit.
func (e *Engine) Run(ctx context.Context) error {
	if err := ensureSocketDir(e.opts.NginxSockPath); err != nil {
		return err
	}
	if err := ensureSocketDir(e.opts.WatchSockPath); err != nil {
		return err
	}
	if err := removeStaleSocket(e.opts.NginxSockPath); err != nil {
		return err
	}
	if err := removeStaleSocket(e.opts.WatchSockPath); err != nil {
		return err
	}

	nginxConn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: e.opts.NginxSockPath, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("listen unixgram %s: %w", e.opts.NginxSockPath, err)
	}
	if err := os.Chmod(e.opts.NginxSockPath, 0o600); err != nil {
		_ = nginxConn.Close()
		_ = os.Remove(e.opts.NginxSockPath)
		return fmt.Errorf("chmod %s: %w", e.opts.NginxSockPath, err)
	}

	watchLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: e.opts.WatchSockPath, Net: "unix"})
	if err != nil {
		_ = nginxConn.Close()
		_ = os.Remove(e.opts.NginxSockPath)
		return fmt.Errorf("listen unix %s: %w", e.opts.WatchSockPath, err)
	}
	if err := os.Chmod(e.opts.WatchSockPath, 0o600); err != nil {
		_ = watchLn.Close()
		_ = nginxConn.Close()
		_ = os.Remove(e.opts.WatchSockPath)
		_ = os.Remove(e.opts.NginxSockPath)
		return fmt.Errorf("chmod %s: %w", e.opts.WatchSockPath, err)
	}

	e.ipcMu.Lock()
	if e.ipcConns == nil {
		e.ipcConns = make(map[net.Conn]struct{})
	}
	e.ipcDone = false
	e.ipcMu.Unlock()

	e.running.Store(true)
	defer func() {
		e.running.Store(false)
		_ = os.Remove(e.opts.WatchSockPath)
		_ = os.Remove(e.opts.NginxSockPath)
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		_ = nginxConn.Close()
		_ = watchLn.Close()
		e.closeActiveIPCConns()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		e.serveNginxDatagrams(ctx, nginxConn)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		e.serveIPC(ctx, watchLn)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(gcInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				e.gc(e.now())
			}
		}
	}()

	<-ctx.Done()
	wg.Wait()
	return nil
}

func ensureSocketDir(sockPath string) error {
	dir := filepath.Dir(sockPath)
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0o700)
}

func removeStaleSocket(sockPath string) error {
	if err := os.Remove(sockPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale socket %s: %w", sockPath, err)
	}
	return nil
}

func (e *Engine) serveNginxDatagrams(ctx context.Context, conn *net.UnixConn) {
	buf := make([]byte, MaxDatagramBytes+1)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		if n > MaxDatagramBytes {
			e.mu.Lock()
			e.droppedParse++
			e.mu.Unlock()
			continue
		}
		ev, ok := ParseSyslogJSON(buf[:n])
		if !ok {
			e.mu.Lock()
			e.droppedParse++
			e.mu.Unlock()
			continue
		}
		e.ProcessEvent(ev)
	}
}

func (e *Engine) closeActiveIPCConns() {
	e.ipcMu.Lock()
	e.ipcDone = true
	conns := make([]net.Conn, 0, len(e.ipcConns))
	for c := range e.ipcConns {
		conns = append(conns, c)
	}
	e.ipcConns = make(map[net.Conn]struct{})
	e.ipcMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (e *Engine) serveIPC(ctx context.Context, ln *net.UnixListener) {
	sem := make(chan struct{}, maxConcurrentIPC)
	var connWG sync.WaitGroup
	defer connWG.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		select {
		case sem <- struct{}{}:
			e.ipcMu.Lock()
			if e.ipcDone {
				e.ipcMu.Unlock()
				_ = conn.Close()
				<-sem
				return
			}
			e.ipcConns[conn] = struct{}{}
			e.ipcMu.Unlock()
			connWG.Add(1)
			go func(c net.Conn) {
				defer connWG.Done()
				defer func() {
					e.ipcMu.Lock()
					delete(e.ipcConns, c)
					e.ipcMu.Unlock()
					<-sem
				}()
				e.handleIPCConn(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

type ipcRequest struct {
	Op    string `json:"op"`
	Limit int    `json:"limit,omitempty"`
	IP    string `json:"ip,omitempty"`
}

func (e *Engine) handleIPCConn(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, maxIPCLineBytes)
	for {
		_ = conn.SetDeadline(time.Now().Add(ipcIOTimeout))
		line, err := reader.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				writeIPCJSON(conn, struct {
					OK    bool   `json:"ok"`
					Error string `json:"error"`
				}{OK: false, Error: "request too large"})
				return
			}
			if errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) > 0 {
				e.dispatchIPC(conn, line)
			}
			return
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		e.dispatchIPC(conn, line)
	}
}

func (e *Engine) dispatchIPC(conn net.Conn, line []byte) {
	var req ipcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		writeIPCJSON(conn, struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}{OK: false, Error: "invalid json"})
		return
	}

	switch req.Op {
	case "stats":
		st := e.Stats()
		writeIPCJSON(conn, struct {
			OK    bool  `json:"ok"`
			Stats Stats `json:"stats"`
		}{OK: true, Stats: st})
	case "events":
		writeIPCJSON(conn, struct {
			OK     bool       `json:"ok"`
			Events []SecEvent `json:"events"`
		}{OK: true, Events: e.Events(req.Limit)})
	case "bans":
		writeIPCJSON(conn, struct {
			OK   bool        `json:"ok"`
			Bans []BanRecord `json:"bans"`
		}{OK: true, Bans: e.Bans()})
	case "unban":
		addr, ok := parseNormalizedIP(strings.TrimSpace(req.IP))
		if !ok {
			writeIPCJSON(conn, struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			}{OK: false, Error: "invalid ip"})
			return
		}
		e.ClearBan(addr.String())
		writeIPCJSON(conn, struct {
			OK bool `json:"ok"`
		}{OK: true})
	case "reload":
		if err := e.reloadFromSources(); err != nil {
			writeIPCJSON(conn, struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			}{OK: false, Error: err.Error()})
			return
		}
		writeIPCJSON(conn, struct {
			OK    bool  `json:"ok"`
			Stats Stats `json:"stats"`
		}{OK: true, Stats: e.Stats()})
	default:
		writeIPCJSON(conn, struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}{OK: false, Error: fmt.Sprintf("unknown op: %q", req.Op)})
	}
}

func (e *Engine) reloadFromSources() error {
	var cfg config.Config
	if e.opts.UCIPath != "" {
		loaded, err := config.LoadFile(e.opts.UCIPath)
		if err != nil {
			return err
		}
		cfg = loaded
	} else {
		e.mu.Lock()
		cfg = cloneConfig(e.cfg)
		e.mu.Unlock()
	}

	var wanIPs []netip.Addr
	if e.opts.LoadWanIPs != nil {
		wanIPs = e.opts.LoadWanIPs()
	} else {
		e.mu.Lock()
		wanIPs = append([]netip.Addr(nil), e.wanAddrs...)
		e.mu.Unlock()
	}
	e.ReloadConfig(cfg, wanIPs)
	return nil
}

func writeIPCJSON(conn net.Conn, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	data = append(data, '\n')
	_, _ = conn.Write(data)
}

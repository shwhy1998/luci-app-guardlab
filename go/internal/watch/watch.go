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
	BanQueueCap      = 256

	FallbackSite = "__fallback__"

	maxURICatLen         = 64
	maxSiteLen           = 64
	maxHostLen           = 128
	maxMethodLen         = 16
	maxLimitLen          = 32
	maxTimeLen           = 64
	maxIPCLineBytes      = 4096
	maxConcurrentIPC     = 16
	ipcIOTimeout         = 5 * time.Second
	gcInterval           = 30 * time.Second
	defaultBanTimeoutSec = 3600
	defaultNginxSockPath = "/var/run/guardlab/nginx.sock"
	defaultWatchSockPath = "/var/run/guardlab/watch.sock"
)

// RuntimeSnapshot captures an immutable point-in-time linkage policy and network state.
// It is built only on Engine startup and ReloadSnapshot/reload IPC, never per event.
type RuntimeSnapshot struct {
	ConfiguredMode   string
	EffectiveMode    string
	DegradedReason   string
	FirewallActive   bool
	WanVerified      bool
	SiteModes        map[string]string
	SiteProbeEnabled map[string]bool
	AllowPrefixes    []netip.Prefix
	WanPrefixes      []netip.Prefix
	WanIPStrings     []string

	cfg           config.Config
	burstStatuses map[int]bool
	wanAddrs      []netip.Addr
}

// SecEvent represents a sanitized security access log event received from Nginx.
type SecEvent struct {
	Time   string `json:"time"`
	IP     string `json:"ip"`
	Site   string `json:"site,omitempty"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Status int    `json:"status"`
	Method string `json:"method"`
	URICat string `json:"uri_cat,omitempty"`
	Probe  int    `json:"probe"`
	Limit  string `json:"limit"`
	Action string `json:"action,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// BanRecord captures a linkage ban execution, monitor detection, failure, or unban record.
type BanRecord struct {
	IP        string `json:"ip"`
	Site      string `json:"site,omitempty"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Reason    string `json:"reason"`
	Time      string `json:"time"`
	ExpiresAt int64  `json:"expires_at"`
	Outcome   string `json:"outcome"`
}

// Stats exposes runtime counters, effective mode, and health state for the watch engine.
type Stats struct {
	Running        bool     `json:"running"`
	StartedAt      string   `json:"started_at"`
	ConfiguredMode string   `json:"configured_mode"`
	EffectiveMode  string   `json:"effective_mode"`
	DegradedReason string   `json:"degraded_reason"`
	Received       int64    `json:"received"`
	DroppedParse   int64    `json:"dropped_parse"`
	DroppedQueue   int64    `json:"dropped_queue"`
	Exempted       int64    `json:"exempted"`
	Triggered      int64    `json:"triggered"`
	MonitorBans    int64    `json:"monitor_bans"`
	BanErrors      int64    `json:"ban_errors"`
	TrackedIPs     int      `json:"tracked_ips"`
	WanIPs         []string `json:"wan_ips"`
	WanVerified    bool     `json:"wan_verified"`
}

// Options configures socket paths, clock, and external hooks for Engine.
type Options struct {
	UCIPath       string
	NginxSockPath string
	WatchSockPath string
	// OnSocketsReady runs once per Run after datagram processing starts and
	// before IPC is served. It must honor cancellation. Errors are nonfatal.
	OnSocketsReady func(context.Context) error
	// AcquireBanLock serializes final validation and BanFunc with firewall
	// mutations (including unban). It must return an unlock function.
	AcquireBanLock func() func()
	BanFunc        func(ip string, timeoutSec int) error
	LoadState      func() (fwActive bool, wanIPs []netip.Addr, wanVerified bool)
	LoadWanIPs     func() []netip.Addr
	Now            func() time.Time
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
	Site   string   `json:"site"`
	Host   string   `json:"host"`
	Port   flexPort `json:"port"`
	Status int      `json:"status"`
	Method string   `json:"method"`
	URICat string   `json:"uri_cat"`
	Probe  int      `json:"probe"`
	Limit  string   `json:"limit"`
}

// ParseSyslogJSON strips an optional RFC3164/RFC5424 prefix up to the first '{',
// validates datagram length and IP address (unmapping IPv4-mapped IPv6),
// extracts sanitized site and uri_cat (never storing raw uri/query strings),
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
		Site:   sanitizeString(strings.TrimSpace(parsed.Site), maxSiteLen),
		Host:   sanitizeString(parsed.Host, maxHostLen),
		Port:   int(parsed.Port),
		Status: parsed.Status,
		Method: sanitizeString(parsed.Method, maxMethodLen),
		URICat: sanitizeURICat(parsed.URICat),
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

func sanitizeURICat(s string) string {
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		s = s[:idx]
	}
	return sanitizeString(s, maxURICatLen)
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

func isSafeRuleID(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func probeReason(uriCat string) string {
	if strings.HasPrefix(uriCat, "probe:") {
		rule := uriCat[len("probe:"):]
		if isSafeRuleID(rule) {
			return "probe:" + rule
		}
	}
	return "probe"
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
	ip string

	lastSeen time.Time

	activeProbeHits []time.Time
	activeBurstHits []time.Time
	activeBanUntil  int64
	activeIntent    *banIntent

	monitorProbeHits     []time.Time
	monitorBurstHits     []time.Time
	monitorCooldownUntil int64
}

type banIntent struct {
	event     SecEvent
	expiresAt int64
	rule      banRule
}

// A threshold reached under a different rule cannot be replayed after reload.
type banRule struct {
	threshold, window, timeout int
}

func (s *RuntimeSnapshot) banRule(ev SecEvent, allowProbe bool) (banRule, bool) {
	l := s.cfg.Linkage
	if strings.HasPrefix(ev.Reason, "burst:") {
		return banRule{l.BurstThreshold, l.BurstWindow, l.BurstBanSec}, l.BurstEnabled && s.burstStatuses[ev.Status]
	}
	return banRule{l.ProbeThreshold, l.ProbeWindow, l.ProbeBanSec}, allowProbe && l.ProbeEnabled
}

// Engine tracks separate monitor/active sliding windows and executes active bans asynchronously.
type Engine struct {
	opts    Options
	now     func() time.Time
	running atomic.Bool

	ipcMu    sync.Mutex
	ipcConns map[net.Conn]struct{}
	ipcDone  bool

	banWake chan struct{}

	mu        sync.Mutex
	startedAt string
	snap      *RuntimeSnapshot

	trackers map[string]*list.Element
	order    *list.List
	events   ringBuf[SecEvent]
	bans     ringBuf[BanRecord]

	banQueue    *list.List
	banQueueIdx map[string]*list.Element
	banInFlight int
	banDone     chan struct{}

	received     int64
	droppedParse int64
	droppedQueue int64
	exempted     int64
	triggered    int64
	monitorBans  int64
	banErrors    int64
}

// NewEngine constructs a watch Engine initialized with an immutable RuntimeSnapshot.
// Options.LoadState (or fallback Options.LoadWanIPs) is called once at startup and on reload only.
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

	fwActive := true
	wanVerified := true
	var wanIPs []netip.Addr
	if opts.LoadState != nil {
		fwActive, wanIPs, wanVerified = opts.LoadState()
	} else if opts.LoadWanIPs != nil {
		wanIPs = opts.LoadWanIPs()
	}

	e := &Engine{
		opts:        opts,
		now:         nowFn,
		ipcConns:    make(map[net.Conn]struct{}),
		banWake:     make(chan struct{}, 1),
		startedAt:   nowFn().UTC().Format(time.RFC3339),
		trackers:    make(map[string]*list.Element),
		order:       list.New(),
		events:      newRingBuf[SecEvent](EventRingCap),
		bans:        newRingBuf[BanRecord](BanRingCap),
		banQueue:    list.New(),
		banQueueIdx: make(map[string]*list.Element),
	}
	e.ReloadSnapshot(cfg, wanIPs, wanVerified, fwActive)
	return e
}

// ReloadSnapshot atomically swaps the Engine's immutable RuntimeSnapshot.
func (e *Engine) ReloadSnapshot(cfg config.Config, wanIPs []netip.Addr, wanVerified bool, fwActive bool) {
	next := buildSnapshot(cfg, wanIPs, wanVerified, fwActive)
	e.mu.Lock()
	e.snap = next
	e.mu.Unlock()
}

// Snapshot returns a cloned copy of the current RuntimeSnapshot.
func (e *Engine) Snapshot() RuntimeSnapshot {
	e.mu.Lock()
	s := e.snap
	e.mu.Unlock()
	return cloneSnapshotView(s)
}

func cloneSnapshotView(s *RuntimeSnapshot) RuntimeSnapshot {
	if s == nil {
		return RuntimeSnapshot{}
	}
	siteModes := make(map[string]string, len(s.SiteModes))
	for k, v := range s.SiteModes {
		siteModes[k] = v
	}
	siteProbes := make(map[string]bool, len(s.SiteProbeEnabled))
	for k, v := range s.SiteProbeEnabled {
		siteProbes[k] = v
	}
	return RuntimeSnapshot{
		ConfiguredMode:   s.ConfiguredMode,
		EffectiveMode:    s.EffectiveMode,
		DegradedReason:   s.DegradedReason,
		FirewallActive:   s.FirewallActive,
		WanVerified:      s.WanVerified,
		SiteModes:        siteModes,
		SiteProbeEnabled: siteProbes,
		AllowPrefixes:    append([]netip.Prefix(nil), s.AllowPrefixes...),
		WanPrefixes:      append([]netip.Prefix(nil), s.WanPrefixes...),
		WanIPStrings:     append([]string(nil), s.WanIPStrings...),
	}
}

func normalizeGlobalMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "active":
		return "active"
	case "monitor":
		return "monitor"
	case "off":
		return "off"
	default:
		return "off"
	}
}

func normalizeSiteMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "inherit":
		return "inherit"
	case "monitor":
		return "monitor"
	case "off":
		return "off"
	default:
		return "off"
	}
}

func buildSnapshot(cfg config.Config, wanIPs []netip.Addr, wanVerified bool, fwActive bool) *RuntimeSnapshot {
	cfgCopy := cloneConfig(cfg)
	configured := normalizeGlobalMode(cfgCopy.Linkage.Mode)
	effective := configured
	degradedReason := ""
	if configured == "active" && !fwActive {
		effective = "monitor"
		degradedReason = "firewall_inactive"
	} else if configured == "active" && !wanVerified {
		effective = "monitor"
		degradedReason = "wan_unverified"
	}

	burstMap := make(map[int]bool, len(cfgCopy.Linkage.BurstStatuses))
	for _, st := range cfgCopy.Linkage.BurstStatuses {
		burstMap[st] = true
	}
	siteModes := make(map[string]string, len(cfgCopy.Sites))
	siteProbes := make(map[string]bool, len(cfgCopy.Sites))
	for _, s := range cfgCopy.Sites {
		id := strings.TrimSpace(s.ID)
		if id == "" {
			continue
		}
		siteModes[id] = normalizeSiteMode(s.LinkageMode)
		if !s.Enabled {
			siteModes[id] = "off"
		}
		siteProbes[id] = s.ProbeBlock
	}

	allowPrefixes := compileAllowPrefixes(cfgCopy.Allowlist)
	addrs, prefixes, names := compileWanIPs(wanIPs)

	return &RuntimeSnapshot{
		ConfiguredMode:   configured,
		EffectiveMode:    effective,
		DegradedReason:   degradedReason,
		FirewallActive:   fwActive,
		WanVerified:      wanVerified,
		SiteModes:        siteModes,
		SiteProbeEnabled: siteProbes,
		AllowPrefixes:    allowPrefixes,
		WanPrefixes:      prefixes,
		WanIPStrings:     names,
		cfg:              cfgCopy,
		burstStatuses:    burstMap,
		wanAddrs:         addrs,
	}
}

func cloneConfig(cfg config.Config) config.Config {
	out := cfg
	out.WanIfaces = append([]string(nil), cfg.WanIfaces...)
	out.Feeds = append([]string(nil), cfg.Feeds...)
	out.CustomFeeds = append([]string(nil), cfg.CustomFeeds...)
	out.GeoIPCountries = append([]string(nil), cfg.GeoIPCountries...)
	out.ExemptPorts = append([]string(nil), cfg.ExemptPorts...)
	out.Allowlist = append([]string(nil), cfg.Allowlist...)
	out.Blocklist = append([]string(nil), cfg.Blocklist...)
	out.Linkage.ExtraProbePaths = append([]string(nil), cfg.Linkage.ExtraProbePaths...)
	out.Linkage.BurstStatuses = append([]int(nil), cfg.Linkage.BurstStatuses...)
	if len(cfg.Sites) > 0 {
		out.Sites = make([]config.SiteConfig, len(cfg.Sites))
		for i, s := range cfg.Sites {
			sc := s
			sc.Domains = append([]string(nil), s.Domains...)
			sc.AllowCIDRs = append([]string(nil), s.AllowCIDRs...)
			sc.DenyCIDRs = append([]string(nil), s.DenyCIDRs...)
			out.Sites[i] = sc
		}
	}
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

func isExemptWithSnap(addr netip.Addr, snap *RuntimeSnapshot) bool {
	if isStaticExempt(addr) {
		return true
	}
	for _, p := range snap.WanPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range snap.AllowPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// resolveEventPolicy computes the per-event effective mode and probe eligibility strictly from ev.Site.
// specialAction is non-empty when the event must be logged and ignored without tracking ("unknown_site", "site_off").
func resolveEventPolicy(site string, snap *RuntimeSnapshot) (eventMode string, allowProbe bool, isFallback bool, specialAction string) {
	if site == FallbackSite {
		return snap.EffectiveMode, false, true, ""
	}
	if site == "" {
		return "off", false, false, "unknown_site"
	}
	siteMode, ok := snap.SiteModes[site]
	if !ok {
		return "off", false, false, "unknown_site"
	}
	switch siteMode {
	case "off":
		return "off", false, false, "site_off"
	case "monitor":
		if snap.EffectiveMode == "off" {
			return "off", false, false, ""
		}
		return "monitor", snap.SiteProbeEnabled[site], false, ""
	case "inherit":
		if snap.EffectiveMode == "off" {
			return "off", false, false, ""
		}
		return snap.EffectiveMode, snap.SiteProbeEnabled[site], false, ""
	default:
		return "off", false, false, "site_off"
	}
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

func (e *Engine) removeBanQueueLocked(ip string) bool {
	elem, ok := e.banQueueIdx[ip]
	if !ok {
		return false
	}
	e.banQueue.Remove(elem)
	delete(e.banQueueIdx, ip)
	return true
}

func (e *Engine) notifyBanDoneLocked() {
	if e.banQueue.Len() == 0 && e.banInFlight == 0 && e.banDone != nil {
		close(e.banDone)
		e.banDone = nil
	}
}

func (e *Engine) ensureBanDoneChLocked() chan struct{} {
	if e.banDone == nil {
		e.banDone = make(chan struct{})
	}
	return e.banDone
}

// ProcessEvent evaluates a single security event against the immutable RuntimeSnapshot and
// isolated monitor/active sliding windows. It never reads UCI or blocks on BanFunc.
// Active bans are enqueued into the bounded deduplicated queue for Run or DrainBanQueue to execute.
// Returns (false, reason) when a monitor record is recorded or an active ban intent is queued/coalesced.
func (e *Engine) ProcessEvent(ev SecEvent) (banned bool, reason string) {
	e.mu.Lock()
	now := e.now()
	snap := e.snap
	e.received++

	addr, ok := parseNormalizedIP(strings.TrimSpace(ev.IP))
	if !ok {
		e.droppedParse++
		e.mu.Unlock()
		return false, ""
	}
	ev.IP = addr.String()
	ev.Site = sanitizeString(strings.TrimSpace(ev.Site), maxSiteLen)
	ev.Host = sanitizeString(ev.Host, maxHostLen)
	ev.Method = sanitizeString(ev.Method, maxMethodLen)
	ev.URICat = sanitizeURICat(ev.URICat)
	ev.Limit = sanitizeString(ev.Limit, maxLimitLen)
	ev.Time = sanitizeString(ev.Time, maxTimeLen)
	if ev.Time == "" {
		ev.Time = now.UTC().Format(time.RFC3339)
	}

	if isExemptWithSnap(addr, snap) {
		e.exempted++
		ev.Action = "exempt"
		ev.Reason = "exempt"
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}

	eventMode, allowProbe, isFallback, specialAction := resolveEventPolicy(ev.Site, snap)
	if specialAction != "" {
		ev.Action = specialAction
		ev.Reason = specialAction
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}
	if eventMode == "off" {
		if isFallback {
			ev.Action = "fallback"
		}
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}

	l := snap.cfg.Linkage
	probeEligible := allowProbe && l.ProbeEnabled && l.ProbeThreshold > 0 && l.ProbeWindow > 0 && ev.Probe > 0
	burstEligible := l.BurstEnabled && l.BurstThreshold > 0 && l.BurstWindow > 0 && snap.burstStatuses[ev.Status]

	nowUnix := now.Unix()
	if elem, exists := e.trackers[ev.IP]; exists {
		st := elem.Value.(*ipState)
		if eventMode == "monitor" && st.monitorCooldownUntil > 0 && nowUnix < st.monitorCooldownUntil {
			ev.Action = "cooldown"
			e.events.push(ev)
			e.mu.Unlock()
			return false, ""
		}
		if eventMode == "active" && st.activeBanUntil > 0 && nowUnix < st.activeBanUntil {
			ev.Action = "cooldown"
			e.events.push(ev)
			e.mu.Unlock()
			return false, ""
		}
	}

	if !probeEligible && !burstEligible {
		if isFallback {
			ev.Action = "fallback"
		}
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}

	st := e.getOrCreateTrackerLocked(ev.IP, now)
	var timeoutSec int

	if eventMode == "monitor" {
		st.monitorCooldownUntil = 0
		if probeEligible {
			cutoff := now.Add(-time.Duration(l.ProbeWindow) * time.Second)
			st.monitorProbeHits = append(pruneHits(st.monitorProbeHits, cutoff), now)
			if len(st.monitorProbeHits) >= l.ProbeThreshold {
				reason = probeReason(ev.URICat)
				timeoutSec = l.ProbeBanSec
			}
		}
		if reason == "" && burstEligible {
			cutoff := now.Add(-time.Duration(l.BurstWindow) * time.Second)
			st.monitorBurstHits = append(pruneHits(st.monitorBurstHits, cutoff), now)
			if len(st.monitorBurstHits) >= l.BurstThreshold {
				reason = fmt.Sprintf("burst:%d", ev.Status)
				timeoutSec = l.BurstBanSec
			}
		}
		if reason == "" {
			if isFallback {
				ev.Action = "fallback"
			}
			e.events.push(ev)
			e.mu.Unlock()
			return false, ""
		}
		if timeoutSec <= 0 {
			timeoutSec = defaultBanTimeoutSec
		}
		expiresAt := nowUnix + int64(timeoutSec)
		st.monitorCooldownUntil = expiresAt
		st.monitorProbeHits = nil
		st.monitorBurstHits = nil
		ev.Action = "monitor_ban"
		ev.Reason = reason
		e.monitorBans++
		e.bans.push(BanRecord{
			IP:        ev.IP,
			Site:      ev.Site,
			Host:      ev.Host,
			Port:      ev.Port,
			Reason:    reason,
			Time:      ev.Time,
			ExpiresAt: expiresAt,
			Outcome:   "monitor",
		})
		e.events.push(ev)
		e.mu.Unlock()
		return false, reason
	}

	// Active window path (strictly isolated from monitor window).
	st.activeBanUntil = 0
	if probeEligible {
		cutoff := now.Add(-time.Duration(l.ProbeWindow) * time.Second)
		st.activeProbeHits = append(pruneHits(st.activeProbeHits, cutoff), now)
		if len(st.activeProbeHits) >= l.ProbeThreshold {
			reason = probeReason(ev.URICat)
			timeoutSec = l.ProbeBanSec
		}
	}
	if reason == "" && burstEligible {
		cutoff := now.Add(-time.Duration(l.BurstWindow) * time.Second)
		st.activeBurstHits = append(pruneHits(st.activeBurstHits, cutoff), now)
		if len(st.activeBurstHits) >= l.BurstThreshold {
			reason = fmt.Sprintf("burst:%d", ev.Status)
			timeoutSec = l.BurstBanSec
		}
	}
	if reason == "" {
		if isFallback {
			ev.Action = "fallback"
		}
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}

	if timeoutSec <= 0 {
		timeoutSec = defaultBanTimeoutSec
	}
	expiresAt := nowUnix + int64(timeoutSec)

	// The cooldown check above excludes a live intent for this tracker.
	// Replace any expired or evicted tracker's queued event, including its policy.
	e.removeBanQueueLocked(ev.IP)
	if e.banQueue.Len() >= BanQueueCap {
		e.droppedQueue++
		ev.Action = "queue_full"
		ev.Reason = reason
		e.events.push(ev)
		e.mu.Unlock()
		return false, ""
	}

	ev.Reason = reason
	rule, _ := snap.banRule(ev, allowProbe)
	intent := &banIntent{event: ev, expiresAt: expiresAt, rule: rule}
	st.activeIntent = intent
	st.activeBanUntil = expiresAt
	st.activeProbeHits = nil
	st.activeBurstHits = nil
	e.banQueueIdx[ev.IP] = e.banQueue.PushBack(intent)
	e.mu.Unlock()

	select {
	case e.banWake <- struct{}{}:
	default:
	}
	return false, reason
}

// executeOneBan pops and processes at most one queued active ban intent.
// Returns true if an intent was popped and handled.
func (e *Engine) executeOneBan() bool {
	e.mu.Lock()
	front := e.banQueue.Front()
	if front == nil {
		e.notifyBanDoneLocked()
		e.mu.Unlock()
		return false
	}
	e.banQueue.Remove(front)
	intent := front.Value.(*banIntent)
	ev := intent.event
	delete(e.banQueueIdx, ev.IP)
	e.banInFlight++
	e.mu.Unlock()

	// unban holds the firewall lock while asking us to ClearBan over IPC.
	// Never hold e.mu while waiting for that lock or performing firewall I/O.
	if acquire := e.opts.AcquireBanLock; acquire != nil {
		unlock := acquire()
		defer unlock()
	}

	e.mu.Lock()
	defer func() {
		e.banInFlight--
		e.notifyBanDoneLocked()
		e.mu.Unlock()
	}()

	elem := e.trackers[ev.IP]
	if elem == nil || elem.Value.(*ipState).activeIntent != intent {
		ev.Action = "ban_cleared"
		e.events.push(ev)
		return true
	}
	st := elem.Value.(*ipState)
	addr, ok := parseNormalizedIP(ev.IP)
	mode, allowProbe, _, _ := resolveEventPolicy(ev.Site, e.snap)
	rule, enabled := e.snap.banRule(ev, allowProbe)
	remaining := intent.expiresAt - e.now().Unix()
	if !ok || mode != "active" || !enabled || rule != intent.rule || isExemptWithSnap(addr, e.snap) ||
		remaining <= 0 || e.opts.BanFunc == nil {
		st.activeIntent = nil
		st.activeBanUntil = 0
		ev.Action = "ban_skipped"
		e.events.push(ev)
		return true
	}

	e.mu.Unlock()
	err := e.opts.BanFunc(ev.IP, int(remaining))
	e.mu.Lock()
	if e.trackers[ev.IP] != elem || st.activeIntent != intent {
		ev.Action = "ban_cleared"
		e.events.push(ev)
		return true
	}
	st.activeIntent = nil
	record := BanRecord{
		IP: ev.IP, Site: ev.Site, Host: ev.Host, Port: ev.Port, Reason: ev.Reason, Time: ev.Time,
	}
	if err != nil {
		st.activeBanUntil = 0
		e.banErrors++
		ev.Action = "ban_error"
		record.Outcome = "failed"
	} else {
		e.triggered++
		ev.Action = "ban"
		record.Outcome = "banned"
		record.ExpiresAt = intent.expiresAt
	}
	e.bans.push(record)
	e.events.push(ev)
	return true
}

// DrainBanQueue synchronously drains all queued active ban intents and waits for any
// in-flight ban worker execution to finish, or returns ctx.Err() if canceled.
func (e *Engine) DrainBanQueue(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.executeOneBan() {
			continue
		}
		e.mu.Lock()
		if e.banQueue.Len() == 0 && e.banInFlight == 0 {
			e.mu.Unlock()
			return nil
		}
		done := e.ensureBanDoneChLocked()
		e.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
		}
	}
}

func (e *Engine) serveBanWorker(ctx context.Context) {
	for {
		for {
			if ctx.Err() != nil {
				return
			}
			if !e.executeOneBan() {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-e.banWake:
		}
	}
}

// ClearBan invalidates in-flight intents, clears active cooldown and hit windows, cancels any pending queued
// ban intent for ip, and records an "unbanned" BanRecord when ip was previously tracked or queued.
func (e *Engine) ClearBan(ip string) {
	addr, ok := parseNormalizedIP(strings.TrimSpace(ip))
	if !ok {
		return
	}
	key := addr.String()
	e.mu.Lock()
	now := e.now()
	removedQueued := e.removeBanQueueLocked(key)
	hadActiveState := false
	if elem, exists := e.trackers[key]; exists {
		st := elem.Value.(*ipState)
		if st.activeBanUntil > 0 || len(st.activeProbeHits) > 0 || len(st.activeBurstHits) > 0 {
			hadActiveState = true
		}
		st.activeIntent = nil
		st.activeBanUntil = 0
		st.activeProbeHits = nil
		st.activeBurstHits = nil
	}
	if removedQueued || hadActiveState {
		e.bans.push(BanRecord{
			IP:      key,
			Time:    now.UTC().Format(time.RFC3339),
			Outcome: "unbanned",
		})
	}
	e.notifyBanDoneLocked()
	e.mu.Unlock()
}

// Stats returns a point-in-time snapshot of engine counters, effective mode, and WAN exemptions.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	snap := e.snap
	wan := make([]string, len(snap.WanIPStrings))
	copy(wan, snap.WanIPStrings)
	st := Stats{
		Running:        e.running.Load(),
		StartedAt:      e.startedAt,
		ConfiguredMode: snap.ConfiguredMode,
		EffectiveMode:  snap.EffectiveMode,
		DegradedReason: snap.DegradedReason,
		Received:       e.received,
		DroppedParse:   e.droppedParse,
		DroppedQueue:   e.droppedQueue,
		Exempted:       e.exempted,
		Triggered:      e.triggered,
		MonitorBans:    e.monitorBans,
		BanErrors:      e.banErrors,
		TrackedIPs:     len(e.trackers),
		WanIPs:         wan,
		WanVerified:    snap.WanVerified,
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
	l := e.snap.cfg.Linkage
	probeWin := l.ProbeWindow
	burstWin := l.BurstWindow
	maxWin := max(60, max(probeWin, burstWin))
	idleCutoff := now.Add(-time.Duration(maxWin) * time.Second)
	probeCutoff := now.Add(-time.Duration(max(0, probeWin)) * time.Second)
	burstCutoff := now.Add(-time.Duration(max(0, burstWin)) * time.Second)
	nowUnix := now.Unix()

	for elem := e.order.Front(); elem != nil; {
		next := elem.Next()
		st := elem.Value.(*ipState)
		if probeWin > 0 {
			st.activeProbeHits = pruneHits(st.activeProbeHits, probeCutoff)
			st.monitorProbeHits = pruneHits(st.monitorProbeHits, probeCutoff)
		} else {
			st.activeProbeHits = nil
			st.monitorProbeHits = nil
		}
		if burstWin > 0 {
			st.activeBurstHits = pruneHits(st.activeBurstHits, burstCutoff)
			st.monitorBurstHits = pruneHits(st.monitorBurstHits, burstCutoff)
		} else {
			st.activeBurstHits = nil
			st.monitorBurstHits = nil
		}
		_, queued := e.banQueueIdx[st.ip]
		if !queued &&
			st.activeBanUntil <= nowUnix &&
			st.monitorCooldownUntil <= nowUnix &&
			len(st.activeProbeHits) == 0 &&
			len(st.activeBurstHits) == 0 &&
			len(st.monitorProbeHits) == 0 &&
			len(st.monitorBurstHits) == 0 &&
			st.lastSeen.Before(idleCutoff) {
			e.order.Remove(elem)
			delete(e.trackers, st.ip)
		}
		elem = next
	}
	e.mu.Unlock()
}

// Run binds NginxSockPath (unixgram, 0600) and WatchSockPath (unix stream, 0600),
// runs the async ban worker, processes syslog datagrams and JSON-line IPC requests,
// runs periodic GC, and removes both socket files on exit.
func (e *Engine) Run(ctx context.Context) error {
	if ctx.Err() != nil {
		return nil
	}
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

	e.mu.Lock()
	e.startedAt = e.now().UTC().Format(time.RFC3339)
	e.mu.Unlock()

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
		e.serveBanWorker(ctx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		e.serveNginxDatagrams(ctx, nginxConn)
	}()

	// Let the sender reconnect to the new datagram socket before reporting
	// readiness. Never include external command output in the warning.
	if ready := e.opts.OnSocketsReady; ready != nil && ctx.Err() == nil {
		if err := ready(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "guardlab: warning: nginx sender refresh failed, watch will continue")
		}
	}
	if ctx.Err() != nil {
		wg.Wait()
		return nil
	}
	e.running.Store(true)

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
		cfg = cloneConfig(e.snap.cfg)
		e.mu.Unlock()
	}

	var wanIPs []netip.Addr
	fwActive := true
	wanVerified := true
	if e.opts.LoadState != nil {
		fwActive, wanIPs, wanVerified = e.opts.LoadState()
	} else if e.opts.LoadWanIPs != nil {
		wanIPs = e.opts.LoadWanIPs()
	} else {
		e.mu.Lock()
		wanIPs = append([]netip.Addr(nil), e.snap.wanAddrs...)
		fwActive = e.snap.FirewallActive
		wanVerified = e.snap.WanVerified
		e.mu.Unlock()
	}
	e.ReloadSnapshot(cfg, wanIPs, wanVerified, fwActive)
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

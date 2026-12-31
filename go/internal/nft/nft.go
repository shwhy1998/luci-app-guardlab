package nft

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"guardlab/internal/config"
)

const (
	defaultTableName   = "guardlab"
	stagingChunkSize   = 16000
	altSetSuffix       = "_alt"
)

var safeTableNameRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,31}$`)
var geoRuleSetNameRe = regexp.MustCompile(`^gr_[A-Za-z0-9_]{1,32}_v[46]$`)
var terseSetDeclRe = regexp.MustCompile(`^\s*set\s+([A-Za-z0-9_]+)\s*\{`)
var terseSetRefRe = regexp.MustCompile(`@([A-Za-z0-9_]+)`)

// ErrInsufficientMemory is returned when available system memory is below the
// estimated incremental budget required for an atomic nftables replacement.
var ErrInsufficientMemory = errors.New("insufficient memory for nftables update")

// RenderInput holds the full firewall state needed to render an atomic
// nftables update script.
//
// When Config.GeoIPMode is "allow" or "block", GeoV4Active and GeoV6Active
// independently control whether the GeoIP rule is emitted for each address
// family. Callers with incomplete "allow" sets MUST leave the corresponding
// family flag false so an empty `!= @geo_v4/v6` rule never breaks connectivity.
type RenderInput struct {
	Config             config.Config
	WanIfaces          []string
	AllowV4            []netip.Prefix
	AllowV6            []netip.Prefix
	BlockV4            []netip.Prefix
	BlockV6            []netip.Prefix
	FeedV4             []netip.Prefix
	FeedV6             []netip.Prefix
	GeoV4              []netip.Prefix
	GeoV6              []netip.Prefix
	GeoV4Active        bool
	GeoV6Active        bool
	GeoRules           []GeoRuleRender
	DynamicV4          []DynamicEntry
	DynamicV6          []DynamicEntry
	NginxBanV4         []DynamicEntry
	NginxBanV6         []DynamicEntry
	AutoExemptTCPPorts []string
}

// GeoRuleRender holds a resolved per-port GeoIP rule for nftables rendering.
type GeoRuleRender struct {
	ID       string
	Mode     string // "allow" | "block"
	TCPPorts []string
	UDPPorts []string
	V4       []netip.Prefix
	V6       []netip.Prefix
	V4Active bool
	V6Active bool
}

// GeoRuleSetNames returns the deterministic nftables set names for a per-port GeoIP rule.
func GeoRuleSetNames(id string) (v4Set, v6Set string) {
	return "gr_" + id + "_v4", "gr_" + id + "_v6"
}

type DynamicEntry struct {
	IP         string `json:"ip"`
	Family     string `json:"family"`
	Country    string `json:"country,omitempty"`
	Source     string `json:"source,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Site       string `json:"site,omitempty"`
	Port       int    `json:"port,omitempty"`
	ExpiresSec int64  `json:"expires_sec"`
}

// UpdateOptions customizes atomic nftables rendering and incremental reloads.
type UpdateOptions struct {
	// TableName overrides the nftables inet table name (defaults to "guardlab").
	TableName string
	// Hookless omits `type filter hook ...` from base chains for safe kernel syntax probing.
	Hookless bool
	// SkipFlushSets skips unchanged static sets except active GeoIP allow sets.
	SkipFlushSets map[string]bool
	// PreviousSetHashes identifies sets owned by the last successful apply.
	PreviousSetHashes map[string]string
	// ExistingTable prevents re-seeding dynamic sets when the in-kernel table already exists.
	ExistingTable bool
	// ActiveSetNames maps logical static set names (e.g. "feed_v4") to their
	// currently active in-kernel set name (either "feed_v4" or "feed_v4_alt").
	ActiveSetNames map[string]string
}

type staticSetSpec struct {
	name         string
	typ          string
	PREFIX       []netip.Prefix
	forceRefresh bool
}

func (s staticSetSpec) needsRefresh(opts UpdateOptions) bool {
	// A cached hash cannot prove the kernel set still exists and is populated.
	// Every inverted GeoIP match must get its data in the same transaction.
	return s.forceRefresh || !opts.SkipFlushSets[s.name]
}

func staticSetsForInput(in RenderInput) []staticSetSpec {
	specs := []staticSetSpec{
		{name: "allow_v4", typ: "ipv4_addr", PREFIX: in.AllowV4},
		{name: "allow_v6", typ: "ipv6_addr", PREFIX: in.AllowV6},
		{name: "block_v4", typ: "ipv4_addr", PREFIX: in.BlockV4},
		{name: "block_v6", typ: "ipv6_addr", PREFIX: in.BlockV6},
		{name: "feed_v4", typ: "ipv4_addr", PREFIX: in.FeedV4},
		{name: "feed_v6", typ: "ipv6_addr", PREFIX: in.FeedV6},
		{name: "geo_v4", typ: "ipv4_addr", PREFIX: in.GeoV4, forceRefresh: in.Config.GeoIPMode == "allow" && in.GeoV4Active},
		{name: "geo_v6", typ: "ipv6_addr", PREFIX: in.GeoV6, forceRefresh: in.Config.GeoIPMode == "allow" && in.GeoV6Active},
	}
	for _, r := range in.GeoRules {
		v4Name, v6Name := GeoRuleSetNames(r.ID)
		specs = append(specs,
			staticSetSpec{name: v4Name, typ: "ipv4_addr", PREFIX: r.V4, forceRefresh: r.Mode == "allow" && r.V4Active},
			staticSetSpec{name: v6Name, typ: "ipv6_addr", PREFIX: r.V6, forceRefresh: r.Mode == "allow" && r.V6Active},
		)
	}
	return specs
}

// SetHash computes a deterministic SHA256 hex digest over sorted prefix strings.
func SetHash(prefixes []netip.Prefix) string {
	strs := make([]string, len(prefixes))
	for i, p := range prefixes {
		strs[i] = p.String()
	}
	sort.Strings(strs)

	h := sha256.New()
	for _, s := range strs {
		h.Write([]byte(s))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CheckMemoryBudget verifies that available memory covers the estimated
// incremental kernel overhead for loading prefixCount prefixes.
func CheckMemoryBudget(prefixCount int, readMemAvailableKB func() (uint64, error)) error {
	if prefixCount < 0 {
		prefixCount = 0
	}
	need := uint64(prefixCount)*1024 + 32*1024*1024
	const minNeed = 64 * 1024 * 1024
	if need < minNeed {
		need = minNeed
	}

	reader := readMemAvailableKB
	if reader == nil {
		reader = readProcMemAvailableKB
	}
	availKB, err := reader()
	if err != nil {
		return err
	}
	var availBytes uint64
	if availKB > math.MaxUint64/1024 {
		availBytes = math.MaxUint64
	} else {
		availBytes = availKB * 1024
	}
	if availBytes < need {
		return fmt.Errorf("%w: need %d MiB, available %d MiB", ErrInsufficientMemory, need/(1024*1024), availBytes/(1024*1024))
	}
	return nil
}

func readProcMemAvailableKB() (uint64, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "MemAvailable:"))
		if len(fields) == 0 {
			break
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse MemAvailable: %w", err)
		}
		return kb, nil
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("MemAvailable not found in /proc/meminfo")
}

// Render renders a full single-transaction atomic nftables script using default options.
func Render(in RenderInput) (string, error) {
	return RenderAtomicUpdate(in, UpdateOptions{})
}

// ActiveSetName resolves the in-kernel set name for a logical static set.
func ActiveSetName(logical string, active map[string]string) string {
	if active != nil {
		if name := active[logical]; name == logical || name == logical+altSetSuffix {
			return name
		}
	}
	return logical
}

func toggleSetSlot(logical, current string) string {
	if current == logical {
		return logical + altSetSuffix
	}
	return logical
}

// ParseTerseActiveSets parses `nft -t list table inet <name>` output to discover
// existing set names and which alternating slot (`<name>` vs `<name>_alt`) is
// currently referenced by live chain rules.
func ParseTerseActiveSets(terseTable string) (active map[string]string, existing map[string]bool) {
	active = make(map[string]string)
	existing = make(map[string]bool)
	inChain := false
	for _, line := range strings.Split(terseTable, "\n") {
		trimmed := strings.TrimSpace(line)
		if m := terseSetDeclRe.FindStringSubmatch(line); len(m) == 2 {
			existing[m[1]] = true
			continue
		}
		if strings.HasPrefix(trimmed, "chain ") && strings.HasSuffix(trimmed, "{") {
			inChain = true
			continue
		}
		if inChain && trimmed == "}" {
			inChain = false
			continue
		}
		if !inChain {
			continue
		}
		for _, m := range terseSetRefRe.FindAllStringSubmatch(line, -1) {
			ref := m[1]
			logical := strings.TrimSuffix(ref, altSetSuffix)
			if isStaticSetLogicalName(logical) {
				active[logical] = ref
			}
		}
	}
	// If a static set exists in the table only under its _alt slot (e.g. an empty
	// or unreferenced set), record it so subsequent updates stay consistent.
	for name := range existing {
		if strings.HasSuffix(name, altSetSuffix) {
			logical := strings.TrimSuffix(name, altSetSuffix)
			if isStaticSetLogicalName(logical) {
				if _, ok := active[logical]; !ok && !existing[logical] {
					active[logical] = name
				}
			}
		}
	}
	return active, existing
}

func isStaticSetLogicalName(name string) bool {
	switch name {
	case "allow_v4", "allow_v6", "block_v4", "block_v6", "feed_v4", "feed_v6", "geo_v4", "geo_v6":
		return true
	default:
		return geoRuleSetNameRe.MatchString(name)
	}
}

// RenderAtomicUpdate renders an in-place single-transaction nftables replacement script.
// It never emits `delete table` and preserves dynamic sets across updates.
func RenderAtomicUpdate(in RenderInput, opts UpdateOptions) (string, error) {
	tableName, err := resolveTableName(opts.TableName)
	if err != nil {
		return "", err
	}
	if err := validateRenderInput(in); err != nil {
		return "", err
	}

	sets := staticSetsForInput(in)
	setNames := make(map[string]string, len(sets))
	for _, spec := range sets {
		setNames[spec.name] = ActiveSetName(spec.name, opts.ActiveSetNames)
	}

	var b strings.Builder
	b.WriteString("# Generated by guardlab-ctl — atomic in-place nftables update\n")
	fmt.Fprintf(&b, "table inet %s {\n", tableName)
	writeAtomicDeclarations(&b, in, opts.Hookless, setNames)
	b.WriteString("}\n\n")

	for _, spec := range sets {
		if !spec.needsRefresh(opts) {
			continue
		}
		target := setNames[spec.name]
		fmt.Fprintf(&b, "flush set inet %s %s\n", tableName, target)
		if len(spec.PREFIX) > 0 {
			writeAddIntervalElements(&b, tableName, target, spec.PREFIX)
		}
	}

	banTimeout := effectiveBanTimeout(in.Config.AntiScanBanSec)
	if !opts.ExistingTable {
		writeDynamicSeeds(&b, tableName, banTimeout, in)
	}

	b.WriteString("\n")
	writeAtomicChainUpdates(&b, tableName, in, setNames)
	if opts.ExistingTable && len(opts.PreviousSetHashes) > 0 {
		writeRetiredGeoSets(&b, tableName, sets, opts.PreviousSetHashes)
	}
	return b.String(), nil
}

func writeDynamicSeeds(b *strings.Builder, tableName string, banTimeout int, in RenderInput) {
	dynamicSets := []struct {
		name    string
		entries []DynamicEntry
	}{
		{name: "dynamic_v4", entries: in.DynamicV4},
		{name: "dynamic_v6", entries: in.DynamicV6},
		{name: "nginx_ban_v4", entries: in.NginxBanV4},
		{name: "nginx_ban_v6", entries: in.NginxBanV6},
	}
	for _, ds := range dynamicSets {
		if len(ds.entries) > 0 {
			writeAddDynamicElements(b, tableName, ds.name, banTimeout, ds.entries)
		}
	}
}

// All old chain references have been released. Only retire known per-port
// sets, using destroy so a set already absent from the kernel is harmless.
func writeRetiredGeoSets(b *strings.Builder, tableName string, sets []staticSetSpec, previous map[string]string) {
	current := make(map[string]bool, len(sets))
	for _, spec := range sets {
		current[spec.name] = true
	}
	var retired []string
	for name := range previous {
		if !current[name] && geoRuleSetNameRe.MatchString(name) {
			retired = append(retired, name)
		}
	}
	sort.Strings(retired)
	for _, name := range retired {
		fmt.Fprintf(b, "destroy set inet %s %s\n", tableName, name)
		fmt.Fprintf(b, "destroy set inet %s %s\n", tableName, name+altSetSuffix)
	}
}

// ApplyAtomic checks memory budget, renders the atomic replacement script, validates
// it with `nft -c -f -`, and applies it with `nft -f -`. When total refreshed
// interval prefixes exceed stagingChunkSize, it populates unreferenced shadow
// sets in bounded chunks and swaps chains atomically while destroying the old
// sets, avoiding Linux 6.12 nf_tables slab spikes on large same-tx flush+add.
func ApplyAtomic(in RenderInput, opts UpdateOptions, execNFT func(check bool, script string) error, readMemAvailableKB func() (uint64, error)) error {
	if execNFT == nil {
		return errors.New("execNFT callback is required")
	}
	tableName, err := resolveTableName(opts.TableName)
	if err != nil {
		return err
	}
	if err := validateRenderInput(in); err != nil {
		return err
	}

	sets := staticSetsForInput(in)
	prefixCount := 0
	for _, spec := range sets {
		if !spec.needsRefresh(opts) {
			continue
		}
		prefixCount += len(spec.PREFIX)
	}
	if err := CheckMemoryBudget(prefixCount, readMemAvailableKB); err != nil {
		return err
	}

	if prefixCount > stagingChunkSize {
		return applyStagedSwap(tableName, in, opts, sets, execNFT)
	}

	script, err := RenderAtomicUpdate(in, opts)
	if err != nil {
		return err
	}
	if err := execNFT(true, script); err != nil {
		return fmt.Errorf("nft check failed: %w", err)
	}
	if err := execNFT(false, script); err != nil {
		return fmt.Errorf("nft apply failed: %w", err)
	}
	return nil
}

func applyStagedSwap(tableName string, in RenderInput, opts UpdateOptions, sets []staticSetSpec, execNFT func(check bool, script string) error) error {
	finalNames := make(map[string]string, len(sets))
	var toStage []staticSetSpec
	var stagedNames []string
	var retireOld []string

	for _, spec := range sets {
		if !spec.needsRefresh(opts) {
			finalNames[spec.name] = ActiveSetName(spec.name, opts.ActiveSetNames)
			continue
		}
		if opts.ExistingTable {
			curSlot := ActiveSetName(spec.name, opts.ActiveSetNames)
			nextSlot := toggleSetSlot(spec.name, curSlot)
			finalNames[spec.name] = nextSlot
			retireOld = append(retireOld, curSlot)
		} else {
			finalNames[spec.name] = spec.name
		}
		toStage = append(toStage, spec)
	}

	cleanupStaged := func() {
		if len(stagedNames) == 0 {
			return
		}
		var cb strings.Builder
		for _, s := range stagedNames {
			fmt.Fprintf(&cb, "destroy set inet %s %s\n", tableName, s)
		}
		_ = execNFT(false, cb.String())
	}

	// Phase 1: create and populate each refreshed set in bounded chunks.
	// On existing tables, write exclusively to the unreferenced shadow slot.
	for _, spec := range toStage {
		target := finalNames[spec.name]
		if opts.ExistingTable {
			if err := execNFT(false, fmt.Sprintf("destroy set inet %s %s\n", tableName, target)); err != nil {
				cleanupStaged()
				return fmt.Errorf("nft stage reset %s failed: %w", target, err)
			}
		}
		decl := fmt.Sprintf("table inet %s {\n\tset %s {\n\t\ttype %s\n\t\tflags interval\n\t}\n}\n", tableName, target, spec.typ)
		if err := execNFT(false, decl); err != nil {
			cleanupStaged()
			return fmt.Errorf("nft stage declare %s failed: %w", target, err)
		}
		stagedNames = append(stagedNames, target)

		for start := 0; start < len(spec.PREFIX); start += stagingChunkSize {
			end := start + stagingChunkSize
			if end > len(spec.PREFIX) {
				end = len(spec.PREFIX)
			}
			var cb strings.Builder
			writeAddIntervalElements(&cb, tableName, target, spec.PREFIX[start:end])
			if err := execNFT(false, cb.String()); err != nil {
				cleanupStaged()
				return fmt.Errorf("nft stage populate %s failed: %w", target, err)
			}
		}
	}

	// Phase 2: atomically swap chains to the staged sets and destroy old slots.
	var commit strings.Builder
	commit.WriteString("# Generated by guardlab-ctl — atomic staged nftables commit\n")
	fmt.Fprintf(&commit, "table inet %s {\n", tableName)
	writeAtomicDeclarations(&commit, in, opts.Hookless, finalNames)
	commit.WriteString("}\n\n")

	if !opts.ExistingTable {
		writeDynamicSeeds(&commit, tableName, effectiveBanTimeout(in.Config.AntiScanBanSec), in)
	}

	commit.WriteString("\n")
	writeAtomicChainUpdates(&commit, tableName, in, finalNames)
	for _, oldSlot := range retireOld {
		fmt.Fprintf(&commit, "destroy set inet %s %s\n", tableName, oldSlot)
	}
	if opts.ExistingTable && len(opts.PreviousSetHashes) > 0 {
		writeRetiredGeoSets(&commit, tableName, sets, opts.PreviousSetHashes)
	}

	commitScript := commit.String()
	if err := execNFT(true, commitScript); err != nil {
		cleanupStaged()
		return fmt.Errorf("nft check failed: %w", err)
	}
	if err := execNFT(false, commitScript); err != nil {
		cleanupStaged()
		return fmt.Errorf("nft apply failed: %w", err)
	}
	return nil
}

func resolveTableName(name string) (string, error) {
	if name == "" {
		return defaultTableName, nil
	}
	if !safeTableNameRe.MatchString(name) {
		return "", fmt.Errorf("invalid nft table name: %q", name)
	}
	return name, nil
}

func validateRenderInput(in RenderInput) error {
	if len(in.WanIfaces) == 0 {
		return fmt.Errorf("no WAN interfaces detected or configured")
	}
	for _, ifc := range in.WanIfaces {
		if !isSafeIfaceName(ifc) {
			return fmt.Errorf("invalid WAN interface name: %q", ifc)
		}
	}
	seen := make(map[string]bool, len(in.GeoRules))
	for _, rule := range in.GeoRules {
		name, _ := GeoRuleSetNames(rule.ID)
		if !geoRuleSetNameRe.MatchString(name) || seen[rule.ID] {
			return fmt.Errorf("invalid or duplicate GeoIP rule ID: %q", rule.ID)
		}
		seen[rule.ID] = true
	}
	for _, list := range [][]DynamicEntry{in.DynamicV4, in.DynamicV6, in.NginxBanV4, in.NginxBanV6} {
		for _, e := range list {
			if _, err := netip.ParseAddr(e.IP); err != nil {
				return fmt.Errorf("invalid dynamic entry IP %q: %w", e.IP, err)
			}
		}
	}
	return nil
}

func effectiveBanTimeout(sec int) int {
	if sec < 60 {
		return 3600
	}
	return sec
}

func effectiveLogRate(rate string) string {
	if strings.TrimSpace(rate) == "" {
		return "5/minute"
	}
	return rate
}

func writeAtomicDeclarations(b *strings.Builder, in RenderInput, hookless bool, setNames map[string]string) {
	counters := []string{
		"cnt_allow_v4", "cnt_allow_v6",
		"cnt_block_v4", "cnt_block_v6",
		"cnt_dynamic_v4", "cnt_dynamic_v6",
		"cnt_nginx_v4", "cnt_nginx_v6",
		"cnt_feed_v4", "cnt_feed_v6",
		"cnt_geo_v4", "cnt_geo_v6",
		"cnt_scan_v4", "cnt_scan_v6",
	}
	for _, c := range counters {
		fmt.Fprintf(b, "\tcounter %s {}\n", c)
	}
	b.WriteString("\n")

	for _, spec := range staticSetsForInput(in) {
		fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n\t\tflags interval\n\t}\n\n", ActiveSetName(spec.name, setNames), spec.typ)
	}

	dynamicSetDecls := []struct {
		name string
		typ  string
	}{
		{name: "dynamic_v4", typ: "ipv4_addr"},
		{name: "dynamic_v6", typ: "ipv6_addr"},
		{name: "nginx_ban_v4", typ: "ipv4_addr"},
		{name: "nginx_ban_v6", typ: "ipv6_addr"},
		{name: "scan_meter_v4", typ: "ipv4_addr"},
		{name: "scan_meter_v6", typ: "ipv6_addr"},
		{name: "scan_seen_v4", typ: "ipv4_addr . inet_proto . inet_service"},
		{name: "scan_seen_v6", typ: "ipv6_addr . inet_proto . inet_service"},
	}
	for _, ds := range dynamicSetDecls {
		// Omit set-level timeout because every element specifies explicit per-element
		// timeout, avoiding set-redefinition mismatches on in-place table updates.
		fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n\t\tflags dynamic,timeout\n\t\tsize 65536\n\t}\n\n", ds.name, ds.typ)
	}

	writeChainDecl(b, "raw_prerouting", hookless, "type filter hook prerouting priority raw - 5; policy accept;")
	writeChainDecl(b, "wan_raw", hookless, "")
	writeChainDecl(b, "input", hookless, "type filter hook input priority filter - 5; policy accept;")
	writeChainDecl(b, "forward", hookless, "type filter hook forward priority filter - 5; policy accept;")
	writeChainDecl(b, "wan_inbound", hookless, "")
	writeChainDecl(b, "geo_policy", hookless, "")
	writeChainDecl(b, "scan_ports", hookless, "")
	writeChainDecl(b, "drop_scan_v4", hookless, "")
	writeChainDecl(b, "drop_scan_v6", hookless, "")
}

func writeChainDecl(b *strings.Builder, name string, hookless bool, hookSpec string) {
	if hookless || hookSpec == "" {
		fmt.Fprintf(b, "\tchain %s {\n\t}\n\n", name)
		return
	}
	fmt.Fprintf(b, "\tchain %s {\n\t\t%s\n\t}\n\n", name, hookSpec)
}

func writeAtomicChainUpdates(b *strings.Builder, tableName string, in RenderInput, setNames map[string]string) {
	allChains := []string{
		"raw_prerouting",
		"wan_raw",
		"input",
		"forward",
		"wan_inbound",
		"geo_policy",
		"scan_ports",
		"drop_scan_v4",
		"drop_scan_v6",
	}
	for _, ch := range allChains {
		fmt.Fprintf(b, "flush chain inet %s %s\n", tableName, ch)
	}
	b.WriteString("\n")

	banTimeout := effectiveBanTimeout(in.Config.AntiScanBanSec)
	ifaceExpr := formatIfaceMatch(in.WanIfaces)
	tcpExempt, udpExempt := config.ParseExemptPorts(in.Config.ExemptPorts)
	tcpExempt = mergeTCPExemptPorts(tcpExempt, in.AutoExemptTCPPorts)

	// 1. raw_prerouting
	writeAddRule(b, tableName, "raw_prerouting", fmt.Sprintf("iifname %s meta l4proto tcp jump wan_raw", ifaceExpr))

	// 2. wan_raw (pre-conntrack TCP SYN & bogus scan flag filtering; TCP exempts only)
	writeAddRule(b, tableName, "wan_raw", "ip saddr { 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } return")
	writeAddRule(b, tableName, "wan_raw", "ip6 saddr { ::1, fe80::/10, fc00::/7 } return")
	if len(in.AllowV4) > 0 {
		writeAddRule(b, tableName, "wan_raw", "ip saddr @"+ActiveSetName("allow_v4", setNames)+" return")
	}
	if len(in.AllowV6) > 0 {
		writeAddRule(b, tableName, "wan_raw", "ip6 saddr @"+ActiveSetName("allow_v6", setNames)+" return")
	}
	writeAddRule(b, tableName, "wan_raw", "meta nfproto ipv4 tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter name cnt_scan_v4 drop")
	writeAddRule(b, tableName, "wan_raw", "meta nfproto ipv6 tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter name cnt_scan_v6 drop")
	writeAddRule(b, tableName, "wan_raw", "meta nfproto ipv4 tcp flags & (syn|fin) == syn|fin counter name cnt_scan_v4 drop")
	writeAddRule(b, tableName, "wan_raw", "meta nfproto ipv6 tcp flags & (syn|fin) == syn|fin counter name cnt_scan_v6 drop")
	writeAddRule(b, tableName, "wan_raw", "meta nfproto ipv4 tcp flags & (syn|rst) == syn|rst counter name cnt_scan_v4 drop")
	writeAddRule(b, tableName, "wan_raw", "meta nfproto ipv6 tcp flags & (syn|rst) == syn|rst counter name cnt_scan_v6 drop")
	writeAddRule(b, tableName, "wan_raw", "meta nfproto ipv4 tcp flags & (fin|psh|urg) == fin|psh|urg counter name cnt_scan_v4 drop")
	writeAddRule(b, tableName, "wan_raw", "meta nfproto ipv6 tcp flags & (fin|psh|urg) == fin|psh|urg counter name cnt_scan_v6 drop")
	writeAddRule(b, tableName, "wan_raw", "tcp flags & (fin|syn|rst|ack) != syn return")
	writeCommonPolicyRules(b, tableName, "wan_raw", in, tcpExempt, nil, setNames)

	// 3. input & forward
	writeAddRule(b, tableName, "input", fmt.Sprintf("iifname %s ct state new jump wan_inbound", ifaceExpr))
	writeAddRule(b, tableName, "forward", fmt.Sprintf("iifname %s ct state new jump wan_inbound", ifaceExpr))

	// 4. wan_inbound
	writeAddRule(b, tableName, "wan_inbound", "meta nfproto ipv6 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } return")
	writeAddRule(b, tableName, "wan_inbound", "meta nfproto ipv6 udp sport 547 udp dport 546 return")
	writeAddRule(b, tableName, "wan_inbound", "ip saddr { 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } return")
	writeAddRule(b, tableName, "wan_inbound", "ip6 saddr { ::1, fe80::/10, fc00::/7 } return")

	if len(in.AllowV4) > 0 {
		writeAddRule(b, tableName, "wan_inbound", "ip saddr @"+ActiveSetName("allow_v4", setNames)+" counter name cnt_allow_v4 return")
	}
	if len(in.AllowV6) > 0 {
		writeAddRule(b, tableName, "wan_inbound", "ip6 saddr @"+ActiveSetName("allow_v6", setNames)+" counter name cnt_allow_v6 return")
	}
	writeCommonPolicyRules(b, tableName, "wan_inbound", in, tcpExempt, udpExempt, setNames)

	if in.Config.AntiScanEnabled {
		writeAddRule(b, tableName, "wan_inbound", "tcp flags & (fin|syn|rst|ack) == syn jump scan_ports")
		writeAddRule(b, tableName, "wan_inbound", "meta l4proto udp jump scan_ports")

		// 5. Count each source/protocol/port once per window. Return on
		// retries without refreshing the entry or charging the source meter.
		window := in.Config.AntiScanWindow
		if window < 1 {
			window = 10
		}
		const keyV4 = "ip saddr . meta l4proto . th dport"
		const keyV6 = "ip6 saddr . meta l4proto . th dport"
		writeAddRule(b, tableName, "scan_ports", keyV4+" @scan_seen_v4 return")
		writeAddRule(b, tableName, "scan_ports", keyV6+" @scan_seen_v6 return")
		// Keep add in a separate rule so a full set cannot bypass the meter.
		writeAddRule(b, tableName, "scan_ports", fmt.Sprintf("meta nfproto ipv4 add @scan_seen_v4 { %s timeout %ds }", keyV4, window))
		writeAddRule(b, tableName, "scan_ports", fmt.Sprintf("meta nfproto ipv6 add @scan_seen_v6 { %s timeout %ds }", keyV6, window))

		ratePerMin, burst := computeScanRate(in.Config.AntiScanThreshold, window)
		meterTimeout := max(window, 60)
		writeAddRule(b, tableName, "scan_ports",
			fmt.Sprintf("meta nfproto ipv4 add @scan_meter_v4 { ip saddr timeout %ds limit rate over %d/minute burst %d packets } add @dynamic_v4 { ip saddr timeout %ds } jump drop_scan_v4",
				meterTimeout, ratePerMin, burst, banTimeout))
		writeAddRule(b, tableName, "scan_ports",
			fmt.Sprintf("meta nfproto ipv6 add @scan_meter_v6 { ip6 saddr timeout %ds limit rate over %d/minute burst %d packets } add @dynamic_v6 { ip6 saddr timeout %ds } jump drop_scan_v6",
				meterTimeout, ratePerMin, burst, banTimeout))

		// 6. drop_scan_v4 & drop_scan_v6
		logRate := effectiveLogRate(in.Config.LogRate)
		if in.Config.LogEnabled {
			writeAddRule(b, tableName, "drop_scan_v4", fmt.Sprintf("limit rate %s log prefix \"guardlab:scan \"", logRate))
		}
		writeAddRule(b, tableName, "drop_scan_v4", "counter name cnt_scan_v4 drop")

		if in.Config.LogEnabled {
			writeAddRule(b, tableName, "drop_scan_v6", fmt.Sprintf("limit rate %s log prefix \"guardlab:scan \"", logRate))
		}
		writeAddRule(b, tableName, "drop_scan_v6", "counter name cnt_scan_v6 drop")
	}

	if len(in.GeoRules) > 0 {
		writeGeoPolicyChain(b, tableName, in, setNames)
	}
}

func writeGeoPolicyChain(b *strings.Builder, tableName string, in RenderInput, setNames map[string]string) {
	emitProtoRule := func(proto string, ports []string, r GeoRuleRender, v4Set, v6Set string) {
		if len(ports) == 0 {
			return
		}
		portExpr := fmt.Sprintf("%s dport { %s }", proto, strings.Join(ports, ", "))
		switch r.Mode {
		case "allow":
			if r.V4Active && len(r.V4) > 0 {
				writeDropRule(b, tableName, "geo_policy", portExpr+" ip saddr != @"+v4Set, "cnt_geo_v4", "geo", in.Config)
			}
			if r.V6Active && len(r.V6) > 0 {
				writeDropRule(b, tableName, "geo_policy", portExpr+" ip6 saddr != @"+v6Set, "cnt_geo_v6", "geo", in.Config)
			}
		case "block":
			if r.V4Active && len(r.V4) > 0 {
				writeDropRule(b, tableName, "geo_policy", portExpr+" ip saddr @"+v4Set, "cnt_geo_v4", "geo", in.Config)
			}
			if r.V6Active && len(r.V6) > 0 {
				writeDropRule(b, tableName, "geo_policy", portExpr+" ip6 saddr @"+v6Set, "cnt_geo_v6", "geo", in.Config)
			}
		}
		writeAddRule(b, tableName, "geo_policy", portExpr+" return")
	}

	for _, r := range in.GeoRules {
		v4Set, v6Set := GeoRuleSetNames(r.ID)
		v4Set = ActiveSetName(v4Set, setNames)
		v6Set = ActiveSetName(v6Set, setNames)
		emitProtoRule("tcp", r.TCPPorts, r, v4Set, v6Set)
		emitProtoRule("udp", r.UDPPorts, r, v4Set, v6Set)
	}
	writeGlobalGeoRules(b, tableName, "geo_policy", in, setNames)
}

func writeGlobalGeoRules(b *strings.Builder, tableName, chainName string, in RenderInput, setNames map[string]string) {
	geoV4 := ActiveSetName("geo_v4", setNames)
	geoV6 := ActiveSetName("geo_v6", setNames)
	switch in.Config.GeoIPMode {
	case "allow":
		if in.GeoV4Active && len(in.GeoV4) > 0 {
			writeDropRule(b, tableName, chainName, "ip saddr != @"+geoV4, "cnt_geo_v4", "geo", in.Config)
		}
		if in.GeoV6Active && len(in.GeoV6) > 0 {
			writeDropRule(b, tableName, chainName, "ip6 saddr != @"+geoV6, "cnt_geo_v6", "geo", in.Config)
		}
	case "block":
		if in.GeoV4Active && len(in.GeoV4) > 0 {
			writeDropRule(b, tableName, chainName, "ip saddr @"+geoV4, "cnt_geo_v4", "geo", in.Config)
		}
		if in.GeoV6Active && len(in.GeoV6) > 0 {
			writeDropRule(b, tableName, chainName, "ip6 saddr @"+geoV6, "cnt_geo_v6", "geo", in.Config)
		}
	}
}

func writeCommonPolicyRules(b *strings.Builder, tableName, chainName string, in RenderInput, tcpExempt, udpExempt []string, setNames map[string]string) {
	if len(in.BlockV4) > 0 {
		writeDropRule(b, tableName, chainName, "ip saddr @"+ActiveSetName("block_v4", setNames), "cnt_block_v4", "block", in.Config)
	}
	if len(in.BlockV6) > 0 {
		writeDropRule(b, tableName, chainName, "ip6 saddr @"+ActiveSetName("block_v6", setNames), "cnt_block_v6", "block", in.Config)
	}
	if len(in.FeedV4) > 0 {
		writeDropRule(b, tableName, chainName, "ip saddr @"+ActiveSetName("feed_v4", setNames), "cnt_feed_v4", "feed", in.Config)
	}
	if len(in.FeedV6) > 0 {
		writeDropRule(b, tableName, chainName, "ip6 saddr @"+ActiveSetName("feed_v6", setNames), "cnt_feed_v6", "feed", in.Config)
	}
	if len(in.GeoRules) > 0 {
		writeAddRule(b, tableName, chainName, "jump geo_policy")
	} else {
		writeGlobalGeoRules(b, tableName, chainName, in, setNames)
	}
	writeDropRule(b, tableName, chainName, "ip saddr @nginx_ban_v4", "cnt_nginx_v4", "nginx", in.Config)
	writeDropRule(b, tableName, chainName, "ip6 saddr @nginx_ban_v6", "cnt_nginx_v6", "nginx", in.Config)
	if len(tcpExempt) > 0 {
		writeAddRule(b, tableName, chainName, fmt.Sprintf("tcp dport { %s } return", strings.Join(tcpExempt, ", ")))
	}
	if len(udpExempt) > 0 {
		writeAddRule(b, tableName, chainName, fmt.Sprintf("udp dport { %s } return", strings.Join(udpExempt, ", ")))
	}
	writeDropRule(b, tableName, chainName, "ip saddr @dynamic_v4", "cnt_dynamic_v4", "dynamic", in.Config)
	writeDropRule(b, tableName, chainName, "ip6 saddr @dynamic_v6", "cnt_dynamic_v6", "dynamic", in.Config)
}

func writeAddRule(b *strings.Builder, tableName, chainName, rule string) {
	fmt.Fprintf(b, "add rule inet %s %s %s\n", tableName, chainName, rule)
}

func writeDropRule(b *strings.Builder, tableName, chainName, match, counterName, tag string, cfg config.Config) {
	if cfg.LogEnabled {
		writeAddRule(b, tableName, chainName, fmt.Sprintf("%s limit rate %s log prefix \"guardlab:%s \"", match, effectiveLogRate(cfg.LogRate), tag))
	}
	writeAddRule(b, tableName, chainName, fmt.Sprintf("%s counter name %s drop", match, counterName))
}

func writeAddIntervalElements(b *strings.Builder, tableName, setName string, elems []netip.Prefix) {
	fmt.Fprintf(b, "add element inet %s %s {\n", tableName, setName)
	for i := 0; i < len(elems); i += 8 {
		end := i + 8
		if end > len(elems) {
			end = len(elems)
		}
		b.WriteString("\t")
		for j := i; j < end; j++ {
			if j > i {
				b.WriteString(", ")
			}
			b.WriteString(elems[j].String())
		}
		if end < len(elems) {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("}\n")
}

func writeAddDynamicElements(b *strings.Builder, tableName, setName string, timeoutSec int, entries []DynamicEntry) {
	fmt.Fprintf(b, "add element inet %s %s {\n", tableName, setName)
	for i, e := range entries {
		exp := e.ExpiresSec
		if exp < 1 {
			exp = int64(timeoutSec)
		}
		comma := ","
		if i == len(entries)-1 {
			comma = ""
		}
		fmt.Fprintf(b, "\t%s timeout %ds%s\n", e.IP, exp, comma)
	}
	b.WriteString("}\n")
}

func mergeTCPExemptPorts(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, p := range base {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, raw := range extra {
		s := strings.TrimSpace(raw)
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		norm := strconv.Itoa(n)
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}

func computeScanRate(threshold, windowSec int) (ratePerMin int, burst int) {
	if threshold < 3 {
		threshold = 15
	}
	ratePerMin = int(math.Ceil(float64(threshold) * 60.0 / float64(windowSec)))
	if ratePerMin < 1 {
		ratePerMin = 1
	}
	return ratePerMin, threshold
}

func formatIfaceMatch(ifaces []string) string {
	quoted := make([]string, len(ifaces))
	for i, s := range ifaces {
		quoted[i] = fmt.Sprintf("%q", s)
	}
	if len(quoted) == 1 {
		return quoted[0]
	}
	return "{ " + strings.Join(quoted, ", ") + " }"
}

func isSafeIfaceName(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

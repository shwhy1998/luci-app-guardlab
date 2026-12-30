package apply

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"guardlab/internal/config"
)

const (
	ModuleAll      = "all"
	ModuleFirewall = "firewall"
	ModuleNginx    = "nginx"
	ModuleWatch    = "watch"
	ModuleCron     = "cron"
	ModuleWAN      = "wan"
)

// ReconcileOptions controls which domains are reconciled and how state is loaded/saved.
type ReconcileOptions struct {
	Module    string
	Boot      bool
	Force     bool
	StatePath string
	Now       func() time.Time
}

// NginxApplyOutcome summarizes the live confirmed state produced by ApplyNginx.
type NginxApplyOutcome struct {
	AppliedSites           map[string]SiteApplyStatus
	AppliedAutoExemptPorts []string
	EnabledSites           int
	TotalSites             int
	DirectIPWarning        bool
}

// FirewallApplyOutcome summarizes the live confirmed state produced by ApplyFirewall.
type FirewallApplyOutcome struct {
	Active           bool
	AppliedCounts    map[string]int
	AppliedSetHashes map[string]string
	GeoV4Active      bool
	GeoV6Active      bool
	GeoWarning       string
	CountersSince    string
}

// WatchReloadOutcome summarizes the active/degraded status reported by ReloadWatch.
type WatchReloadOutcome struct {
	ConfiguredMode string
	EffectiveMode  string
	DegradedReason string
}

// ReconcileDeps injects all external I/O, locking, and module apply callbacks.
// LockReconcile serializes state writers. Within it, LockNginx and LockFirewall
// are strictly sequential and never held together.
type ReconcileDeps struct {
	ReadConfig         func() (config.Config, string, error)
	ReadLuciEntry      func() (config.LuciEntryConfig, error)
	IsEntryPending     func() bool
	RecoverEntryOnBoot func() error
	DetectWanIfaces    func(cfg config.Config) []string
	DetectWanIPs       func() (ips []string, verified bool)
	CertFingerprint    func(cfg config.Config) string
	DataVersion        func(cfg config.Config) string
	LockReconcile      func() (unlock func(), err error)
	LockNginx          func() (unlock func(), err error)
	LockFirewall       func() (unlock func(), err error)
	ApplyNginx         func(cfg config.Config, luci config.LuciEntryConfig) (NginxApplyOutcome, error)
	ApplyFirewall      func(cfg config.Config, wanIfaces []string, autoExemptPorts []string, prevSetHashes map[string]string) (FirewallApplyOutcome, error)
	StopFirewall       func() error
	ReloadWatch        func(cfg config.Config, wanIPs []string, wanVerified bool, fwActive bool) (WatchReloadOutcome, error)
	SyncCron           func(enabled bool, hour int) error
}

// ModuleResult describes the reconciliation outcome for a single domain.
type ModuleResult struct {
	Module    string `json:"module"`
	OK        bool   `json:"ok"`
	Skipped   bool   `json:"skipped,omitempty"`
	Changed   bool   `json:"changed,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	Error     string `json:"error,omitempty"`
}

// ReconcileReport summarizes an entire reconciliation run and the resulting RuntimeState.
type ReconcileReport struct {
	OK                 bool           `json:"ok"`
	Boot               bool           `json:"boot,omitempty"`
	EntryRecoveryError string         `json:"entry_recovery_error,omitempty"`
	Results            []ModuleResult `json:"results"`
	State              RuntimeState   `json:"state"`
}

// Reconcile coordinates selective reloads across nginx, firewall, watch, and cron
// while enforcing module lock ordering, entry pending guards, failure isolation, and
// F13 mid-flight UCI rollback detection.
func Reconcile(opts ReconcileOptions, deps ReconcileDeps) (ReconcileReport, error) {
	module := opts.Module
	if module == "" {
		module = ModuleAll
	}
	switch module {
	case ModuleAll, ModuleFirewall, ModuleNginx, ModuleWatch, ModuleCron, ModuleWAN:
	default:
		return ReconcileReport{OK: false, Boot: opts.Boot}, fmt.Errorf("invalid reconcile module %q", module)
	}

	report := ReconcileReport{
		OK:      true,
		Boot:    opts.Boot,
		Results: make([]ModuleResult, 0, 4),
	}

	// Acquire before boot recovery (which can lock nginx) and reading inputs.
	// Keep the writer lock across intermediate watch snapshots until final save.
	if deps.LockReconcile != nil {
		unlock, err := deps.LockReconcile()
		if err != nil {
			report.OK = false
			return report, fmt.Errorf("lock reconcile: %w", err)
		}
		if unlock != nil {
			defer unlock()
		}
	}

	// Step 1: On boot, attempt LuCI entry recovery FIRST without blocking other modules.
	if opts.Boot && deps.RecoverEntryOnBoot != nil {
		if err := deps.RecoverEntryOnBoot(); err != nil {
			report.EntryRecoveryError = err.Error()
		}
	}

	// Step 2: Read config strictly before touching runtime state.
	if deps.ReadConfig == nil {
		report.OK = false
		return report, errors.New("ReadConfig callback is required")
	}
	cfg, cfgVer, err := deps.ReadConfig()
	if err != nil {
		report.OK = false
		return report, err
	}

	// Step 3: Load persisted runtime state.
	statePath := opts.StatePath
	if statePath == "" {
		statePath = DefaultStatePath
	}
	st, err := LoadState(statePath)
	if err != nil {
		report.OK = false
		return report, err
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	nowStr := nowFn().UTC().Format(time.RFC3339)

	record := func(res ModuleResult) {
		report.Results = append(report.Results, res)
		if !res.OK {
			report.OK = false
		}
	}

	flushState := func() error {
		st.UpdatedAt = nowStr
		return SaveState(statePath, st)
	}

	// Step 4: Execute requested domains in strict non-nested lock order.
	switch module {
	case ModuleAll:
		nginxRes, _, _ := reconcileNginx(&cfg, &cfgVer, &st, deps, opts.Force, nowStr)
		record(nginxRes)
		fwRes := reconcileFirewall(&cfg, &cfgVer, &st, deps, opts.Force, false, nowStr)
		record(fwRes)
		if fwRes.Changed {
			if err := flushState(); err != nil {
				report.OK = false
				report.State = st
				return report, err
			}
		}
		watchRes := reconcileWatch(&cfg, &st, deps, opts.Force, nowStr)
		record(watchRes)
		cronRes := reconcileCron(&cfg, &st, deps, opts.Force, nowStr)
		record(cronRes)

	case ModuleNginx:
		nginxRes, prevPorts, newPorts := reconcileNginx(&cfg, &cfgVer, &st, deps, opts.Force, nowStr)
		record(nginxRes)
		if nginxRes.OK && cfg.Enabled && cfg.AutoExemptNginx && !slices.Equal(prevPorts, newPorts) {
			fwRes := reconcileFirewall(&cfg, &cfgVer, &st, deps, false, false, nowStr)
			record(fwRes)
		}

	case ModuleFirewall:
		prevFWActive := st.Firewall.Active
		fwRes := reconcileFirewall(&cfg, &cfgVer, &st, deps, opts.Force, false, nowStr)
		record(fwRes)
		if st.Firewall.Active != prevFWActive {
			if err := flushState(); err != nil {
				report.OK = false
				report.State = st
				return report, err
			}
			watchRes := reconcileWatch(&cfg, &st, deps, false, nowStr)
			record(watchRes)
		}

	case ModuleWatch:
		watchRes := reconcileWatch(&cfg, &st, deps, opts.Force, nowStr)
		record(watchRes)

	case ModuleCron:
		cronRes := reconcileCron(&cfg, &st, deps, opts.Force, nowStr)
		record(cronRes)

	case ModuleWAN:
		fwRes := reconcileFirewall(&cfg, &cfgVer, &st, deps, false, true, nowStr)
		record(fwRes)
		if fwRes.Changed {
			if err := flushState(); err != nil {
				report.OK = false
				report.State = st
				return report, err
			}
		}
		watchRes := reconcileWatch(&cfg, &st, deps, true, nowStr)
		record(watchRes)
	}

	st.UpdatedAt = nowStr
	report.State = st

	if err := SaveState(statePath, st); err != nil {
		report.OK = false
		return report, err
	}
	return report, nil
}

func reconcileNginx(cfg *config.Config, cfgVer *string, st *RuntimeState, deps ReconcileDeps, force bool, nowStr string) (ModuleResult, []string, []string) {
	prevPorts := canonicalUniqueStrings(st.Nginx.AppliedAutoExemptPorts)

	if deps.IsEntryPending != nil && deps.IsEntryPending() {
		return ModuleResult{
			Module:    ModuleNginx,
			OK:        false,
			ErrorCode: "ENTRY_PENDING",
			Error:     "LuCI entry change awaiting confirmation",
		}, prevPorts, prevPorts
	}

	luci, certFP, err := readNginxInputs(*cfg, deps)
	if err != nil {
		st.Nginx.LastAttemptAt = nowStr
		st.Nginx.LastError = err.Error()
		return ModuleResult{
			Module:    ModuleNginx,
			OK:        false,
			ErrorCode: "LUCI_ENTRY_READ_FAILED",
			Error:     err.Error(),
		}, prevPorts, prevPorts
	}

	targetHash := NginxTargetHash(*cfg, luci, certFP)
	st.Nginx.TargetHash = targetHash
	if !force && st.Nginx.AppliedHash == targetHash {
		return ModuleResult{
			Module:  ModuleNginx,
			OK:      true,
			Skipped: true,
		}, prevPorts, prevPorts
	}

	// Acquire LockNginx strictly within this domain; never nest with LockFirewall.
	if deps.LockNginx != nil {
		unlock, err := deps.LockNginx()
		if err != nil {
			st.Nginx.LastAttemptAt = nowStr
			st.Nginx.LastError = err.Error()
			return ModuleResult{
				Module:    ModuleNginx,
				OK:        false,
				ErrorCode: "LOCK_FAILED",
				Error:     err.Error(),
			}, prevPorts, prevPorts
		}
		if unlock != nil {
			defer unlock()
		}
	}

	if deps.IsEntryPending != nil && deps.IsEntryPending() {
		return ModuleResult{
			Module:    ModuleNginx,
			OK:        false,
			ErrorCode: "ENTRY_PENDING",
			Error:     "LuCI entry change awaiting confirmation",
		}, prevPorts, prevPorts
	}

	changedCfg, err := refreshConfigLocked(cfg, cfgVer, deps)
	if err != nil {
		code := "CONFIG_READ_FAILED"
		if errors.Is(err, errConfigChangedConcurrently) {
			code = "CONFIG_CHANGED"
		}
		st.Nginx.LastAttemptAt = nowStr
		st.Nginx.LastError = err.Error()
		return ModuleResult{
			Module:    ModuleNginx,
			OK:        false,
			ErrorCode: code,
			Error:     err.Error(),
		}, prevPorts, prevPorts
	}
	if changedCfg {
		luci, certFP, err = readNginxInputs(*cfg, deps)
		if err != nil {
			st.Nginx.LastAttemptAt = nowStr
			st.Nginx.LastError = err.Error()
			return ModuleResult{
				Module:    ModuleNginx,
				OK:        false,
				ErrorCode: "LUCI_ENTRY_READ_FAILED",
				Error:     err.Error(),
			}, prevPorts, prevPorts
		}
		targetHash = NginxTargetHash(*cfg, luci, certFP)
		st.Nginx.TargetHash = targetHash
		if !force && st.Nginx.AppliedHash == targetHash {
			return ModuleResult{
				Module:  ModuleNginx,
				OK:      true,
				Skipped: true,
			}, prevPorts, prevPorts
		}
	}

	st.Nginx.LastAttemptAt = nowStr
	if deps.ApplyNginx == nil {
		st.Nginx.LastError = "ApplyNginx callback is not configured"
		return ModuleResult{
			Module:    ModuleNginx,
			OK:        false,
			ErrorCode: "UNAVAILABLE",
			Error:     st.Nginx.LastError,
		}, prevPorts, prevPorts
	}

	outcome, err := deps.ApplyNginx(*cfg, luci)
	if err != nil {
		// Preserve previous AppliedHash, AppliedSites, and AppliedAutoExemptPorts on failure.
		st.Nginx.LastError = err.Error()
		return ModuleResult{
			Module:    ModuleNginx,
			OK:        false,
			ErrorCode: "NGINX_APPLY_FAILED",
			Error:     err.Error(),
		}, prevPorts, prevPorts
	}

	newPorts := canonicalUniqueStrings(outcome.AppliedAutoExemptPorts)
	st.Nginx.AppliedHash = targetHash
	st.Nginx.EnabledSites = outcome.EnabledSites
	st.Nginx.TotalSites = outcome.TotalSites
	st.Nginx.AppliedSites = cloneSiteMap(outcome.AppliedSites)
	st.Nginx.AppliedAutoExemptPorts = newPorts
	st.Nginx.DirectIPWarning = outcome.DirectIPWarning
	st.Nginx.LastSuccessAt = nowStr
	st.Nginx.LastError = ""

	return ModuleResult{
		Module:  ModuleNginx,
		OK:      true,
		Changed: true,
	}, prevPorts, newPorts
}

func reconcileFirewall(cfg *config.Config, cfgVer *string, st *RuntimeState, deps ReconcileDeps, force bool, wanOnly bool, nowStr string) ModuleResult {
	autoPorts, wanIfaces, targetHash := computeFirewallTarget(*cfg, st.Nginx.AppliedAutoExemptPorts, deps)
	st.Firewall.TargetHash = targetHash

	if shouldSkipFirewall(*cfg, *st, wanIfaces, targetHash, force, wanOnly) {
		return ModuleResult{
			Module:  ModuleFirewall,
			OK:      true,
			Skipped: true,
		}
	}

	// Acquire LockFirewall strictly within this domain; never nest with LockNginx.
	if deps.LockFirewall != nil {
		unlock, err := deps.LockFirewall()
		if err != nil {
			st.Firewall.LastAttemptAt = nowStr
			st.Firewall.LastError = err.Error()
			return ModuleResult{
				Module:    ModuleFirewall,
				OK:        false,
				ErrorCode: "LOCK_FAILED",
				Error:     err.Error(),
			}
		}
		if unlock != nil {
			defer unlock()
		}
	}

	changedCfg, err := refreshConfigLocked(cfg, cfgVer, deps)
	if err != nil {
		code := "CONFIG_READ_FAILED"
		if errors.Is(err, errConfigChangedConcurrently) {
			code = "CONFIG_CHANGED"
		}
		st.Firewall.LastAttemptAt = nowStr
		st.Firewall.LastError = err.Error()
		return ModuleResult{
			Module:    ModuleFirewall,
			OK:        false,
			ErrorCode: code,
			Error:     err.Error(),
		}
	}
	if changedCfg {
		autoPorts, wanIfaces, targetHash = computeFirewallTarget(*cfg, st.Nginx.AppliedAutoExemptPorts, deps)
		st.Firewall.TargetHash = targetHash
		if shouldSkipFirewall(*cfg, *st, wanIfaces, targetHash, force, wanOnly) {
			return ModuleResult{
				Module:  ModuleFirewall,
				OK:      true,
				Skipped: true,
			}
		}
	}

	st.Firewall.LastAttemptAt = nowStr

	if !cfg.Enabled {
		if deps.StopFirewall != nil {
			if err := deps.StopFirewall(); err != nil {
				st.Firewall.LastError = err.Error()
				return ModuleResult{
					Module:    ModuleFirewall,
					OK:        false,
					ErrorCode: "FIREWALL_STOP_FAILED",
					Error:     err.Error(),
				}
			}
		}
		st.Firewall.Active = false
		st.Firewall.AppliedHash = targetHash
		st.Firewall.WanIfaces = wanIfaces
		st.Firewall.AppliedCounts = make(map[string]int)
		st.Firewall.AppliedSetHashes = make(map[string]string)
		st.Firewall.GeoV4Active = false
		st.Firewall.GeoV6Active = false
		st.Firewall.GeoWarning = ""
		st.Firewall.AppliedAutoExemptPorts = nil
		st.Firewall.CountersSince = ""
		st.Firewall.LastSuccessAt = nowStr
		st.Firewall.LastError = ""
		return ModuleResult{
			Module:  ModuleFirewall,
			OK:      true,
			Changed: true,
		}
	}

	if deps.ApplyFirewall == nil {
		st.Firewall.LastError = "ApplyFirewall callback is not configured"
		return ModuleResult{
			Module:    ModuleFirewall,
			OK:        false,
			ErrorCode: "UNAVAILABLE",
			Error:     st.Firewall.LastError,
		}
	}

	outcome, err := deps.ApplyFirewall(*cfg, slices.Clone(wanIfaces), slices.Clone(autoPorts), cloneStringMap(st.Firewall.AppliedSetHashes))
	if err != nil {
		// Preserve previous applied snapshot on failure so watch and retry remain accurate.
		st.Firewall.LastError = err.Error()
		return ModuleResult{
			Module:    ModuleFirewall,
			OK:        false,
			ErrorCode: "FIREWALL_APPLY_FAILED",
			Error:     err.Error(),
		}
	}

	st.Firewall.Active = outcome.Active
	st.Firewall.AppliedHash = targetHash
	st.Firewall.WanIfaces = wanIfaces
	st.Firewall.AppliedCounts = cloneIntMap(outcome.AppliedCounts)
	st.Firewall.AppliedSetHashes = cloneStringMap(outcome.AppliedSetHashes)
	st.Firewall.GeoV4Active = outcome.GeoV4Active
	st.Firewall.GeoV6Active = outcome.GeoV6Active
	st.Firewall.GeoWarning = outcome.GeoWarning
	if len(autoPorts) > 0 {
		st.Firewall.AppliedAutoExemptPorts = slices.Clone(autoPorts)
	} else {
		st.Firewall.AppliedAutoExemptPorts = nil
	}
	st.Firewall.CountersSince = outcome.CountersSince
	st.Firewall.LastSuccessAt = nowStr
	st.Firewall.LastError = ""

	return ModuleResult{
		Module:  ModuleFirewall,
		OK:      true,
		Changed: true,
	}
}

func reconcileWatch(cfg *config.Config, st *RuntimeState, deps ReconcileDeps, force bool, nowStr string) ModuleResult {
	var wanIPs []string
	var wanVerified bool
	if deps.DetectWanIPs != nil {
		wanIPs, wanVerified = deps.DetectWanIPs()
	}
	wanIPs = canonicalUniqueStrings(wanIPs)
	fwActive := st.Firewall.Active

	targetHash := WatchTargetHash(*cfg, wanIPs, wanVerified, fwActive)
	st.Watch.TargetHash = targetHash
	if !force && st.Watch.AppliedHash == targetHash {
		return ModuleResult{
			Module:  ModuleWatch,
			OK:      true,
			Skipped: true,
		}
	}

	if deps.ReloadWatch == nil {
		st.Watch.LastError = "ReloadWatch callback is not configured"
		return ModuleResult{
			Module:    ModuleWatch,
			OK:        false,
			ErrorCode: "UNAVAILABLE",
			Error:     st.Watch.LastError,
		}
	}

	outcome, err := deps.ReloadWatch(*cfg, slices.Clone(wanIPs), wanVerified, fwActive)
	if err != nil {
		st.Watch.LastError = err.Error()
		return ModuleResult{
			Module:    ModuleWatch,
			OK:        false,
			ErrorCode: "WATCH_RELOAD_FAILED",
			Error:     err.Error(),
		}
	}

	st.Watch.AppliedHash = targetHash
	st.Watch.ConfiguredMode = outcome.ConfiguredMode
	st.Watch.EffectiveMode = outcome.EffectiveMode
	st.Watch.DegradedReason = outcome.DegradedReason
	st.Watch.LastReloadAt = nowStr
	st.Watch.LastError = ""

	return ModuleResult{
		Module:  ModuleWatch,
		OK:      true,
		Changed: true,
	}
}

func reconcileCron(cfg *config.Config, st *RuntimeState, deps ReconcileDeps, force bool, nowStr string) ModuleResult {
	_ = nowStr
	targetHash := CronTargetHash(*cfg)
	scheduled := cfg.Enabled && cfg.AutoUpdate
	st.Cron.TargetHash = targetHash

	if !force && st.Cron.AppliedHash == targetHash && st.Cron.Scheduled == scheduled {
		return ModuleResult{
			Module:  ModuleCron,
			OK:      true,
			Skipped: true,
		}
	}

	if deps.SyncCron == nil {
		st.Cron.LastError = "SyncCron callback is not configured"
		return ModuleResult{
			Module:    ModuleCron,
			OK:        false,
			ErrorCode: "UNAVAILABLE",
			Error:     st.Cron.LastError,
		}
	}

	if err := deps.SyncCron(scheduled, cfg.UpdateHour); err != nil {
		st.Cron.LastError = err.Error()
		return ModuleResult{
			Module:    ModuleCron,
			OK:        false,
			ErrorCode: "CRON_SYNC_FAILED",
			Error:     err.Error(),
		}
	}

	st.Cron.AppliedHash = targetHash
	st.Cron.Scheduled = scheduled
	st.Cron.LastError = ""

	return ModuleResult{
		Module:  ModuleCron,
		OK:      true,
		Changed: true,
	}
}

var errConfigChangedConcurrently = errors.New("configuration changed concurrently during reconcile")

// refreshConfigLocked implements F13 mid-flight UCI rollback detection after acquiring
// a domain lock. If the config version changed since the initial read, it adopts the
// newer config and re-reads once (up to 1 retry) to confirm stability.
func refreshConfigLocked(cfg *config.Config, cfgVer *string, deps ReconcileDeps) (bool, error) {
	changed := false
	for attempt := 0; attempt < 2; attempt++ {
		newCfg, newVer, err := deps.ReadConfig()
		if err != nil {
			return changed, err
		}
		if newVer == *cfgVer {
			return changed, nil
		}
		*cfg = newCfg
		*cfgVer = newVer
		changed = true
	}
	return changed, errConfigChangedConcurrently
}

func readNginxInputs(cfg config.Config, deps ReconcileDeps) (config.LuciEntryConfig, string, error) {
	var luci config.LuciEntryConfig
	if deps.ReadLuciEntry != nil {
		var err error
		luci, err = deps.ReadLuciEntry()
		if err != nil {
			return luci, "", err
		}
	}
	certFP := ""
	if deps.CertFingerprint != nil {
		certFP = deps.CertFingerprint(cfg)
	}
	return luci, certFP, nil
}

func computeFirewallTarget(cfg config.Config, confirmedNginxPorts []string, deps ReconcileDeps) ([]string, []string, string) {
	var autoPorts []string
	if cfg.AutoExemptNginx {
		autoPorts = canonicalUniqueStrings(confirmedNginxPorts)
	}
	var wanIfaces []string
	if deps.DetectWanIfaces != nil {
		wanIfaces = canonicalUniqueStrings(deps.DetectWanIfaces(cfg))
	} else {
		wanIfaces = canonicalUniqueStrings(cfg.WanIfaces)
	}
	dataVer := ""
	if deps.DataVersion != nil {
		dataVer = deps.DataVersion(cfg)
	}
	hash := FirewallTargetHash(cfg, wanIfaces, autoPorts, dataVer)
	return autoPorts, wanIfaces, hash
}

func shouldSkipFirewall(cfg config.Config, st RuntimeState, wanIfaces []string, targetHash string, force bool, wanOnly bool) bool {
	if wanOnly {
		if !cfg.Enabled && !st.Firewall.Active {
			return true
		}
		prevIfaces := canonicalUniqueStrings(st.Firewall.WanIfaces)
		return slices.Equal(prevIfaces, wanIfaces)
	}
	if force {
		return false
	}
	return st.Firewall.AppliedHash == targetHash && st.Firewall.Active == cfg.Enabled
}

func cloneSiteMap(in map[string]SiteApplyStatus) map[string]SiteApplyStatus {
	out := make(map[string]SiteApplyStatus, len(in))
	for k, v := range in {
		v.Domains = slices.Clone(v.Domains)
		out[k] = v
	}
	return out
}

func cloneIntMap(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

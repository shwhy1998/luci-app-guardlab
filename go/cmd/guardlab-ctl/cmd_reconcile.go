package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"guardlab/internal/apply"
	"guardlab/internal/banmeta"
	"guardlab/internal/config"
	"guardlab/internal/entry"
	"guardlab/internal/feeds"
	"guardlab/internal/geoip"
	"guardlab/internal/nft"
	"guardlab/internal/nginxgen"
	"guardlab/internal/watch"
)

const cronMarker = "# guardlab-auto-update"

func cmdReconcile(args []string) {
	module := apply.ModuleAll
	boot := false
	force := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--boot":
			boot = true
		case arg == "--force":
			force = true
		case arg == "--module":
			if i+1 >= len(args) {
				printErrCode("INVALID_ARGS", "missing value for --module")
				os.Exit(2)
			}
			i++
			module = strings.TrimSpace(args[i])
		case strings.HasPrefix(arg, "--module="):
			module = strings.TrimSpace(strings.TrimPrefix(arg, "--module="))
		default:
			printErrCode("INVALID_ARGS", "usage: guardlab-ctl reconcile [--module all|firewall|nginx|watch|cron|wan] [--boot] [--force]")
			os.Exit(2)
		}
	}

	switch module {
	case apply.ModuleAll, apply.ModuleFirewall, apply.ModuleNginx, apply.ModuleWatch, apply.ModuleCron, apply.ModuleWAN:
	default:
		printErrCode("INVALID_MODULE", fmt.Sprintf("invalid reconcile module: %q", module))
		os.Exit(2)
	}

	rep, err := apply.Reconcile(apply.ReconcileOptions{
		Module:    module,
		Boot:      boot,
		Force:     force,
		StatePath: statePath(),
	}, buildReconcileDeps(!force && module == apply.ModuleAll))
	if err != nil {
		code := "RECONCILE_FAILED"
		field := ""
		var ce *config.ConfigError
		if errors.As(err, &ce) {
			code = ce.Code
			field = ce.Field
		}
		out := map[string]any{
			"ok":      false,
			"error":   code,
			"message": err.Error(),
			"boot":    rep.Boot,
			"results": rep.Results,
			"state":   rep.State,
		}
		if field != "" {
			out["field"] = field
		}
		if rep.EntryRecoveryError != "" {
			out["entry_recovery_error"] = rep.EntryRecoveryError
		}
		writeJSON(out)
		os.Exit(1)
	}

	writeJSON(rep)
	if !rep.OK {
		os.Exit(1)
	}
}

func buildReconcileDeps(allowWatchPendingStart bool) apply.ReconcileDeps {
	reloadWatchDomain := func(cfg config.Config, _ []string, wanVerified bool, fwActive bool) (apply.WatchReloadOutcome, error) {
		var resp struct {
			OK    bool        `json:"ok"`
			Error string      `json:"error"`
			Stats watch.Stats `json:"stats"`
		}
		if !queryWatchIPC(watchSockPath(), map[string]any{"op": "reload"}, &resp) {
			if cfg.Linkage.Mode == "off" {
				return apply.WatchReloadOutcome{
					ConfiguredMode: "off",
					EffectiveMode:  "off",
				}, nil
			}
			if allowWatchPendingStart {
				if _, statErr := os.Stat(watchSockPath()); errors.Is(statErr, os.ErrNotExist) {
					effMode := cfg.Linkage.Mode
					degraded := ""
					if effMode == "active" && !fwActive {
						effMode = "monitor"
						degraded = "firewall_inactive"
					} else if effMode == "active" && !wanVerified {
						effMode = "monitor"
						degraded = "wan_unverified"
					}
					return apply.WatchReloadOutcome{
						ConfiguredMode: cfg.Linkage.Mode,
						EffectiveMode:  effMode,
						DegradedReason: degraded,
					}, nil
				}
			}
			return apply.WatchReloadOutcome{}, fmt.Errorf("watch daemon unreachable at %s", watchSockPath())
		}
		if !resp.OK {
			return apply.WatchReloadOutcome{}, fmt.Errorf("watch reload failed: %s", resp.Error)
		}
		return apply.WatchReloadOutcome{
			ConfiguredMode: resp.Stats.ConfiguredMode,
			EffectiveMode:  resp.Stats.EffectiveMode,
			DegradedReason: resp.Stats.DegradedReason,
		}, nil
	}

	return apply.ReconcileDeps{
		ReadConfig: func() (config.Config, string, error) {
			return readConfigWithVersion(uciPath)
		},
		ReadLuciEntry: func() (config.LuciEntryConfig, error) {
			snap, err := entry.LoadSnapshot(nginxUCIPath)
			if err != nil {
				return config.LuciEntryConfig{}, err
			}
			return snap.Entry, nil
		},
		IsEntryPending: isEntryPending,
		RecoverEntryOnBoot: func() error {
			_, err := entry.RecoverOnBoot(buildEntryDeps())
			return err
		},
		DetectWanIfaces: resolveWanIfaces,
		DetectWanIPs: func() ([]string, bool) {
			ips, verified := detectWanPublicIPs()
			out := make([]string, len(ips))
			for i, ip := range ips {
				out[i] = ip.String()
			}
			return out, verified
		},
		CertFingerprint: computeCertFingerprint,
		DataVersion:     computeDataVersion,
		LockNginx:       tryLockFunc(runDir, nginxLockName),
		LockFirewall:    tryLockFunc(runDir, firewallLockName),
		ApplyNginx:      applyNginxDomain,
		ApplyFirewall:   applyFirewallDomain,
		StopFirewall: func() error {
			return runNFT(false, "table inet guardlab\ndelete table inet guardlab\n")
		},
		ReloadWatch: reloadWatchDomain,
		SyncCron:    syncCronDomain,
	}
}

func isEntryPending() bool {
	b, err := os.ReadFile(entryPendingPath())
	if err != nil {
		return false
	}
	var tx struct {
		State string `json:"state"`
	}
	if json.Unmarshal(b, &tx) != nil {
		return true
	}
	return tx.State == entry.StatePending || tx.State == entry.StateRollbackFailed
}

// computeCertFingerprint hashes mtime and size metadata of referenced cert/key files
// without reading private key contents.
func computeCertFingerprint(cfg config.Config) string {
	sites := append([]config.SiteConfig(nil), cfg.Sites...)
	sort.Slice(sites, func(i, j int) bool {
		return sites[i].ID < sites[j].ID
	})
	h := sha256.New()
	statFile := func(label, p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		st, err := os.Stat(p)
		if err != nil {
			fmt.Fprintf(h, "%s:%s:missing\n", label, p)
			return
		}
		fmt.Fprintf(h, "%s:%s:%d:%d\n", label, p, st.Size(), st.ModTime().UnixNano())
	}
	for _, s := range sites {
		if !s.Enabled || !s.TLS {
			continue
		}
		statFile(s.ID+".cert", s.CertPath)
		statFile(s.ID+".key", s.KeyPath)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func computeDataVersion(_ config.Config) string {
	h := sha256.New()
	if b, err := os.ReadFile(filepath.Join(dataDir, "last_sync.json")); err == nil {
		h.Write(b)
	}
	h.Write([]byte{0})
	cacheDir := filepath.Join(dataDir, "feeds")
	if entries, err := os.ReadDir(cacheDir); err == nil {
		names := make([]string, 0, len(entries))
		for _, ent := range entries {
			if !ent.IsDir() {
				names = append(names, ent.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			if st, err := os.Stat(filepath.Join(cacheDir, name)); err == nil {
				fmt.Fprintf(h, "%s:%d:%d\n", name, st.Size(), st.ModTime().UnixNano())
			}
		}
	}
	mmdbPath := filepath.Join(dataDir, "Country.mmdb")
	if st, err := os.Stat(mmdbPath); err == nil {
		fmt.Fprintf(h, "Country.mmdb:%d:%d\n", st.Size(), st.ModTime().UnixNano())
	}
	return hex.EncodeToString(h.Sum(nil))
}

func applyNginxDomain(cfg config.Config, luci config.LuciEntryConfig) (apply.NginxApplyOutcome, error) {
	beforeWorkers := listNginxWorkerPIDs()
	var captured nginxgen.RenderResult
	applyErr := nginxgen.ApplySites(cfg, luci, nginxgen.ApplyOptions{
		ConfDir:   nginxConfDir,
		BackupDir: nginxBakDir(),
		ErrorPath: nginxErrorPath(),
		SockPath:  nginxSockPath(),
		RunReload: runNginxReload,
		VerifyApplied: func(res nginxgen.RenderResult) error {
			captured = res
			if len(beforeWorkers) > 0 && !waitForWorkerReload(beforeWorkers, 3*time.Second) {
				return fmt.Errorf("nginx worker PIDs did not reload within 3s")
			}
			return retryUntil(3*time.Second, 100*time.Millisecond, func() error {
				return verifySiteListeners(res.ListenerGroups)
			})
		},
	})
	if applyErr != nil {
		return apply.NginxApplyOutcome{}, applyErr
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	appliedSites := make(map[string]apply.SiteApplyStatus, len(cfg.Sites))
	enabledSites := 0
	for _, s := range cfg.Sites {
		st := apply.SiteStateDisabled
		appliedAt := ""
		if s.Enabled {
			st = apply.SiteStateApplied
			appliedAt = nowStr
			enabledSites++
		}
		appliedSites[s.ID] = apply.SiteApplyStatus{
			State:       st,
			ListenPort:  s.ListenPort,
			Domains:     append([]string(nil), s.Domains...),
			AccessScope: s.AccessScope,
			AppliedAt:   appliedAt,
		}
	}

	return apply.NginxApplyOutcome{
		AppliedSites:           appliedSites,
		AppliedAutoExemptPorts: nonNilStrings(captured.AutoExemptPorts),
		EnabledSites:           enabledSites,
		TotalSites:             len(cfg.Sites),
		DirectIPWarning:        nginxgen.DetectExternalRealIP(nginxConfDir, "/etc/nginx/uci.conf"),
	}, nil
}

func verifySiteListeners(groups []nginxgen.ListenerGroup) error {
	if len(groups) == 0 {
		return nil
	}
	needV6 := false
	for _, g := range groups {
		if g.Bind == "" {
			continue
		}
		if addr, err := netip.ParseAddr(g.Bind); err == nil && addr.Is6() {
			needV6 = true
			break
		}
	}

	var listeners []entry.Listener
	if f4, err := os.Open("/proc/net/tcp"); err != nil {
		return fmt.Errorf("read /proc/net/tcp: %w", err)
	} else {
		listeners = append(listeners, entry.ParseProcNetTCP(f4, false)...)
		_ = f4.Close()
	}
	if f6, err := os.Open("/proc/net/tcp6"); err != nil {
		if needV6 {
			return fmt.Errorf("read /proc/net/tcp6: %w", err)
		}
	} else {
		listeners = append(listeners, entry.ParseProcNetTCP(f6, true)...)
		_ = f6.Close()
	}

	hasListener := func(want netip.Addr, port int, isV6 bool) bool {
		w := want.Unmap()
		for _, l := range listeners {
			if l.Port == port && l.IsV6 == isV6 && l.Addr.Unmap() == w {
				return true
			}
		}
		return false
	}

	for _, g := range groups {
		if g.Bind == "" {
			if !hasListener(netip.IPv4Unspecified(), g.Port, false) {
				return fmt.Errorf("expected wildcard listener on port %d not found", g.Port)
			}
			continue
		}
		addr, err := netip.ParseAddr(g.Bind)
		if err != nil {
			return fmt.Errorf("invalid listener bind %q", g.Bind)
		}
		if !hasListener(addr, g.Port, addr.Is6()) {
			return fmt.Errorf("expected listener %s:%d not found in LISTEN state", addr.String(), g.Port)
		}
	}
	return nil
}

func retryUntil(timeout, interval time.Duration, check func() error) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		if err := check(); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if !time.Now().Before(deadline) {
			return lastErr
		}
		time.Sleep(interval)
	}
}

func waitForWorkerReload(before []int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		after := listNginxWorkerPIDs()
		if len(after) > 0 && !slices.Equal(before, after) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func applyFirewallDomain(cfg config.Config, wanIfaces []string, autoExemptPorts []string, prevSetHashes map[string]string) (apply.FirewallApplyOutcome, error) {
	cacheDir := filepath.Join(dataDir, "feeds")
	allowV4, allowV6 := parseUserList(cfg.Allowlist)
	blockV4, blockV6 := parseUserList(cfg.Blocklist)
	feedV4, feedV6 := feeds.LoadMergedFeeds(cacheDir, cfg.Feeds, cfg.CustomFeeds)

	var geoV4, geoV6 []netip.Prefix
	geoV4Active, geoV6Active := false, false
	var geoWarnings []string
	if cfg.GeoIPMode == "allow" || cfg.GeoIPMode == "block" {
		geo := feeds.LoadGeoIPDetailed(cacheDir, cfg.GeoIPCountries, cfg.GeoIPMode)
		geoV4 = geo.V4
		geoV6 = geo.V6
		geoV4Active = len(geo.V4) > 0 && (cfg.GeoIPMode != "allow" || geo.V4Complete)
		geoV6Active = len(geo.V6) > 0 && (cfg.GeoIPMode != "allow" || geo.V6Complete)
		if len(geo.MissingV4Countries) > 0 {
			geoWarnings = append(geoWarnings, fmt.Sprintf("GeoIP IPv4 missing: %s", strings.Join(geo.MissingV4Countries, ",")))
		}
		if len(geo.MissingV6Countries) > 0 {
			geoWarnings = append(geoWarnings, fmt.Sprintf("GeoIP IPv6 missing: %s", strings.Join(geo.MissingV6Countries, ",")))
		}
	}

	existingTable := hasGuardlabTable()
	curHashes := map[string]string{
		"allow_v4": nft.SetHash(allowV4),
		"allow_v6": nft.SetHash(allowV6),
		"block_v4": nft.SetHash(blockV4),
		"block_v6": nft.SetHash(blockV6),
		"feed_v4":  nft.SetHash(feedV4),
		"feed_v6":  nft.SetHash(feedV6),
		"geo_v4":   nft.SetHash(geoV4),
		"geo_v6":   nft.SetHash(geoV6),
	}
	skipFlush := make(map[string]bool)
	if existingTable && prevSetHashes != nil {
		for name, h := range curHashes {
			if prevSetHashes[name] == h {
				skipFlush[name] = true
			}
		}
	}

	in := nft.RenderInput{
		Config:             cfg,
		WanIfaces:          wanIfaces,
		AllowV4:            allowV4,
		AllowV6:            allowV6,
		BlockV4:            blockV4,
		BlockV6:            blockV6,
		FeedV4:             feedV4,
		FeedV6:             feedV6,
		GeoV4:              geoV4,
		GeoV6:              geoV6,
		GeoV4Active:        geoV4Active,
		GeoV6Active:        geoV6Active,
		AutoExemptTCPPorts: autoExemptPorts,
	}
	if err := nft.ApplyAtomic(in, nft.UpdateOptions{
		SkipFlushSets: skipFlush,
		ExistingTable: existingTable,
	}, runNFT, nil); err != nil {
		return apply.FirewallApplyOutcome{}, err
	}

	countersSince := ""
	if !existingTable {
		countersSince = time.Now().UTC().Format(time.RFC3339)
	} else if prev, err := apply.LoadState(statePath()); err == nil {
		countersSince = prev.Firewall.CountersSince
	}

	return apply.FirewallApplyOutcome{
		Active: true,
		AppliedCounts: map[string]int{
			"allow_v4": len(allowV4),
			"allow_v6": len(allowV6),
			"block_v4": len(blockV4),
			"block_v6": len(blockV6),
			"feed_v4":  len(feedV4),
			"feed_v6":  len(feedV6),
			"geo_v4":   len(geoV4),
			"geo_v6":   len(geoV6),
		},
		AppliedSetHashes: curHashes,
		GeoV4Active:      geoV4Active,
		GeoV6Active:      geoV6Active,
		GeoWarning:       strings.Join(geoWarnings, "; "),
		CountersSince:    countersSince,
	}, nil
}

func syncCronDomain(enabled bool, hour int) error {
	p := cronFilePath()
	origBytes, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read cron file %s: %w", p, err)
	}
	orig := string(origBytes)
	normalized := strings.ReplaceAll(orig, "\r\n", "\n")

	var lines []string
	for _, line := range strings.Split(normalized, "\n") {
		if strings.Contains(line, cronMarker) {
			continue
		}
		lines = append(lines, line)
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}

	if enabled {
		if hour < 0 {
			hour = 0
		} else if hour > 23 {
			hour = 23
		}
		lines = append(lines, fmt.Sprintf("15 %d * * * /usr/bin/guardlab-ctl sync >/dev/null 2>&1 %s", hour, cronMarker))
	}

	next := ""
	if len(lines) > 0 {
		next = strings.Join(lines, "\n") + "\n"
	}
	if next == orig {
		return nil
	}
	if err := feeds.WriteAtomic(p, []byte(next)); err != nil {
		return fmt.Errorf("write cron file %s: %w", p, err)
	}
	if out, err := exec.Command("/etc/init.d/cron", "reload").CombinedOutput(); err != nil {
		return fmt.Errorf("reload cron failed: %s", msgOrErr(string(out), err))
	}
	return nil
}

func cmdSync() {
	// Lock-free download phase: never hold guardlab.lock during network I/O.
	cfg, err := config.LoadFile(uciPath)
	if err != nil {
		printErrCode("CONFIG_READ_FAILED", "read GuardLab config failed: "+err.Error())
		os.Exit(1)
	}

	cacheDir := filepath.Join(dataDir, "feeds")
	prevRep := feeds.LoadPreviousSyncReport(cacheDir)
	prevMMDBSuccess := ""
	for _, s := range prevRep.Sources {
		if s.ID == "mmdb" {
			prevMMDBSuccess = s.LastSuccessAt
			break
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	rep := feeds.SyncAll(ctx, cacheDir, cfg.Feeds, cfg.CustomFeeds, cfg.GeoIPMode, cfg.GeoIPCountries, proxyAddr)
	mmdbPath := filepath.Join(dataDir, "Country.mmdb")
	dbErr := feeds.SyncGeoIPDB(ctx, mmdbPath, proxyAddr)

	_, openErr := geoip.Open(mmdbPath)
	db := feeds.SourceResult{
		ID:            "mmdb",
		Kind:          "mmdb",
		DisplayName:   "GeoLite2 Country MMDB",
		OK:            dbErr == nil && openErr == nil,
		LastAttemptAt: rep.Time,
	}
	if db.OK {
		db.Status = "ok"
		db.LastSuccessAt = rep.Time
	} else {
		db.Cached = openErr == nil
		if db.Cached {
			db.Status = "cached"
			db.LastSuccessAt = prevMMDBSuccess
		} else {
			db.Status = "unavailable"
		}
		db.Error = "MMDB update or validation failed"
		rep.OK = rep.OK && db.Cached
	}
	rep.Sources = append(rep.Sources, db)

	if err := feeds.SaveSyncReport(cacheDir, rep); err != nil {
		rep.OK = false
		rep.Sources = append(rep.Sources, feeds.SourceResult{
			ID:     "sync_report",
			Status: "unavailable",
			Error:  "cannot save sync report",
		})
	}

	firewallApplied := false
	firewallError := ""
	if cfg.Enabled {
		fwRep, fwErr := apply.Reconcile(apply.ReconcileOptions{
			Module:    apply.ModuleFirewall,
			StatePath: statePath(),
		}, buildReconcileDeps(false))
		if fwErr != nil {
			firewallError = fwErr.Error()
		} else if !fwRep.OK {
			for _, r := range fwRep.Results {
				if r.Module == apply.ModuleFirewall && !r.OK {
					firewallError = r.Error
					break
				}
			}
			if firewallError == "" {
				firewallError = "firewall reconcile failed"
			}
		} else {
			firewallApplied = true
		}
	}

	writeJSON(map[string]any{
		"ok":               rep.OK && (!cfg.Enabled || firewallError == ""),
		"time":             rep.Time,
		"sources":          rep.Sources,
		"feed_v4_total":    rep.FeedV4Total,
		"feed_v6_total":    rep.FeedV6Total,
		"geo_v4_total":     rep.GeoV4Total,
		"geo_v6_total":     rep.GeoV6Total,
		"firewall_applied": firewallApplied,
		"firewall_error":   firewallError,
	})
}

func cmdStop() {
	unlock := acquireNamedLock(runDir, firewallLockName)
	defer unlock()
	if err := runNFT(false, "table inet guardlab\ndelete table inet guardlab\n"); err != nil {
		printErrCode("FIREWALL_STOP_FAILED", "nft stop failed: "+err.Error())
		os.Exit(1)
	}
	st, err := apply.LoadState(statePath())
	if err != nil {
		st = apply.NewRuntimeState()
	}
	st.Firewall.Active = false
	st.Firewall.AppliedHash = ""
	st.Firewall.CountersSince = ""
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := apply.SaveState(statePath(), st); err != nil {
		printErrCode("STATE_WRITE_FAILED", "save state failed: "+err.Error())
		os.Exit(1)
	}
	var resp map[string]any
	_ = queryWatchIPC(watchSockPath(), map[string]any{"op": "reload"}, &resp)
	writeJSON(map[string]any{"ok": true, "stopped": true})
}

func cmdWatch() {
	cfg, err := config.LoadFile(uciPath)
	if err != nil {
		printErrCode("CONFIG_READ_FAILED", "read GuardLab config failed: "+err.Error())
		os.Exit(1)
	}

	loadWatchState := func() (bool, []netip.Addr, bool) {
		c, cErr := config.LoadFile(uciPath)
		fwActive := false
		if cErr == nil && c.Enabled {
			if st, sErr := apply.LoadState(statePath()); sErr == nil {
				fwActive = st.Firewall.Active
			}
		}
		wanIPs, verified := detectWanPublicIPs()
		return fwActive, wanIPs, verified
	}

	eng := watch.NewEngine(cfg, watch.Options{
		UCIPath:       uciPath,
		NginxSockPath: nginxSockPath(),
		WatchSockPath: watchSockPath(),
		LoadState:     loadWatchState,
		BanFunc: func(rawIP string, timeoutSec int) error {
			addr, err := parseCleanIP(rawIP)
			if err != nil {
				return err
			}
			if timeoutSec < 60 {
				timeoutSec = 60
			}
			if timeoutSec > 604800 {
				timeoutSec = 604800
			}
			unlock := acquireNamedLock(runDir, firewallLockName)
			defer unlock()
			setName := banSetForFamily("nginx", addr.Is6())
			elem := fmt.Sprintf("{ %s timeout %ds }", addr.String(), timeoutSec)
			out, err := exec.Command("nft", "add", "element", "inet", "guardlab", setName, elem).CombinedOutput()
			if err != nil {
				return fmt.Errorf("nft ban failed: %s", msgOrErr(string(out), err))
			}
			now := time.Now().Unix()
			_ = banmeta.Upsert(manualBansPath(), banmeta.Entry{
				IP:        addr.String(),
				Source:    "nginx",
				Reason:    "linkage",
				CreatedAt: now,
				ExpiresAt: now + int64(timeoutSec),
			}, now)
			return nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stopCh, reloadCh, cleanup := setupWatchSignals()
	defer cleanup()

	errCh := make(chan error, 1)
	go func() {
		errCh <- eng.Run(ctx)
	}()

	for {
		select {
		case <-stopCh:
			cancel()
			if err := <-errCh; err != nil {
				fmt.Fprintf(os.Stderr, "guardlab-ctl watch: %v\n", err)
				os.Exit(1)
			}
			return
		case <-reloadCh:
			newCfg, err := config.LoadFile(uciPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "guardlab-ctl watch: reload config failed: %v\n", err)
				continue
			}
			fwActive, wanIPs, verified := loadWatchState()
			eng.ReloadSnapshot(newCfg, wanIPs, verified, fwActive)
		case err := <-errCh:
			if err != nil {
				fmt.Fprintf(os.Stderr, "guardlab-ctl watch: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}
}

func cmdWatchReload() {
	var resp struct {
		OK    bool        `json:"ok"`
		Error string      `json:"error"`
		Stats watch.Stats `json:"stats"`
	}
	if !queryWatchIPC(watchSockPath(), map[string]any{"op": "reload"}, &resp) {
		writeJSON(map[string]any{
			"ok":       false,
			"notified": false,
			"error":    "WATCH_UNREACHABLE",
		})
		os.Exit(1)
	}
	if !resp.OK {
		writeJSON(map[string]any{
			"ok":       false,
			"notified": false,
			"error":    resp.Error,
		})
		os.Exit(1)
	}
	writeJSON(map[string]any{
		"ok":       true,
		"notified": true,
		"stats":    resp.Stats,
	})
}

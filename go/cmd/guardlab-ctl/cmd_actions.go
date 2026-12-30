package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"guardlab/internal/apply"
	"guardlab/internal/banmeta"
	"guardlab/internal/config"
	"guardlab/internal/entry"
	"guardlab/internal/feeds"
)

func readStdinJSON(dst any) error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxLuciPayloadBytes+1))
	if err != nil {
		return fmt.Errorf("read payload: %w", err)
	}
	if len(raw) > maxLuciPayloadBytes {
		return fmt.Errorf("payload exceeds %d bytes", maxLuciPayloadBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing data in JSON payload")
	}
	return nil
}

func writeEntryErr(err error) {
	var ee *entry.EntryError
	if errors.As(err, &ee) {
		printStructuredErr(ee.Code, ee.Field, ee.Message)
		return
	}
	printErrCode("ENTRY_ERROR", err.Error())
}

func cmdBan(args []string) {
	if len(args) < 1 {
		printErrCode("INVALID_ARGS", "usage: guardlab-ctl ban <ip> [timeout_sec]")
		os.Exit(2)
	}
	addr, err := parseCleanIP(args[0])
	if err != nil {
		printErrCode("INVALID_IP", err.Error())
		os.Exit(1)
	}
	timeoutSec := 3600
	if len(args) >= 2 {
		n, err := strconv.Atoi(strings.TrimSpace(args[1]))
		if err != nil {
			printErrCode("INVALID_TIMEOUT", "invalid timeout_sec: "+args[1])
			os.Exit(2)
		}
		if n < 60 {
			n = 60
		} else if n > 604800 {
			n = 604800
		}
		timeoutSec = n
	}

	unlock := acquireNamedLock(runDir, firewallLockName)
	defer unlock()

	var allowPrefixes []netip.Prefix
	if cfg, err := config.LoadFile(uciPath); err == nil {
		a4, a6 := parseUserList(cfg.Allowlist)
		allowPrefixes = append(a4, a6...)
	}
	wanIPs, _ := detectWanPublicIPs()
	if protected, reason := isProtectedAddr(addr, wanIPs, allowPrefixes); protected {
		printErrCode("PROTECTED_ADDRESS", fmt.Sprintf("address %s is protected (%s)", addr.String(), reason))
		os.Exit(1)
	}

	setName := banSetForFamily("nginx", addr.Is6())
	elem := fmt.Sprintf("{ %s timeout %ds }", addr.String(), timeoutSec)
	out, err := exec.Command("nft", "add", "element", "inet", "guardlab", setName, elem).CombinedOutput()
	if err != nil {
		printErrCode("NFT_BAN_FAILED", "ban failed: "+msgOrErr(string(out), err))
		os.Exit(1)
	}

	resp := map[string]any{
		"ok":      true,
		"ip":      addr.String(),
		"timeout": timeoutSec,
		"set":     setName,
	}
	now := time.Now().Unix()
	if metaErr := banmeta.Upsert(manualBansPath(), banmeta.Entry{
		IP:        addr.String(),
		Source:    "manual",
		Reason:    "manual",
		CreatedAt: now,
		ExpiresAt: now + int64(timeoutSec),
	}, now); metaErr != nil {
		resp["warning"] = "ban metadata write failed: " + metaErr.Error()
	}
	writeJSON(resp)
}

func unbanKernelAndMeta(normIP string) (warning string, err error) {
	targets, err := unbanTargets(normIP)
	if err != nil {
		return "", err
	}
	checkedTable := false
	for _, setName := range targets {
		cmd := exec.Command("nft", "delete", "element", "inet", "guardlab", setName, fmt.Sprintf("{ %s }", normIP))
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if delErr := cmd.Run(); delErr != nil {
			errText := strings.TrimSpace(stderr.String())
			if errText == "" {
				errText = strings.TrimSpace(stdout.String())
			}
			var exitErr *exec.ExitError
			if !errors.As(delErr, &exitErr) || !isNFTNotFoundError(errText) {
				return "", fmt.Errorf("unban failed (%s): %s", setName, msgOrErr(errText, delErr))
			}
			if !checkedTable {
				if !hasGuardlabTable() {
					return "", fmt.Errorf("unban failed: %s", msgOrErr(errText, delErr))
				}
				checkedTable = true
			}
		}
	}

	var warnings []string
	if metaErr := banmeta.Remove(manualBansPath(), normIP, time.Now().Unix()); metaErr != nil {
		warnings = append(warnings, "ban metadata remove failed: "+metaErr.Error())
	}

	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	_, sockErr := os.Stat(watchSockPath())
	sockExists := sockErr == nil
	watchExpected := false
	if cfg, cfgErr := config.LoadFile(uciPath); cfgErr == nil && cfg.Linkage.Mode != "off" {
		watchExpected = true
	}
	ipcOK := queryWatchIPC(watchSockPath(), map[string]any{"op": "unban", "ip": normIP}, &resp)
	if !ipcOK {
		if sockExists || watchExpected {
			warnings = append(warnings, "watch daemon IPC unreachable; in-memory ban state may be stale")
		}
	} else if !resp.OK {
		warnings = append(warnings, "watch unban failed: "+resp.Error)
	}
	return strings.Join(warnings, "; "), nil
}

func cmdUnban(args []string) {
	if len(args) < 1 {
		printErrCode("INVALID_ARGS", "usage: guardlab-ctl unban <ip>")
		os.Exit(2)
	}
	addr, err := parseCleanIP(args[0])
	if err != nil {
		printErrCode("INVALID_IP", err.Error())
		os.Exit(1)
	}
	normIP := addr.String()

	unlock := acquireNamedLock(runDir, firewallLockName)
	defer unlock()

	warn, err := unbanKernelAndMeta(normIP)
	if err != nil {
		printErrCode("UNBAN_FAILED", err.Error())
		os.Exit(1)
	}
	resp := map[string]any{
		"ok": true,
		"ip": normIP,
	}
	if warn != "" {
		resp["partial"] = true
		resp["warning"] = warn
	}
	writeJSON(resp)
}

func cmdBanPermanent(args []string) {
	if len(args) < 1 {
		printErrCode("INVALID_ARGS", "usage: guardlab-ctl ban-permanent <ip>")
		os.Exit(2)
	}
	addr, err := parseCleanIP(args[0])
	if err != nil {
		printErrCode("INVALID_IP", err.Error())
		os.Exit(1)
	}
	normIP := addr.String()

	cfg, err := config.LoadFile(uciPath)
	if err != nil {
		printErrCode("CONFIG_READ_FAILED", "read GuardLab config failed: "+err.Error())
		os.Exit(1)
	}

	a4, a6 := parseUserList(cfg.Allowlist)
	allowPrefixes := append(a4, a6...)
	wanIPs, _ := detectWanPublicIPs()
	if protected, reason := isProtectedAddr(addr, wanIPs, allowPrefixes); protected {
		if reason == "allowlist" {
			printErrCode("CONFLICT_ALLOWLIST", fmt.Sprintf("IP %s is already in permanent allowlist", normIP))
		} else {
			printErrCode("PROTECTED_ADDRESS", fmt.Sprintf("IP %s is protected (%s)", normIP, reason))
		}
		os.Exit(1)
	}

	// Refuse to modify UCI if there are uncommitted changes in guardlab.
	changesOut, err := exec.Command("uci", "changes", "guardlab").CombinedOutput()
	if err != nil {
		printErrCode("UCI_CHECK_FAILED", "uci changes check failed: "+msgOrErr(string(changesOut), err))
		os.Exit(1)
	}
	if strings.TrimSpace(string(changesOut)) != "" {
		printErrCode("UNCOMMITTED_UCI_CHANGES", "guardlab has uncommitted UCI changes; commit or revert them first")
		os.Exit(1)
	}

	alreadyListed := false
	for _, item := range cfg.Blocklist {
		if bAddr, bErr := parseCleanIP(item); bErr == nil && bAddr == addr {
			alreadyListed = true
			break
		}
	}
	if !alreadyListed {
		if out, err := exec.Command("uci", "add_list", "guardlab.main.blocklist="+normIP).CombinedOutput(); err != nil {
			printErrCode("UCI_WRITE_FAILED", "uci add_list failed: "+msgOrErr(string(out), err))
			os.Exit(1)
		}
		if out, err := exec.Command("uci", "commit", "guardlab").CombinedOutput(); err != nil {
			printErrCode("UCI_COMMIT_FAILED", "uci commit failed: "+msgOrErr(string(out), err))
			os.Exit(1)
		}
	}

	if !cfg.Enabled {
		writeJSON(map[string]any{
			"ok":                true,
			"ip":                normIP,
			"saved_not_applied": true,
			"warning":           "永久黑名单已保存，入站防护未启用，未应用规则。",
		})
		return
	}

	fwRep, fwErr := apply.Reconcile(apply.ReconcileOptions{
		Module:    apply.ModuleFirewall,
		StatePath: statePath(),
	}, buildReconcileDeps(false))
	if fwErr != nil || !fwRep.OK {
		printErrCode("APPLY_FAILED", "永久黑名单已保存，但规则应用失败，未解除临时封禁")
		os.Exit(1)
	}

	unlock := acquireNamedLock(runDir, firewallLockName)
	warn, unbanErr := unbanKernelAndMeta(normIP)
	unlock()

	resp := map[string]any{
		"ok": true,
		"ip": normIP,
	}
	if unbanErr != nil {
		resp["partial"] = true
		resp["warning"] = unbanErr.Error()
	} else if warn != "" {
		resp["partial"] = true
		resp["warning"] = warn
	}
	writeJSON(resp)
}

func cmdEntryGet() {
	snap, err := entry.LoadSnapshot(nginxUCIPath)
	if err != nil {
		writeEntryErr(err)
		os.Exit(1)
	}

	var pendingObj any
	if raw, err := os.ReadFile(entryPendingPath()); err == nil {
		var tx entry.PendingTx
		if json.Unmarshal(raw, &tx) == nil && tx.TxID != "" {
			rem := tx.DeadlineUnix - time.Now().Unix()
			if rem < 0 {
				rem = 0
			}
			pendingObj = map[string]any{
				"tx_id":         tx.TxID,
				"state":         tx.State,
				"created_at":    tx.CreatedAt,
				"deadline_unix": tx.DeadlineUnix,
				"remaining_sec": rem,
				"target_hash":   tx.TargetHash,
				"target":        queryLuciEntryMap(tx.Target),
				"last_error":    tx.LastError,
			}
		}
	}

	e := snap.Entry
	writeJSON(map[string]any{
		"ok":             true,
		"version":        snap.Version,
		"listen_ip":      e.ListenIP,
		"ipv6":           e.IPv6,
		"http_enabled":   e.HTTPEnabled,
		"http_port":      e.HTTPPort,
		"https_enabled":  e.HTTPSEnabled,
		"https_port":     e.HTTPSPort,
		"cert_path":      e.CertPath,
		"key_path":       e.KeyPath,
		"redirect_https": e.RedirectHTTPS,
		"lan_only":       e.LanOnly,
		"pending":        pendingObj,
	})
}

func cmdEntryApply() {
	var payload struct {
		BaseVersion   string `json:"base_version"`
		ListenIP      string `json:"listen_ip"`
		IPv6          bool   `json:"ipv6"`
		HTTPEnabled   bool   `json:"http_enabled"`
		HTTPPort      int    `json:"http_port"`
		HTTPSEnabled  bool   `json:"https_enabled"`
		HTTPSPort     int    `json:"https_port"`
		CertPath      string `json:"cert_path"`
		KeyPath       string `json:"key_path"`
		RedirectHTTPS bool   `json:"redirect_https"`
		LanOnly       bool   `json:"lan_only"`
	}
	if err := readStdinJSON(&payload); err != nil {
		printErrCode("INVALID_PAYLOAD", err.Error())
		os.Exit(1)
	}

	req := entry.ApplyRequest{
		BaseVersion: strings.TrimSpace(payload.BaseVersion),
		Target: config.LuciEntryConfig{
			ListenIP:      strings.TrimSpace(payload.ListenIP),
			IPv6:          payload.IPv6,
			HTTPEnabled:   payload.HTTPEnabled,
			HTTPPort:      payload.HTTPPort,
			HTTPSEnabled:  payload.HTTPSEnabled,
			HTTPSPort:     payload.HTTPSPort,
			CertPath:      strings.TrimSpace(payload.CertPath),
			KeyPath:       strings.TrimSpace(payload.KeyPath),
			RedirectHTTPS: payload.RedirectHTTPS,
			LanOnly:       payload.LanOnly,
		},
	}

	res, err := entry.Apply(req, buildEntryDeps())
	if err != nil {
		writeEntryErr(err)
		os.Exit(1)
	}

	rem := res.DeadlineUnix - time.Now().Unix()
	if rem < 0 {
		rem = 0
	}
	writeJSON(map[string]any{
		"ok":            true,
		"tx_id":         res.TxID,
		"state":         res.State,
		"deadline_unix": res.DeadlineUnix,
		"remaining_sec": rem,
		"target_hash":   res.TargetHash,
	})
}

func cmdEntryProof() {
	var ctx entry.ProofContext
	if err := readStdinJSON(&ctx); err != nil {
		printErrCode("INVALID_PAYLOAD", err.Error())
		os.Exit(1)
	}
	res, err := entry.MintProof(ctx, buildEntryDeps())
	if err != nil {
		writeEntryErr(err)
		os.Exit(1)
	}
	writeJSON(res)
}

func cmdEntryConfirm() {
	var payload struct {
		TxID      string `json:"tx_id"`
		Proof     string `json:"proof"`
		SessionID string `json:"session_id"`
	}
	if err := readStdinJSON(&payload); err != nil {
		printErrCode("INVALID_PAYLOAD", err.Error())
		os.Exit(1)
	}

	var (
		out entry.TxOutcome
		err error
	)
	if strings.TrimSpace(payload.SessionID) != "" {
		out, err = entry.Confirm(payload.TxID, payload.Proof, payload.SessionID, buildEntryDeps())
	} else {
		out, err = entry.ConfirmWithProof(payload.TxID, payload.Proof, buildEntryDeps())
	}
	if err != nil {
		writeEntryErr(err)
		os.Exit(1)
	}
	writeJSON(map[string]any{
		"ok":          true,
		"tx_id":       out.TxID,
		"state":       out.State,
		"reason":      out.Reason,
		"finished_at": out.FinishedAt,
	})
}

func cmdEntryRollback() {
	var payload struct {
		TxID string `json:"tx_id"`
	}
	if err := readStdinJSON(&payload); err != nil {
		printErrCode("INVALID_PAYLOAD", err.Error())
		os.Exit(1)
	}

	out, err := entry.Rollback(payload.TxID, "cancelled", buildEntryDeps())
	if err != nil {
		if out.State == entry.StateRollbackFailed {
			writeJSON(map[string]any{
				"ok":          false,
				"tx_id":       out.TxID,
				"state":       out.State,
				"reason":      out.Reason,
				"finished_at": out.FinishedAt,
				"error":       out.ErrorCode,
				"message":     out.Message,
			})
			os.Exit(1)
		}
		writeEntryErr(err)
		os.Exit(1)
	}
	ok := out.State != entry.StateRollbackFailed
	writeJSON(map[string]any{
		"ok":          ok,
		"tx_id":       out.TxID,
		"state":       out.State,
		"reason":      out.Reason,
		"finished_at": out.FinishedAt,
	})
	if !ok {
		os.Exit(1)
	}
}

func cmdEntryWatchdog(args []string) {
	var txID, readyPath string
	var deadlineUnix int64
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--tx":
			if i+1 >= len(args) {
				os.Exit(2)
			}
			i++
			txID = strings.TrimSpace(args[i])
		case strings.HasPrefix(arg, "--tx="):
			txID = strings.TrimSpace(strings.TrimPrefix(arg, "--tx="))
		case arg == "--deadline":
			if i+1 >= len(args) {
				os.Exit(2)
			}
			i++
			n, err := strconv.ParseInt(strings.TrimSpace(args[i]), 10, 64)
			if err != nil {
				os.Exit(2)
			}
			deadlineUnix = n
		case strings.HasPrefix(arg, "--deadline="):
			n, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(arg, "--deadline=")), 10, 64)
			if err != nil {
				os.Exit(2)
			}
			deadlineUnix = n
		case arg == "--ready-file":
			if i+1 >= len(args) {
				os.Exit(2)
			}
			i++
			readyPath = strings.TrimSpace(args[i])
		case strings.HasPrefix(arg, "--ready-file="):
			readyPath = strings.TrimSpace(strings.TrimPrefix(arg, "--ready-file="))
		default:
			os.Exit(2)
		}
	}
	if txID == "" || deadlineUnix <= 0 || readyPath == "" {
		os.Exit(2)
	}

	if err := feeds.WriteAtomic(readyPath, []byte(txID+"\n")); err != nil {
		fmt.Fprintf(os.Stderr, "guardlab-ctl entry-watchdog: write ready file: %v\n", err)
		os.Exit(1)
	}

	if wait := time.Until(time.Unix(deadlineUnix, 0)); wait > 0 {
		time.Sleep(wait)
	}

	if _, err := entry.Rollback(txID, "timeout", buildEntryDeps()); err != nil {
		fmt.Fprintf(os.Stderr, "guardlab-ctl entry-watchdog: rollback %s: %v\n", txID, err)
		os.Exit(1)
	}
}

func cmdEntryRecover() {
	out, err := entry.RecoverOnBoot(buildEntryDeps())
	if err != nil {
		if out.State == entry.StateRollbackFailed {
			writeJSON(map[string]any{
				"ok":          false,
				"tx_id":       out.TxID,
				"state":       out.State,
				"reason":      out.Reason,
				"finished_at": out.FinishedAt,
				"error":       out.ErrorCode,
				"message":     out.Message,
			})
			os.Exit(1)
		}
		writeEntryErr(err)
		os.Exit(1)
	}
	writeJSON(map[string]any{
		"ok":          true,
		"tx_id":       out.TxID,
		"state":       out.State,
		"reason":      out.Reason,
		"finished_at": out.FinishedAt,
	})
}

package entry

import (
	"bufio"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"guardlab/internal/config"
)

// ProofContext carries the device-side Nginx uwsgi context used to mint a confirmation proof.
type ProofContext struct {
	TxID            string `json:"tx_id"`
	SessionID       string `json:"session_id"`
	GuardlabEntryTx string `json:"guardlab_entry_tx"`
	Scheme          string `json:"scheme"`
	HTTPS           string `json:"https"`
	ServerPort      int    `json:"server_port"`
	ServerAddr      string `json:"server_addr"`
	RemoteAddr      string `json:"remote_addr"`
}

// ProofResult is returned after successfully minting a one-time confirmation proof.
type ProofResult struct {
	OK    bool   `json:"ok"`
	TxID  string `json:"tx_id"`
	Proof string `json:"proof"`
}

// Listener represents a TCP LISTEN socket parsed from /proc/net/tcp or /proc/net/tcp6.
type Listener struct {
	Addr netip.Addr `json:"addr"`
	Port int        `json:"port"`
	IsV6 bool       `json:"is_v6"`
}

// MintProof validates the device-side Nginx uwsgi proof context and persists a one-time ProofRecord.
func MintProof(ctx ProofContext, deps Deps) (ProofResult, error) {
	deps = withDefaults(deps)
	unlock, err := acquireLock(deps)
	if err != nil {
		return ProofResult{}, err
	}
	defer unlock()

	pending, exists, err := readPending(deps.PendingPath)
	if err != nil {
		return ProofResult{}, err
	}
	if !exists {
		return ProofResult{}, &EntryError{
			Code:    "NO_PENDING_TX",
			Message: "no pending entry transaction",
		}
	}
	if pending.State != StatePending {
		return ProofResult{}, &EntryError{
			Code:    "TX_NOT_PENDING",
			Message: fmt.Sprintf("transaction %s is in state %q", pending.TxID, pending.State),
		}
	}

	now := deps.Now().UTC()
	if now.Unix() > pending.DeadlineUnix {
		return ProofResult{}, &EntryError{
			Code:    "TX_EXPIRED",
			Message: fmt.Sprintf("transaction %s exceeded confirmation deadline", pending.TxID),
		}
	}

	if ctx.TxID == "" || !constantTimeEqual(ctx.TxID, pending.TxID) {
		return ProofResult{}, &EntryError{
			Code:    "TX_MISMATCH",
			Field:   "tx_id",
			Message: "tx_id does not match pending transaction",
		}
	}
	if ctx.GuardlabEntryTx == "" || !constantTimeEqual(ctx.GuardlabEntryTx, pending.TxID) {
		return ProofResult{}, &EntryError{
			Code:    "UNTRUSTED_PROOF_CONTEXT",
			Field:   "guardlab_entry_tx",
			Message: "missing or mismatched GUARDLAB_ENTRY_TX proof header",
		}
	}
	if strings.TrimSpace(ctx.SessionID) == "" {
		return ProofResult{}, &EntryError{
			Code:    "MISSING_SESSION",
			Field:   "session_id",
			Message: "session_id is required",
		}
	}

	isHTTPS, err := resolveHTTPSContext(ctx.Scheme, ctx.HTTPS)
	if err != nil {
		return ProofResult{}, err
	}
	if !matchesActiveManagementListener(pending.Target, isHTTPS, ctx.ServerPort) {
		return ProofResult{}, &EntryError{
			Code:    "LISTENER_MISMATCH",
			Field:   "server_port",
			Message: fmt.Sprintf("request (https=%v, port=%d) does not match active management listener", isHTTPS, ctx.ServerPort),
		}
	}

	if pending.Target.ListenIP != "" {
		wantAddr, err := netip.ParseAddr(pending.Target.ListenIP)
		if err != nil {
			return ProofResult{}, &EntryError{
				Code:    "INVALID_CONFIG",
				Field:   "listen_ip",
				Message: fmt.Sprintf("invalid target listen_ip: %q", pending.Target.ListenIP),
			}
		}
		gotAddr, err := netip.ParseAddr(strings.TrimSpace(ctx.ServerAddr))
		if err != nil || gotAddr.Zone() != "" || gotAddr.Unmap() != wantAddr.Unmap() {
			return ProofResult{}, &EntryError{
				Code:    "SERVER_ADDR_MISMATCH",
				Field:   "server_addr",
				Message: fmt.Sprintf("server_addr %q does not match target listen_ip %q", ctx.ServerAddr, pending.Target.ListenIP),
			}
		}
	}

	if pending.Target.LanOnly {
		remoteAddr, err := netip.ParseAddr(strings.TrimSpace(ctx.RemoteAddr))
		if err != nil || !isLANAddr(remoteAddr) {
			return ProofResult{}, &EntryError{
				Code:    "LAN_ONLY_VIOLATION",
				Field:   "remote_addr",
				Message: fmt.Sprintf("remote_addr %q is not permitted under lan_only", ctx.RemoteAddr),
			}
		}
	}

	proof, err := randomHex(32)
	if err != nil {
		return ProofResult{}, &EntryError{
			Code:    "RAND_FAILED",
			Message: fmt.Sprintf("generate proof: %v", err),
		}
	}

	rec := ProofRecord{
		TxID:       pending.TxID,
		Proof:      proof,
		SessionID:  ctx.SessionID,
		TargetHash: pending.TargetHash,
		ExpiresAt:  pending.DeadlineUnix,
	}
	recBytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return ProofResult{}, fmt.Errorf("marshal proof record: %w", err)
	}
	if err := atomicWriteFsync(deps.ProofPath, append(recBytes, '\n'), 0o600); err != nil {
		return ProofResult{}, &EntryError{
			Code:    "PROOF_WRITE_FAILED",
			Field:   "proof_path",
			Message: err.Error(),
		}
	}

	return ProofResult{
		OK:    true,
		TxID:  pending.TxID,
		Proof: proof,
	}, nil
}

// Confirm validates a one-time proof bound to sessionID, commits State="confirmed" before cleanup,
// removes temporary proof files, and persists the terminal outcome idempotently.
func Confirm(txID, proof, sessionID string, deps Deps) (TxOutcome, error) {
	deps = withDefaults(deps)
	unlock, err := acquireLock(deps)
	if err != nil {
		return TxOutcome{}, err
	}
	defer unlock()
	return confirmLocked(txID, proof, sessionID, true, deps)
}

// ConfirmWithProof validates a one-time proof minted from an authenticated LuCI session
// without requiring the caller to re-supply sessionID, commits State="confirmed" before cleanup,
// removes temporary proof files, and persists the terminal outcome idempotently.
func ConfirmWithProof(txID, proof string, deps Deps) (TxOutcome, error) {
	deps = withDefaults(deps)
	unlock, err := acquireLock(deps)
	if err != nil {
		return TxOutcome{}, err
	}
	defer unlock()
	return confirmLocked(txID, proof, "", false, deps)
}

func confirmLocked(txID, proof, sessionID string, requireSessionMatch bool, deps Deps) (TxOutcome, error) {
	if res, ok := readTerminalOutcome(deps.ResultPath, txID); ok {
		return res, nil
	}

	pending, exists, err := readPending(deps.PendingPath)
	if err != nil {
		return TxOutcome{}, err
	}
	if !exists {
		return TxOutcome{}, &EntryError{
			Code:    "NO_PENDING_TX",
			Message: "no pending entry transaction",
		}
	}
	if txID == "" || !constantTimeEqual(txID, pending.TxID) {
		return TxOutcome{}, &EntryError{
			Code:    "TX_MISMATCH",
			Field:   "tx_id",
			Message: "tx_id does not match pending transaction",
		}
	}
	if pending.State != StatePending {
		return TxOutcome{}, &EntryError{
			Code:    "TX_NOT_PENDING",
			Message: fmt.Sprintf("transaction %s is in state %q", pending.TxID, pending.State),
		}
	}

	now := deps.Now().UTC()
	if now.Unix() > pending.DeadlineUnix {
		return TxOutcome{}, &EntryError{
			Code:    "TX_EXPIRED",
			Message: fmt.Sprintf("transaction %s exceeded confirmation deadline", pending.TxID),
		}
	}

	rec, err := readProof(deps.ProofPath)
	if err != nil {
		return TxOutcome{}, err
	}
	if !constantTimeEqual(rec.TxID, txID) ||
		!isHex64(rec.Proof) || !isHex64(proof) || !constantTimeEqual(rec.Proof, proof) ||
		strings.TrimSpace(rec.SessionID) == "" ||
		(requireSessionMatch && (sessionID == "" || !constantTimeEqual(rec.SessionID, sessionID))) ||
		!constantTimeEqual(rec.TargetHash, pending.TargetHash) ||
		now.Unix() > rec.ExpiresAt {
		return TxOutcome{}, &EntryError{
			Code:    "INVALID_PROOF",
			Field:   "proof",
			Message: "proof is invalid, expired, or bound to a different session/target",
		}
	}

	// Commit confirmed state durably before performing cleanup so crashes can never roll it back.
	pending.State = StateConfirmed
	pending.LastError = ""
	if err := writePending(deps.PendingPath, pending); err != nil {
		return TxOutcome{}, &EntryError{
			Code:    "STATE_WRITE_FAILED",
			Field:   "pending_path",
			Message: err.Error(),
		}
	}

	cleanupConfirmedBestEffort(&pending, deps)

	outcome := TxOutcome{
		TxID:       pending.TxID,
		State:      StateConfirmed,
		Reason:     "confirmed",
		FinishedAt: now.Format(time.RFC3339),
	}
	if err := writeOutcome(deps.ResultPath, outcome); err != nil {
		return TxOutcome{}, &EntryError{
			Code:    "RESULT_WRITE_FAILED",
			Field:   "result_path",
			Message: err.Error(),
		}
	}
	_ = os.Remove(deps.PendingPath)
	return outcome, nil
}

// Rollback reverts a pending or rollback_failed transaction while preserving concurrent unmanaged Nginx sections.
// Confirmed transactions are never rolled back.
func Rollback(txID, reason string, deps Deps) (TxOutcome, error) {
	deps = withDefaults(deps)
	unlock, err := acquireLock(deps)
	if err != nil {
		return TxOutcome{}, err
	}
	defer unlock()

	if txID != "" {
		if res, ok := readTerminalOutcome(deps.ResultPath, txID); ok {
			return res, nil
		}
	}

	pending, exists, err := readPending(deps.PendingPath)
	if err != nil {
		return TxOutcome{}, err
	}
	if !exists {
		return TxOutcome{}, nil
	}
	if txID != "" && !constantTimeEqual(txID, pending.TxID) {
		return TxOutcome{}, &EntryError{
			Code:    "TX_MISMATCH",
			Field:   "tx_id",
			Message: "tx_id does not match pending transaction",
		}
	}
	if res, ok := readTerminalOutcome(deps.ResultPath, pending.TxID); ok {
		if res.State == StateConfirmed {
			cleanupConfirmedBestEffort(&pending, deps)
		}
		_ = os.Remove(deps.PendingPath)
		return res, nil
	}
	if reason == "" {
		reason = "rollback"
	}
	return finishOrRollbackLocked(&pending, reason, deps)
}

// RecoverOnBoot finishes cleanup for a confirmed-but-uncleaned transaction or rolls back pending/failed ones.
func RecoverOnBoot(deps Deps) (TxOutcome, error) {
	deps = withDefaults(deps)
	unlock, err := acquireLock(deps)
	if err != nil {
		return TxOutcome{}, err
	}
	defer unlock()

	pending, exists, err := readPending(deps.PendingPath)
	if err != nil {
		return TxOutcome{}, err
	}
	if !exists {
		return TxOutcome{}, nil
	}
	if res, ok := readTerminalOutcome(deps.ResultPath, pending.TxID); ok {
		if res.State == StateConfirmed {
			cleanupConfirmedBestEffort(&pending, deps)
		}
		_ = os.Remove(deps.PendingPath)
		return res, nil
	}
	return finishOrRollbackLocked(&pending, "boot_recovery", deps)
}

func finishOrRollbackLocked(pending *PendingTx, reason string, deps Deps) (TxOutcome, error) {
	switch pending.State {
	case StateConfirmed:
		cleanupConfirmedBestEffort(pending, deps)
		outcome := TxOutcome{
			TxID:       pending.TxID,
			State:      StateConfirmed,
			Reason:     "confirmed",
			FinishedAt: deps.Now().UTC().Format(time.RFC3339),
		}
		if err := writeOutcome(deps.ResultPath, outcome); err != nil {
			return TxOutcome{}, &EntryError{
				Code:    "RESULT_WRITE_FAILED",
				Field:   "result_path",
				Message: err.Error(),
			}
		}
		_ = os.Remove(deps.PendingPath)
		return outcome, nil
	case StatePending, StateRollbackFailed:
		return rollbackLocked(pending, reason, deps)
	default:
		return TxOutcome{}, &EntryError{
			Code:    "STATE_CORRUPT",
			Field:   "pending_path",
			Message: fmt.Sprintf("unexpected pending tx state: %q", pending.State),
		}
	}
}

func rollbackLocked(pending *PendingTx, reason string, deps Deps) (TxOutcome, error) {
	nginxPath := deps.NginxUCIPath
	if nginxPath == DefaultNginxUCIPath && pending.NginxUCIPath != "" {
		nginxPath = pending.NginxUCIPath
	}

	fail := func(stepErr error) (TxOutcome, error) {
		msg := stepErr.Error()
		pending.State = StateRollbackFailed
		pending.LastError = msg
		_ = writePending(deps.PendingPath, *pending)
		outcome := TxOutcome{
			TxID:       pending.TxID,
			State:      StateRollbackFailed,
			Reason:     reason,
			FinishedAt: deps.Now().UTC().Format(time.RFC3339),
			ErrorCode:  "ROLLBACK_FAILED",
			Message:    msg,
		}
		_ = writeOutcome(deps.ResultPath, outcome)
		return outcome, &EntryError{
			Code:    "ROLLBACK_FAILED",
			Message: msg,
		}
	}

	curBytes, err := os.ReadFile(nginxPath)
	if err != nil {
		return fail(fmt.Errorf("read current nginx UCI: %w", err))
	}
	st, err := os.Stat(nginxPath)
	if err != nil {
		return fail(fmt.Errorf("stat current nginx UCI: %w", err))
	}

	restored, err := RenderManagedNginxUCI(pending.Previous, string(curBytes))
	if err != nil {
		return fail(fmt.Errorf("render previous nginx UCI: %w", err))
	}

	if err := removeTempFiles(pending, deps); err != nil {
		return fail(fmt.Errorf("remove temporary confirmation files: %w", err))
	}
	if err := atomicWriteFsync(nginxPath, []byte(restored), st.Mode().Perm()); err != nil {
		return fail(fmt.Errorf("write restored nginx UCI: %w", err))
	}
	if deps.RunInitLan != nil {
		if err := deps.RunInitLan(); err != nil {
			return fail(fmt.Errorf("init_lan: %w", err))
		}
	}
	if deps.RunTest != nil {
		if err := deps.RunTest(); err != nil {
			return fail(fmt.Errorf("nginx test: %w", err))
		}
	}
	if deps.RunReload != nil {
		if err := deps.RunReload(); err != nil {
			return fail(fmt.Errorf("nginx reload: %w", err))
		}
	}
	if deps.VerifyListeners != nil {
		if err := deps.VerifyListeners(pending.Previous); err != nil {
			return fail(fmt.Errorf("verify listeners: %w", err))
		}
	}

	outcome := TxOutcome{
		TxID:       pending.TxID,
		State:      StateRolledBack,
		Reason:     reason,
		FinishedAt: deps.Now().UTC().Format(time.RFC3339),
	}
	if err := writeOutcome(deps.ResultPath, outcome); err != nil {
		return fail(fmt.Errorf("write rollback outcome: %w", err))
	}
	_ = os.Remove(deps.PendingPath)
	return outcome, nil
}

func cleanupConfirmedBestEffort(pending *PendingTx, deps Deps) {
	_ = os.Remove(deps.ProofPath)
	_ = os.Remove(deps.LocationsPath)
	if pending.LocationsPath != "" && pending.LocationsPath != deps.LocationsPath {
		_ = os.Remove(pending.LocationsPath)
	}
	if deps.RunTest != nil {
		if err := deps.RunTest(); err == nil && deps.RunReload != nil {
			_ = deps.RunReload()
		}
	}
}

func removeTempFiles(pending *PendingTx, deps Deps) error {
	paths := []string{deps.ProofPath, deps.LocationsPath}
	if pending.LocationsPath != "" && pending.LocationsPath != deps.LocationsPath {
		paths = append(paths, pending.LocationsPath)
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func resolveHTTPSContext(scheme, httpsFlag string) (bool, error) {
	scheme = strings.TrimSpace(strings.ToLower(scheme))
	httpsFlag = strings.TrimSpace(strings.ToLower(httpsFlag))

	if scheme == "" && httpsFlag == "" {
		return false, &EntryError{
			Code:    "UNTRUSTED_PROOF_CONTEXT",
			Field:   "scheme",
			Message: "missing scheme and HTTPS indicators",
		}
	}
	var schemeHTTPS bool
	hasScheme := false
	if scheme != "" {
		switch scheme {
		case "https":
			schemeHTTPS = true
			hasScheme = true
		case "http":
			schemeHTTPS = false
			hasScheme = true
		default:
			return false, &EntryError{
				Code:    "UNTRUSTED_PROOF_CONTEXT",
				Field:   "scheme",
				Message: fmt.Sprintf("unsupported scheme: %q", scheme),
			}
		}
	}

	var flagHTTPS bool
	hasFlag := false
	if httpsFlag != "" {
		switch httpsFlag {
		case "on", "1", "true":
			flagHTTPS = true
			hasFlag = true
		case "off", "0", "false":
			flagHTTPS = false
			hasFlag = true
		default:
			return false, &EntryError{
				Code:    "UNTRUSTED_PROOF_CONTEXT",
				Field:   "https",
				Message: fmt.Sprintf("unsupported HTTPS indicator: %q", httpsFlag),
			}
		}
	}

	if hasScheme && hasFlag && schemeHTTPS != flagHTTPS {
		return false, &EntryError{
			Code:    "UNTRUSTED_PROOF_CONTEXT",
			Field:   "https",
			Message: "conflicting scheme and HTTPS indicators",
		}
	}
	if hasScheme {
		return schemeHTTPS, nil
	}
	return flagHTTPS, nil
}

func matchesActiveManagementListener(target config.LuciEntryConfig, isHTTPS bool, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if target.RedirectHTTPS {
		return isHTTPS && target.HTTPSEnabled && port == target.HTTPSPort
	}
	if isHTTPS {
		return target.HTTPSEnabled && port == target.HTTPSPort
	}
	return target.HTTPEnabled && port == target.HTTPPort
}

func isLANAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.WithZone("").Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isTerminalState(state string) bool {
	return state == StateConfirmed || state == StateRolledBack
}

func readTerminalOutcome(resultPath, txID string) (TxOutcome, bool) {
	if txID == "" {
		return TxOutcome{}, false
	}
	data, err := os.ReadFile(resultPath)
	if err != nil {
		return TxOutcome{}, false
	}
	var out TxOutcome
	if err := json.Unmarshal(data, &out); err != nil {
		return TxOutcome{}, false
	}
	if out.TxID == txID && isTerminalState(out.State) {
		return out, true
	}
	return TxOutcome{}, false
}

func readProof(proofPath string) (ProofRecord, error) {
	data, err := os.ReadFile(proofPath)
	if err != nil {
		return ProofRecord{}, &EntryError{
			Code:    "INVALID_PROOF",
			Field:   "proof_path",
			Message: "proof record not found or unreadable",
		}
	}
	var rec ProofRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return ProofRecord{}, &EntryError{
			Code:    "INVALID_PROOF",
			Field:   "proof_path",
			Message: "proof record is corrupt",
		}
	}
	return rec, nil
}

func writePending(pendingPath string, pending PendingTx) error {
	b, err := json.MarshalIndent(pending, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFsync(pendingPath, append(b, '\n'), 0o600)
}

func writeOutcome(resultPath string, outcome TxOutcome) error {
	b, err := json.MarshalIndent(outcome, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFsync(resultPath, append(b, '\n'), 0o600)
}

// ParseProcNetTCP parses Linux /proc/net/tcp or /proc/net/tcp6 and returns TCP LISTEN (0A) sockets.
// Addresses are decoded from little-endian 32-bit host-order hex words.
func ParseProcNetTCP(r io.Reader, isV6 bool) []Listener {
	var out []Listener
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		// Skip header line or any non-LISTEN socket state.
		if !strings.EqualFold(fields[3], "0A") {
			continue
		}
		addrHex, portHex, ok := strings.Cut(fields[1], ":")
		if !ok {
			continue
		}
		portU64, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil || portU64 < 1 {
			continue
		}
		addr, ok := parseProcHexAddr(addrHex, isV6)
		if !ok {
			continue
		}
		out = append(out, Listener{
			Addr: addr,
			Port: int(portU64),
			IsV6: isV6,
		})
	}
	return out
}

func parseProcHexAddr(hexStr string, isV6 bool) (netip.Addr, bool) {
	if isV6 {
		if len(hexStr) != 32 {
			return netip.Addr{}, false
		}
		raw, err := hex.DecodeString(hexStr)
		if err != nil || len(raw) != 16 {
			return netip.Addr{}, false
		}
		var b [16]byte
		for word := 0; word < 4; word++ {
			off := word * 4
			b[off+0] = raw[off+3]
			b[off+1] = raw[off+2]
			b[off+2] = raw[off+1]
			b[off+3] = raw[off+0]
		}
		return netip.AddrFrom16(b), true
	}

	if len(hexStr) != 8 {
		return netip.Addr{}, false
	}
	raw, err := hex.DecodeString(hexStr)
	if err != nil || len(raw) != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]}), true
}

// VerifyProcListeners checks that all active listeners required by entry are present
// in the given /proc/net/tcp and /proc/net/tcp6 files in LISTEN (0A) state.
func VerifyProcListeners(entry config.LuciEntryConfig, tcp4Path, tcp6Path string) error {
	if tcp4Path == "" {
		tcp4Path = "/proc/net/tcp"
	}
	if tcp6Path == "" {
		tcp6Path = "/proc/net/tcp6"
	}

	var wantAddr netip.Addr
	hasSpecific := false
	needV6 := entry.ListenIP == "" && entry.IPv6
	if entry.ListenIP != "" {
		addr, err := netip.ParseAddr(entry.ListenIP)
		if err != nil || addr.Zone() != "" {
			return &EntryError{
				Code:    "LISTENER_VERIFY_FAILED",
				Field:   "listen_ip",
				Message: fmt.Sprintf("invalid listen_ip: %q", entry.ListenIP),
			}
		}
		wantAddr = addr.Unmap()
		hasSpecific = true
		if wantAddr.Is6() {
			needV6 = true
		}
	}

	var listeners []Listener
	if f4, err := os.Open(tcp4Path); err != nil {
		if !hasSpecific || wantAddr.Is4() {
			return &EntryError{
				Code:    "LISTENER_VERIFY_FAILED",
				Field:   "tcp4_path",
				Message: fmt.Sprintf("read %s: %v", tcp4Path, err),
			}
		}
	} else {
		listeners = append(listeners, ParseProcNetTCP(f4, false)...)
		_ = f4.Close()
	}

	if f6, err := os.Open(tcp6Path); err != nil {
		if needV6 {
			return &EntryError{
				Code:    "LISTENER_VERIFY_FAILED",
				Field:   "tcp6_path",
				Message: fmt.Sprintf("read %s: %v", tcp6Path, err),
			}
		}
	} else {
		listeners = append(listeners, ParseProcNetTCP(f6, true)...)
		_ = f6.Close()
	}

	hasListener := func(addr netip.Addr, port int, isV6 bool) bool {
		want := addr.Unmap()
		for _, l := range listeners {
			if l.Port == port && l.IsV6 == isV6 && l.Addr.Unmap() == want {
				return true
			}
		}
		return false
	}

	var ports []int
	if entry.HTTPEnabled {
		ports = append(ports, entry.HTTPPort)
	}
	if entry.HTTPSEnabled {
		ports = append(ports, entry.HTTPSPort)
	}

	for _, p := range ports {
		if hasSpecific {
			if !hasListener(wantAddr, p, wantAddr.Is6()) {
				return &EntryError{
					Code:    "LISTENER_VERIFY_FAILED",
					Field:   "listen",
					Message: fmt.Sprintf("expected listener %s:%d not found in LISTEN state", wantAddr.String(), p),
				}
			}
			continue
		}
		if !hasListener(netip.IPv4Unspecified(), p, false) {
			return &EntryError{
				Code:    "LISTENER_VERIFY_FAILED",
				Field:   "listen",
				Message: fmt.Sprintf("expected IPv4 wildcard listener on port %d not found", p),
			}
		}
		if entry.IPv6 && !hasListener(netip.IPv6Unspecified(), p, true) {
			return &EntryError{
				Code:    "LISTENER_VERIFY_FAILED",
				Field:   "listen",
				Message: fmt.Sprintf("expected IPv6 wildcard listener on port %d not found", p),
			}
		}
	}
	return nil
}

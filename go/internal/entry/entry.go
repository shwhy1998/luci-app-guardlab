package entry

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"guardlab/internal/certs"
	"guardlab/internal/config"
)

const (
	StatePending        = "pending"
	StateConfirmed      = "confirmed"
	StateRolledBack     = "rolled_back"
	StateRollbackFailed = "rollback_failed"

	DefaultNginxUCIPath  = "/etc/config/nginx"
	DefaultPendingPath   = "/etc/guardlab/entry_pending.json"
	DefaultResultPath    = "/var/run/guardlab/entry_tx_result.json"
	DefaultProofPath     = "/var/run/guardlab/entry_proof.json"
	DefaultLocationsPath = "/etc/nginx/conf.d/guardlab-entry.locations"
	DefaultTimeoutSec    = 90
)

var safePathRe = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+$`)

// EntryError is a structured error returned by entry snapshot, apply, confirmation, and recovery routines.
type EntryError struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

func (e *EntryError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Field, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Snapshot captures the parsed LuCI entry configuration and raw state of /etc/config/nginx.
type Snapshot struct {
	Entry    config.LuciEntryConfig `json:"entry"`
	FilePerm os.FileMode            `json:"file_perm"`
	Raw      string                 `json:"raw"`
	Version  string                 `json:"version"`
}

// PendingTx records an in-flight or recovery-pending LuCI entry transaction on disk.
type PendingTx struct {
	TxID          string                 `json:"tx_id"`
	State         string                 `json:"state"`
	CreatedAt     string                 `json:"created_at"`
	DeadlineUnix  int64                  `json:"deadline_unix"`
	Previous      config.LuciEntryConfig `json:"previous"`
	Target        config.LuciEntryConfig `json:"target"`
	TargetHash    string                 `json:"target_hash"`
	LocationsPath string                 `json:"locations_path"`
	NginxUCIPath  string                 `json:"nginx_uci_path"`
	LastError     string                 `json:"last_error,omitempty"`
}

// TxOutcome records the terminal or rollback-failed outcome of a transaction.
type TxOutcome struct {
	TxID       string `json:"tx_id"`
	State      string `json:"state"`
	Reason     string `json:"reason"`
	FinishedAt string `json:"finished_at"`
	ErrorCode  string `json:"error_code,omitempty"`
	Message    string `json:"message,omitempty"`
}

// ProofRecord binds a one-time confirmation proof to a transaction, LuCI session, and target hash.
type ProofRecord struct {
	TxID       string `json:"tx_id"`
	Proof      string `json:"proof"`
	SessionID  string `json:"session_id"`
	TargetHash string `json:"target_hash"`
	ExpiresAt  int64  `json:"expires_at"`
}

// ApplyRequest describes a guarded LuCI entry update guarded by optimistic concurrency (BaseVersion).
type ApplyRequest struct {
	BaseVersion string                 `json:"base_version"`
	Target      config.LuciEntryConfig `json:"target"`
}

// ApplyResult is returned when a new LuCI entry configuration has been applied and awaits confirmation.
type ApplyResult struct {
	TxID         string `json:"tx_id"`
	State        string `json:"state"`
	DeadlineUnix int64  `json:"deadline_unix"`
	TargetHash   string `json:"target_hash"`
}

// Deps configures filesystem paths, clock, port isolation, locking, and system hooks.
type Deps struct {
	NginxUCIPath    string
	PendingPath     string
	ResultPath      string
	ProofPath       string
	LocationsPath   string
	TimeoutSec      int
	Now             func() time.Time
	ConfiguredPorts []int
	AppliedPorts    []int
	ValidateCert    func(certPath, keyPath string) error
	StartWatchdog   func(txID string, deadlineUnix int64) error
	RunInitLan      func() error
	RunTest         func() error
	RunReload       func() error
	VerifyListeners func(entry config.LuciEntryConfig) error
	Lock            func() (unlock func(), err error)
}

func withDefaults(d Deps) Deps {
	if d.NginxUCIPath == "" {
		d.NginxUCIPath = DefaultNginxUCIPath
	}
	if d.PendingPath == "" {
		d.PendingPath = DefaultPendingPath
	}
	if d.ResultPath == "" {
		d.ResultPath = DefaultResultPath
	}
	if d.ProofPath == "" {
		d.ProofPath = DefaultProofPath
	}
	if d.LocationsPath == "" {
		d.LocationsPath = DefaultLocationsPath
	}
	if d.TimeoutSec <= 0 {
		d.TimeoutSec = DefaultTimeoutSec
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.ValidateCert == nil {
		d.ValidateCert = defaultValidateCert
	}
	return d
}

func defaultValidateCert(certPath, keyPath string) error {
	info, err := certs.ValidatePair(certPath, keyPath)
	if err != nil {
		return &EntryError{
			Code:    "INVALID_CERT",
			Field:   "cert_path",
			Message: err.Error(),
		}
	}
	if info.Expired {
		return &EntryError{
			Code:    "CERT_EXPIRED",
			Field:   "cert_path",
			Message: fmt.Sprintf("certificate expired on %s", info.NotAfter),
		}
	}
	if info.NotYetValid {
		return &EntryError{
			Code:    "CERT_NOT_YET_VALID",
			Field:   "cert_path",
			Message: fmt.Sprintf("certificate is not valid before %s", info.NotBefore),
		}
	}
	return nil
}

// LoadSnapshot strictly parses OpenWrt /etc/config/nginx and computes a deterministic Version hash.
func LoadSnapshot(nginxUCIPath string) (Snapshot, error) {
	if strings.TrimSpace(nginxUCIPath) == "" {
		return Snapshot{}, &EntryError{
			Code:    "INVALID_PATH",
			Field:   "nginx_uci_path",
			Message: "nginx UCI path is empty",
		}
	}
	st, err := os.Stat(nginxUCIPath)
	if err != nil {
		return Snapshot{}, &EntryError{
			Code:    "NGINX_READ_FAILED",
			Field:   "nginx_uci_path",
			Message: fmt.Sprintf("stat nginx UCI: %v", err),
		}
	}
	rawBytes, err := os.ReadFile(nginxUCIPath)
	if err != nil {
		return Snapshot{}, &EntryError{
			Code:    "NGINX_READ_FAILED",
			Field:   "nginx_uci_path",
			Message: fmt.Sprintf("read nginx UCI: %v", err),
		}
	}

	raw := string(rawBytes)
	entry, err := parseManagedNginxUCI(raw)
	if err != nil {
		return Snapshot{}, err
	}

	return Snapshot{
		Entry:    entry,
		FilePerm: st.Mode().Perm(),
		Raw:      raw,
		Version:  computeSnapshotVersion(rawBytes, entry),
	}, nil
}

func parseManagedNginxUCI(raw string) (config.LuciEntryConfig, error) {
	entry := config.LuciEntryConfig{
		HTTPPort:  80,
		HTTPSPort: 443,
	}

	sc := bufio.NewScanner(strings.NewReader(raw))
	section := ""
	seenLan := false
	seenRedirect := false
	seenLanHTTP := false
	seenLanHTTPS := false
	seenRedirectHTTP := false
	seenWildcardV4 := false
	seenWildcardV6 := false
	specificIP := ""
	seenCert := false
	seenKey := false

	mergeListen := func(field, val string, allowSSL bool, isRedirect bool) error {
		ip, port, isIPv6, isSSL, ok := parseStrictNginxListen(val)
		if !ok {
			return &EntryError{
				Code:    "UNSUPPORTED_NGINX_CONFIG",
				Field:   field,
				Message: fmt.Sprintf("unparseable listen directive: %q", val),
			}
		}
		if isSSL && !allowSSL {
			return &EntryError{
				Code:    "UNSUPPORTED_NGINX_CONFIG",
				Field:   field,
				Message: fmt.Sprintf("unexpected ssl listen directive in _redirect2ssl: %q", val),
			}
		}

		if ip == "" {
			if specificIP != "" {
				return &EntryError{
					Code:    "UNSUPPORTED_NGINX_CONFIG",
					Field:   field,
					Message: fmt.Sprintf("mixed wildcard and specific listen IP: %q", val),
				}
			}
			if isIPv6 {
				seenWildcardV6 = true
				entry.IPv6 = true
			} else {
				seenWildcardV4 = true
			}
		} else {
			if seenWildcardV4 || seenWildcardV6 {
				return &EntryError{
					Code:    "UNSUPPORTED_NGINX_CONFIG",
					Field:   field,
					Message: fmt.Sprintf("mixed wildcard and specific listen IP: %q", val),
				}
			}
			if specificIP != "" && specificIP != ip {
				return &EntryError{
					Code:    "UNSUPPORTED_NGINX_CONFIG",
					Field:   field,
					Message: fmt.Sprintf("conflicting listen IPs: %q and %q", specificIP, ip),
				}
			}
			specificIP = ip
			entry.ListenIP = ip
			if isIPv6 {
				entry.IPv6 = true
			}
		}

		if isSSL {
			if seenLanHTTPS && entry.HTTPSPort != port {
				return &EntryError{
					Code:    "UNSUPPORTED_NGINX_CONFIG",
					Field:   field,
					Message: fmt.Sprintf("multiple HTTPS ports in _lan: %d and %d", entry.HTTPSPort, port),
				}
			}
			seenLanHTTPS = true
			entry.HTTPSEnabled = true
			entry.HTTPSPort = port
			return nil
		}

		if isRedirect {
			if seenRedirectHTTP && entry.HTTPPort != port {
				return &EntryError{
					Code:    "UNSUPPORTED_NGINX_CONFIG",
					Field:   field,
					Message: fmt.Sprintf("multiple HTTP ports in _redirect2ssl: %d and %d", entry.HTTPPort, port),
				}
			}
			seenRedirectHTTP = true
			entry.HTTPEnabled = true
			entry.HTTPPort = port
			return nil
		}

		if seenLanHTTP && entry.HTTPPort != port {
			return &EntryError{
				Code:    "UNSUPPORTED_NGINX_CONFIG",
				Field:   field,
				Message: fmt.Sprintf("multiple HTTP ports in _lan: %d and %d", entry.HTTPPort, port),
			}
		}
		seenLanHTTP = true
		entry.HTTPEnabled = true
		entry.HTTPPort = port
		return nil
	}

	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts, ok := tokenizeUCIStrict(line)
		if !ok {
			if section == "_lan" || section == "_redirect2ssl" {
				return entry, &EntryError{
					Code:    "UNSUPPORTED_NGINX_CONFIG",
					Field:   "server." + section,
					Message: fmt.Sprintf("malformed UCI quoting: %q", line),
				}
			}
			continue
		}
		if len(parts) == 0 {
			continue
		}
		if parts[0] == "config" {
			section = ""
			if len(parts) >= 3 && parts[1] == "server" {
				switch parts[2] {
				case "_lan":
					if seenLan {
						return entry, &EntryError{
							Code:    "UNSUPPORTED_NGINX_CONFIG",
							Field:   "server._lan",
							Message: "duplicate UCI section: config server '_lan'",
						}
					}
					section = "_lan"
					seenLan = true
				case "_redirect2ssl":
					if seenRedirect {
						return entry, &EntryError{
							Code:    "UNSUPPORTED_NGINX_CONFIG",
							Field:   "server._redirect2ssl",
							Message: "duplicate UCI section: config server '_redirect2ssl'",
						}
					}
					section = "_redirect2ssl"
					seenRedirect = true
				}
			}
			continue
		}
		if section == "" {
			continue
		}
		if (parts[0] != "option" && parts[0] != "list") || len(parts) != 3 {
			return entry, &EntryError{
				Code:    "UNSUPPORTED_NGINX_CONFIG",
				Field:   "server." + section,
				Message: fmt.Sprintf("unsupported UCI directive: %q", line),
			}
		}

		key, val := parts[1], parts[2]
		switch section {
		case "_lan":
			switch key {
			case "listen":
				if err := mergeListen("server._lan.listen", val, true, false); err != nil {
					return entry, err
				}
			case "include":
				if strings.TrimSpace(val) == "restrict_locally" {
					entry.LanOnly = true
				}
			case "ssl_certificate":
				if seenCert && entry.CertPath != val {
					return entry, &EntryError{
						Code:    "UNSUPPORTED_NGINX_CONFIG",
						Field:   "server._lan.ssl_certificate",
						Message: "multiple conflicting ssl_certificate values",
					}
				}
				seenCert = true
				entry.CertPath = val
			case "ssl_certificate_key":
				if seenKey && entry.KeyPath != val {
					return entry, &EntryError{
						Code:    "UNSUPPORTED_NGINX_CONFIG",
						Field:   "server._lan.ssl_certificate_key",
						Message: "multiple conflicting ssl_certificate_key values",
					}
				}
				seenKey = true
				entry.KeyPath = val
			}
		case "_redirect2ssl":
			switch key {
			case "listen":
				if err := mergeListen("server._redirect2ssl.listen", val, false, true); err != nil {
					return entry, err
				}
			case "server_name", "return":
				// Managed redirect directives.
			case "include":
				if strings.TrimSpace(val) != "restrict_locally" {
					return entry, &EntryError{
						Code:    "UNSUPPORTED_NGINX_CONFIG",
						Field:   "server._redirect2ssl.include",
						Message: fmt.Sprintf("unsupported include inside _redirect2ssl: %q", val),
					}
				}
			default:
				return entry, &EntryError{
					Code:    "UNSUPPORTED_NGINX_CONFIG",
					Field:   "server._redirect2ssl." + key,
					Message: fmt.Sprintf("unmanaged option inside _redirect2ssl: %q", key),
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return entry, &EntryError{
			Code:    "NGINX_READ_FAILED",
			Field:   "nginx_uci_path",
			Message: fmt.Sprintf("scan nginx UCI: %v", err),
		}
	}
	if !seenLan {
		return entry, &EntryError{
			Code:    "UNSUPPORTED_NGINX_CONFIG",
			Field:   "server._lan",
			Message: "missing UCI section: config server '_lan'",
		}
	}
	if seenRedirect {
		if !seenRedirectHTTP {
			return entry, &EntryError{
				Code:    "UNSUPPORTED_NGINX_CONFIG",
				Field:   "server._redirect2ssl",
				Message: "_redirect2ssl section has no HTTP listen directive",
			}
		}
		if seenLanHTTP {
			return entry, &EntryError{
				Code:    "UNSUPPORTED_NGINX_CONFIG",
				Field:   "server._lan.listen",
				Message: "_lan cannot listen on HTTP while _redirect2ssl is present",
			}
		}
		if !seenLanHTTPS {
			return entry, &EntryError{
				Code:    "UNSUPPORTED_NGINX_CONFIG",
				Field:   "server._redirect2ssl",
				Message: "_redirect2ssl requires HTTPS enabled in _lan",
			}
		}
		entry.RedirectHTTPS = true
	}
	if !entry.HTTPEnabled && !entry.HTTPSEnabled {
		return entry, &EntryError{
			Code:    "UNSUPPORTED_NGINX_CONFIG",
			Field:   "server._lan.listen",
			Message: "_lan has no valid HTTP or HTTPS listen directive",
		}
	}
	if entry.HTTPEnabled && entry.HTTPSEnabled && entry.HTTPPort == entry.HTTPSPort {
		return entry, &EntryError{
			Code:    "UNSUPPORTED_NGINX_CONFIG",
			Field:   "server._lan.listen",
			Message: fmt.Sprintf("HTTP and HTTPS ports cannot be identical: %d", entry.HTTPPort),
		}
	}
	return entry, nil
}

func parseStrictNginxListen(raw string) (ip string, port int, isIPv6 bool, isSSL bool, ok bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", 0, false, false, false
	}
	for _, tok := range fields[1:] {
		if tok == "ssl" {
			isSSL = true
		}
	}
	addrPort := fields[0]
	defaultPort := 80
	if isSSL {
		defaultPort = 443
	}

	if strings.HasPrefix(addrPort, "[") {
		end := strings.IndexByte(addrPort, ']')
		if end < 0 {
			return "", 0, false, false, false
		}
		host := addrPort[1:end]
		if host == "" {
			return "", 0, false, false, false
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", 0, false, false, false
		}
		if addr.IsUnspecified() {
			ip = ""
		} else {
			ip = addr.String()
		}
		isIPv6 = true
		rest := addrPort[end+1:]
		if rest == "" {
			return ip, defaultPort, isIPv6, isSSL, true
		}
		if !strings.HasPrefix(rest, ":") {
			return "", 0, false, false, false
		}
		p, err := strconv.Atoi(rest[1:])
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false, false, false
		}
		return ip, p, isIPv6, isSSL, true
	}

	if idx := strings.LastIndexByte(addrPort, ':'); idx >= 0 {
		if strings.IndexByte(addrPort, ':') != idx {
			return "", 0, false, false, false
		}
		host := addrPort[:idx]
		p, err := strconv.Atoi(addrPort[idx+1:])
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false, false, false
		}
		if host == "" || host == "*" || host == "0.0.0.0" {
			return "", p, false, isSSL, true
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() || addr.Zone() != "" {
			return "", 0, false, false, false
		}
		return addr.String(), p, false, isSSL, true
	}

	if p, err := strconv.Atoi(addrPort); err == nil {
		if p < 1 || p > 65535 {
			return "", 0, false, false, false
		}
		return "", p, false, isSSL, true
	}

	if addr, err := netip.ParseAddr(addrPort); err == nil && addr.Is4() && addr.Zone() == "" {
		if addr.IsUnspecified() {
			return "", defaultPort, false, isSSL, true
		}
		return addr.String(), defaultPort, false, isSSL, true
	}
	return "", 0, false, false, false
}

// RenderManagedNginxUCI updates only managed directives inside _lan and _redirect2ssl
// while preserving unrelated sections, unmanaged _lan options, comments, and preamble.
func RenderManagedNginxUCI(entry config.LuciEntryConfig, origUCI string) (string, error) {
	normEntry, err := validateAndNormalizeEntry(entry)
	if err != nil {
		return "", err
	}

	normalized := strings.ReplaceAll(origUCI, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	type uciSection struct {
		kind  string
		name  string
		lines []string
	}
	var preamble []string
	var sections []uciSection
	var cur *uciSection

	for _, line := range lines {
		parts, ok := tokenizeUCIStrict(strings.TrimSpace(line))
		if ok && len(parts) >= 2 && parts[0] == "config" {
			if cur != nil {
				sections = append(sections, *cur)
			}
			name := ""
			if len(parts) >= 3 {
				name = parts[2]
			}
			cur = &uciSection{
				kind:  parts[1],
				name:  name,
				lines: []string{line},
			}
			continue
		}
		if cur == nil {
			preamble = append(preamble, line)
		} else {
			cur.lines = append(cur.lines, line)
		}
	}
	if cur != nil {
		sections = append(sections, *cur)
	}

	var lanExtras []string
	for _, sec := range sections {
		if sec.kind != "server" || sec.name != "_lan" {
			continue
		}
		for _, line := range sec.lines[1:] {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "#") {
				lanExtras = append(lanExtras, line)
				continue
			}
			parts, ok := tokenizeUCIStrict(trimmed)
			if !ok || len(parts) < 2 {
				lanExtras = append(lanExtras, line)
				continue
			}
			key := parts[1]
			val := ""
			if len(parts) >= 3 {
				val = parts[2]
			}
			switch key {
			case "listen", "server_name", "uci_manage_ssl", "ssl_certificate", "ssl_certificate_key":
				continue
			case "include":
				if val == "restrict_locally" || val == "conf.d/*.locations" {
					continue
				}
			}
			if !normEntry.HTTPSEnabled && strings.HasPrefix(key, "ssl_session_") {
				continue
			}
			lanExtras = append(lanExtras, line)
		}
	}

	lanBlock := renderLanSection(normEntry, lanExtras)
	wantRedirect := normEntry.RedirectHTTPS && normEntry.HTTPEnabled && normEntry.HTTPSEnabled
	redirectBlock := ""
	if wantRedirect {
		redirectBlock = renderRedirectSection(normEntry)
	}

	var out []string
	trimmedPreamble := trimTrailingBlanks(preamble)
	if len(trimmedPreamble) > 0 {
		out = append(out, strings.Join(trimmedPreamble, "\n"))
	}

	wroteLan := false
	wroteRedirect := false
	for _, sec := range sections {
		if sec.kind == "server" && sec.name == "_lan" {
			out = append(out, lanBlock)
			wroteLan = true
			if wantRedirect && !wroteRedirect {
				out = append(out, redirectBlock)
				wroteRedirect = true
			}
			continue
		}
		if sec.kind == "server" && sec.name == "_redirect2ssl" {
			continue
		}
		trimmed := trimTrailingBlanks(sec.lines)
		if len(trimmed) > 0 {
			out = append(out, strings.Join(trimmed, "\n"))
		}
	}
	if !wroteLan {
		out = append(out, lanBlock)
	}
	if wantRedirect && !wroteRedirect {
		out = append(out, redirectBlock)
	}

	return strings.Join(out, "\n\n") + "\n", nil
}

func validateAndNormalizeEntry(entry config.LuciEntryConfig) (config.LuciEntryConfig, error) {
	if entry.ListenIP != "" {
		if hasUnsafeUCIValue(entry.ListenIP) {
			return entry, &EntryError{
				Code:    "INVALID_CONFIG",
				Field:   "listen_ip",
				Message: fmt.Sprintf("listen_ip contains unsafe characters: %q", entry.ListenIP),
			}
		}
	}
	if err := config.ValidateLuciEntry(entry); err != nil {
		return entry, &EntryError{
			Code:    "INVALID_CONFIG",
			Message: err.Error(),
		}
	}
	if entry.ListenIP != "" {
		addr, err := netip.ParseAddr(entry.ListenIP)
		if err != nil || addr.Zone() != "" {
			return entry, &EntryError{
				Code:    "INVALID_CONFIG",
				Field:   "listen_ip",
				Message: fmt.Sprintf("invalid listen_ip: %q", entry.ListenIP),
			}
		}
		entry.ListenIP = addr.String()
	}
	if entry.HTTPSEnabled {
		if err := validateSafePath(entry.CertPath, "cert_path"); err != nil {
			return entry, err
		}
		if err := validateSafePath(entry.KeyPath, "key_path"); err != nil {
			return entry, err
		}
	}
	return entry, nil
}

func hasUnsafeUCIValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
		switch c {
		case '\'', '"', ';', '{', '}', '\\', ' ', '\t', '\r', '\n':
			return true
		}
	}
	return false
}

func validateSafePath(p, field string) error {
	if p == "" || len(p) > 512 {
		return &EntryError{
			Code:    "INVALID_PATH",
			Field:   field,
			Message: fmt.Sprintf("invalid %s: %q", field, p),
		}
	}
	if hasUnsafeUCIValue(p) || !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || !safePathRe.MatchString(p) {
		return &EntryError{
			Code:    "INVALID_PATH",
			Field:   field,
			Message: fmt.Sprintf("unsafe %s: %q", field, p),
		}
	}
	return nil
}

func renderLanSection(entry config.LuciEntryConfig, extras []string) string {
	var b strings.Builder
	b.WriteString("config server '_lan'\n")
	if entry.HTTPEnabled && !entry.RedirectHTTPS {
		fmt.Fprintf(&b, "\tlist listen '%s default_server'\n", formatListenAddr(entry.ListenIP, entry.HTTPPort))
		if entry.ListenIP == "" && entry.IPv6 {
			fmt.Fprintf(&b, "\tlist listen '[::]:%d default_server'\n", entry.HTTPPort)
		}
	}
	if entry.HTTPSEnabled {
		fmt.Fprintf(&b, "\tlist listen '%s ssl default_server'\n", formatListenAddr(entry.ListenIP, entry.HTTPSPort))
		if entry.ListenIP == "" && entry.IPv6 {
			fmt.Fprintf(&b, "\tlist listen '[::]:%d ssl default_server'\n", entry.HTTPSPort)
		}
	}
	b.WriteString("\tlist server_name '_lan'\n")
	if entry.LanOnly {
		b.WriteString("\tlist include 'restrict_locally'\n")
	}
	b.WriteString("\tlist include 'conf.d/*.locations'\n")
	if entry.HTTPSEnabled {
		fmt.Fprintf(&b, "\toption ssl_certificate '%s'\n", entry.CertPath)
		fmt.Fprintf(&b, "\toption ssl_certificate_key '%s'\n", entry.KeyPath)
	}
	for _, line := range extras {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func renderRedirectSection(entry config.LuciEntryConfig) string {
	var b strings.Builder
	b.WriteString("config server '_redirect2ssl'\n")
	fmt.Fprintf(&b, "\tlist listen '%s default_server'\n", formatListenAddr(entry.ListenIP, entry.HTTPPort))
	if entry.ListenIP == "" && entry.IPv6 {
		fmt.Fprintf(&b, "\tlist listen '[::]:%d default_server'\n", entry.HTTPPort)
	}
	b.WriteString("\toption server_name '_redirect2ssl'\n")
	if entry.LanOnly {
		b.WriteString("\tlist include 'restrict_locally'\n")
	}
	if entry.HTTPSPort == 443 {
		b.WriteString("\toption return '302 https://$host$request_uri'\n")
	} else {
		fmt.Fprintf(&b, "\toption return '302 https://$host:%d$request_uri'\n", entry.HTTPSPort)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func formatListenAddr(ip string, port int) string {
	if ip == "" {
		return strconv.Itoa(port)
	}
	addr, err := netip.ParseAddr(ip)
	if err == nil && addr.Is6() {
		return fmt.Sprintf("[%s]:%d", addr.String(), port)
	}
	if err == nil {
		return fmt.Sprintf("%s:%d", addr.String(), port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

func renderLocationsConf(txID string) string {
	return fmt.Sprintf(`# Managed by GuardLab V2. Temporary entry confirmation context.
location = /cgi-bin/luci/admin/services/guardlab/entry-proof {
    include uwsgi_params;
    uwsgi_param SERVER_ADDR $server_addr;
    uwsgi_param GUARDLAB_ENTRY_TX "%s";
    uwsgi_modifier1 9;
    uwsgi_pass unix:////var/run/luci-webui.socket;
}
`, txID)
}

// Apply validates and applies a new LuCI entry configuration under a watchdog-guarded pending transaction.
func Apply(req ApplyRequest, deps Deps) (ApplyResult, error) {
	deps = withDefaults(deps)
	unlock, err := acquireLock(deps)
	if err != nil {
		return ApplyResult{}, err
	}
	defer unlock()

	snap, err := LoadSnapshot(deps.NginxUCIPath)
	if err != nil {
		return ApplyResult{}, err
	}

	if req.BaseVersion == "" || req.BaseVersion != snap.Version {
		return ApplyResult{}, &EntryError{
			Code:    "STALE_CONFIG",
			Field:   "base_version",
			Message: "nginx configuration version is missing or stale",
		}
	}

	if existing, exists, err := readPending(deps.PendingPath); err != nil {
		return ApplyResult{}, err
	} else if exists {
		if existing.State == StateRollbackFailed {
			return ApplyResult{}, &EntryError{
				Code:    "ROLLBACK_FAILED",
				Message: fmt.Sprintf("previous transaction %s failed rollback and requires recovery", existing.TxID),
			}
		}
		return ApplyResult{}, &EntryError{
			Code:    "ENTRY_PENDING",
			Message: fmt.Sprintf("another entry transaction %s is in state %q", existing.TxID, existing.State),
		}
	}

	target, err := validateAndNormalizeEntry(req.Target)
	if err != nil {
		return ApplyResult{}, err
	}
	if err := checkPortConflicts(target, deps.ConfiguredPorts, deps.AppliedPorts); err != nil {
		return ApplyResult{}, err
	}
	if target.HTTPSEnabled {
		if err := deps.ValidateCert(target.CertPath, target.KeyPath); err != nil {
			var ee *EntryError
			if errors.As(err, &ee) {
				return ApplyResult{}, ee
			}
			return ApplyResult{}, &EntryError{
				Code:    "INVALID_CERT",
				Field:   "cert_path",
				Message: err.Error(),
			}
		}
	}

	rendered, err := RenderManagedNginxUCI(target, snap.Raw)
	if err != nil {
		return ApplyResult{}, err
	}

	txID, err := randomHex(16)
	if err != nil {
		return ApplyResult{}, &EntryError{
			Code:    "RAND_FAILED",
			Message: fmt.Sprintf("generate tx_id: %v", err),
		}
	}

	now := deps.Now().UTC()
	pending := PendingTx{
		TxID:          txID,
		State:         StatePending,
		CreatedAt:     now.Format(time.RFC3339),
		DeadlineUnix:  now.Unix() + int64(deps.TimeoutSec),
		Previous:      snap.Entry,
		Target:        target,
		TargetHash:    hashEntry(target),
		LocationsPath: deps.LocationsPath,
		NginxUCIPath:  deps.NginxUCIPath,
	}

	pendingBytes, err := json.MarshalIndent(pending, "", "  ")
	if err != nil {
		return ApplyResult{}, fmt.Errorf("marshal pending tx: %w", err)
	}
	if err := atomicWriteFsync(deps.PendingPath, append(pendingBytes, '\n'), 0o600); err != nil {
		return ApplyResult{}, &EntryError{
			Code:    "STATE_WRITE_FAILED",
			Field:   "pending_path",
			Message: err.Error(),
		}
	}

	if deps.StartWatchdog == nil {
		_ = os.Remove(deps.PendingPath)
		return ApplyResult{}, &EntryError{
			Code:    "WATCHDOG_START_FAILED",
			Message: "watchdog starter is not configured",
		}
	}
	if err := deps.StartWatchdog(pending.TxID, pending.DeadlineUnix); err != nil {
		_ = os.Remove(deps.PendingPath)
		return ApplyResult{}, &EntryError{
			Code:    "WATCHDOG_START_FAILED",
			Message: err.Error(),
		}
	}

	applyErr := func() error {
		if err := atomicWriteFsync(deps.LocationsPath, []byte(renderLocationsConf(pending.TxID)), 0o644); err != nil {
			return &EntryError{Code: "LOCATIONS_WRITE_FAILED", Field: "locations_path", Message: err.Error()}
		}

		// Re-read current nginx UCI right before writing so concurrent unmanaged sections are preserved.
		curBytes, err := os.ReadFile(deps.NginxUCIPath)
		if err != nil {
			return &EntryError{Code: "NGINX_READ_FAILED", Field: "nginx_uci_path", Message: err.Error()}
		}
		st, err := os.Stat(deps.NginxUCIPath)
		if err != nil {
			return &EntryError{Code: "NGINX_READ_FAILED", Field: "nginx_uci_path", Message: err.Error()}
		}
		curRendered := rendered
		if string(curBytes) != snap.Raw {
			curRendered, err = RenderManagedNginxUCI(target, string(curBytes))
			if err != nil {
				return err
			}
		}
		if err := atomicWriteFsync(deps.NginxUCIPath, []byte(curRendered), st.Mode().Perm()); err != nil {
			return &EntryError{Code: "NGINX_WRITE_FAILED", Field: "nginx_uci_path", Message: err.Error()}
		}
		if deps.RunInitLan != nil {
			if err := deps.RunInitLan(); err != nil {
				return &EntryError{Code: "INIT_LAN_FAILED", Message: err.Error()}
			}
		}
		if deps.RunTest != nil {
			if err := deps.RunTest(); err != nil {
				return &EntryError{Code: "NGINX_TEST_FAILED", Message: err.Error()}
			}
		}
		if deps.RunReload != nil {
			if err := deps.RunReload(); err != nil {
				return &EntryError{Code: "NGINX_RELOAD_FAILED", Message: err.Error()}
			}
		}
		if deps.VerifyListeners != nil {
			if err := deps.VerifyListeners(target); err != nil {
				return &EntryError{Code: "LISTENER_VERIFY_FAILED", Message: err.Error()}
			}
		}
		return nil
	}()
	if applyErr != nil {
		if _, rbErr := rollbackLocked(&pending, "apply_failed", deps); rbErr != nil {
			return ApplyResult{}, rbErr
		}
		return ApplyResult{}, applyErr
	}

	return ApplyResult{
		TxID:         pending.TxID,
		State:        StatePending,
		DeadlineUnix: pending.DeadlineUnix,
		TargetHash:   pending.TargetHash,
	}, nil
}

func checkPortConflicts(target config.LuciEntryConfig, configuredPorts, appliedPorts []int) error {
	checkOne := func(field string, port int) error {
		for _, p := range configuredPorts {
			if p > 0 && p == port {
				return &EntryError{
					Code:    "PORT_CONFLICT",
					Field:   field,
					Message: fmt.Sprintf("port %d conflicts with configured proxy site port", port),
				}
			}
		}
		for _, p := range appliedPorts {
			if p > 0 && p == port {
				return &EntryError{
					Code:    "PORT_CONFLICT",
					Field:   field,
					Message: fmt.Sprintf("port %d conflicts with applied proxy site port", port),
				}
			}
		}
		return nil
	}
	if target.HTTPEnabled {
		if err := checkOne("http_port", target.HTTPPort); err != nil {
			return err
		}
	}
	if target.HTTPSEnabled {
		if err := checkOne("https_port", target.HTTPSPort); err != nil {
			return err
		}
	}
	return nil
}

func acquireLock(deps Deps) (func(), error) {
	if deps.Lock == nil {
		return func() {}, nil
	}
	unlock, err := deps.Lock()
	if err != nil {
		return nil, &EntryError{
			Code:    "LOCK_FAILED",
			Message: err.Error(),
		}
	}
	if unlock == nil {
		return func() {}, nil
	}
	return unlock, nil
}

func readPending(pendingPath string) (PendingTx, bool, error) {
	data, err := os.ReadFile(pendingPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PendingTx{}, false, nil
		}
		return PendingTx{}, false, &EntryError{
			Code:    "STATE_READ_FAILED",
			Field:   "pending_path",
			Message: err.Error(),
		}
	}
	var p PendingTx
	if err := json.Unmarshal(data, &p); err != nil {
		return PendingTx{}, false, &EntryError{
			Code:    "STATE_CORRUPT",
			Field:   "pending_path",
			Message: err.Error(),
		}
	}
	return p, true, nil
}

func computeSnapshotVersion(raw []byte, entry config.LuciEntryConfig) string {
	h := sha256.New()
	h.Write(raw)
	h.Write([]byte{0})
	normBytes, _ := json.Marshal(entry)
	h.Write(normBytes)
	return hex.EncodeToString(h.Sum(nil))
}

func hashEntry(entry config.LuciEntryConfig) string {
	b, _ := json.Marshal(entry)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func atomicWriteFsync(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".gl-entry-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	if runtime.GOOS != "windows" {
		if df, err := os.Open(dir); err == nil {
			_ = df.Sync()
			_ = df.Close()
		}
	}
	return nil
}

func trimTrailingBlanks(lines []string) []string {
	end := len(lines)
	for end > 0 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	return lines[:end]
}

func tokenizeUCIStrict(line string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	var quote byte
	inTok := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '#' {
			break
		}
		if c == '\'' || c == '"' {
			quote = c
			inTok = true
			continue
		}
		if c == ' ' || c == '\t' {
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(c)
		inTok = true
	}
	if quote != 0 {
		return nil, false
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out, true
}

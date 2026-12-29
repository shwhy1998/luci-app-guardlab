package config

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type ExemptPort struct {
	Proto string // "tcp", "udp", or "both"
	Port  string // "500" or "50000-50100"
}

type Config struct {
	Enabled           bool
	WanIfaces         []string
	Feeds             []string
	CustomFeeds       []string
	GeoIPMode         string // "off", "allow", "block"
	GeoIPCountries    []string
	ExemptPorts       []string
	AntiScanEnabled   bool
	AntiScanThreshold int
	AntiScanWindow    int // seconds
	AntiScanBanSec    int // seconds
	LogEnabled        bool
	LogRate           string
	AutoUpdate        bool
	UpdateHour        int
	Allowlist         []string
	Blocklist         []string
}

func Default() Config {
	return Config{
		Enabled:           false,
		Feeds:             []string{"littlejake_all", "spamhaus_dropv6"},
		GeoIPMode:         "off",
		GeoIPCountries:    []string{"CN"},
		AntiScanEnabled:   true,
		AntiScanThreshold: 15,
		AntiScanWindow:    10,
		AntiScanBanSec:    3600,
		LogEnabled:        true,
		LogRate:           "5/minute",
		AutoUpdate:        true,
		UpdateHour:        4,
	}
}

func LoadFile(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Default(), err
	}
	defer f.Close()
	return ParseUCI(f)
}

var countryCode = regexp.MustCompile(`^[A-Za-z]{2}$`)

// ParseUCI parses the `config guardlab 'main'` section from an OpenWrt UCI config file.
func ParseUCI(r io.Reader) (Config, error) {
	cfg := Default()
	sc := bufio.NewScanner(r)
	inMain := false
	seenMain := false
	invalidCountry := false

	for sc.Scan() {
		parts := tokenizeUCI(strings.TrimSpace(sc.Text()))
		if len(parts) == 0 {
			continue
		}
		if parts[0] == "config" {
			inMain = len(parts) >= 3 && parts[1] == "guardlab" && parts[2] == "main"
			if inMain && !seenMain {
				cfg.Feeds = nil
				cfg.GeoIPCountries = nil
				seenMain = true
			}
			continue
		}
		if !inMain || len(parts) < 3 {
			continue
		}
		kind, key, val := parts[0], parts[1], parts[2]
		switch kind {
		case "option":
			switch key {
			case "enabled":
				cfg.Enabled = val == "1" || strings.EqualFold(val, "true")
			case "geoip_mode":
				switch strings.ToLower(val) {
				case "allow", "block", "off":
					cfg.GeoIPMode = strings.ToLower(val)
				}
			case "antiscan_enabled":
				cfg.AntiScanEnabled = val == "1" || strings.EqualFold(val, "true")
			case "antiscan_threshold":
				if n, err := strconv.Atoi(val); err == nil && n >= 3 && n <= 1000 {
					cfg.AntiScanThreshold = n
				}
			case "antiscan_window":
				if n, err := strconv.Atoi(val); err == nil && n >= 1 && n <= 300 {
					cfg.AntiScanWindow = n
				}
			case "antiscan_ban_timeout":
				if n, err := strconv.Atoi(val); err == nil && n >= 60 && n <= 604800 {
					cfg.AntiScanBanSec = n
				}
			case "log_enabled":
				cfg.LogEnabled = val == "1" || strings.EqualFold(val, "true")
			case "log_rate":
				if isValidRate(val) {
					cfg.LogRate = val
				}
			case "auto_update":
				cfg.AutoUpdate = val == "1" || strings.EqualFold(val, "true")
			case "update_hour":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 && n <= 23 {
					cfg.UpdateHour = n
				}
			}
		case "list":
			switch key {
			case "wan_ifaces":
				if val != "" {
					cfg.WanIfaces = append(cfg.WanIfaces, val)
				}
			case "feeds":
				if val != "" {
					cfg.Feeds = append(cfg.Feeds, val)
				}
			case "custom_feeds":
				if val != "" {
					cfg.CustomFeeds = append(cfg.CustomFeeds, val)
				}
			case "geoip_countries":
				cc := strings.TrimSpace(val)
				if countryCode.MatchString(cc) {
					cfg.GeoIPCountries = append(cfg.GeoIPCountries, strings.ToUpper(cc))
				} else if cc != "" {
					invalidCountry = true
				}
			case "exempt_ports":
				if val != "" {
					cfg.ExemptPorts = append(cfg.ExemptPorts, val)
				}
			case "allowlist":
				if val != "" {
					cfg.Allowlist = append(cfg.Allowlist, val)
				}
			case "blocklist":
				if val != "" {
					cfg.Blocklist = append(cfg.Blocklist, val)
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return cfg, err
	}
	if !seenMain {
		return cfg, fmt.Errorf("missing UCI section: config guardlab 'main'")
	}
	// The mode may follow the list. Allow disabling GeoIP even with stale invalid entries.
	if invalidCountry && cfg.GeoIPMode != "off" {
		return cfg, fmt.Errorf("invalid geoip_countries: expected two ASCII letters per country code")
	}
	return cfg, nil
}

// ParseExemptPorts validates and splits exempt port specs like "udp/500", "tcp/51798", "both/51798".
func ParseExemptPorts(specs []string) (tcpPorts []string, udpPorts []string) {
	seenTCP := map[string]bool{}
	seenUDP := map[string]bool{}
	for _, raw := range specs {
		s := strings.TrimSpace(strings.ToLower(raw))
		if s == "" {
			continue
		}
		proto := "both"
		portSpec := s
		if strings.Contains(s, "/") {
			parts := strings.SplitN(s, "/", 2)
			proto = strings.TrimSpace(parts[0])
			portSpec = strings.TrimSpace(parts[1])
		}
		if !isValidPortSpec(portSpec) {
			continue
		}
		switch proto {
		case "tcp":
			if !seenTCP[portSpec] {
				seenTCP[portSpec] = true
				tcpPorts = append(tcpPorts, portSpec)
			}
		case "udp":
			if !seenUDP[portSpec] {
				seenUDP[portSpec] = true
				udpPorts = append(udpPorts, portSpec)
			}
		case "both", "tcpudp", "all":
			if !seenTCP[portSpec] {
				seenTCP[portSpec] = true
				tcpPorts = append(tcpPorts, portSpec)
			}
			if !seenUDP[portSpec] {
				seenUDP[portSpec] = true
				udpPorts = append(udpPorts, portSpec)
			}
		}
	}
	return tcpPorts, udpPorts
}

func isValidPortSpec(s string) bool {
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		a, err1 := strconv.Atoi(parts[0])
		b, err2 := strconv.Atoi(parts[1])
		return err1 == nil && err2 == nil && a >= 1 && b <= 65535 && a <= b
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func isValidRate(s string) bool {
	parts := strings.SplitN(strings.TrimSpace(s), "/", 2)
	if len(parts) != 2 {
		return false
	}
	n, err := strconv.Atoi(parts[0])
	if err != nil || n < 1 || n > 1000 {
		return false
	}
	switch parts[1] {
	case "second", "minute", "hour":
		return true
	}
	return false
}

func tokenizeUCI(line string) []string {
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
	if inTok {
		out = append(out, cur.String())
	}
	return out
}

func FormatDurationSec(sec int) string {
	return fmt.Sprintf("%ds", sec)
}

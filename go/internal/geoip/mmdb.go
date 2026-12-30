package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"strings"
)

var metadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// DB is a minimal, zero-dependency MaxMind DB (v2.0) reader for Country lookup.
type DB struct {
	data       []byte
	nodeCount  uint32
	recordSize uint16
	ipVersion  uint16
	nodeBytes  uint32
	treeSize   uint32
	dataStart  uint32
	ipv4Start  uint32
}

// Open loads an MMDB file from disk and parses its metadata header.
func Open(path string) (*DB, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return FromBytes(raw)
}

// FromBytes parses an MMDB binary buffer.
func FromBytes(raw []byte) (*DB, error) {
	searchStart := 0
	if len(raw) > 128*1024 {
		searchStart = len(raw) - 128*1024
	}
	idx := bytes.LastIndex(raw[searchStart:], metadataMarker)
	if idx < 0 {
		return nil, errors.New("mmdb metadata marker not found")
	}
	metaStart := searchStart + idx + len(metadataMarker)
	metaVal, _, err := decodeValue(raw, metaStart, metaStart, 0)
	if err != nil {
		return nil, fmt.Errorf("decode mmdb metadata: %w", err)
	}
	meta, ok := metaVal.(map[string]any)
	if !ok {
		return nil, errors.New("mmdb metadata is not a map")
	}

	nodeCount64, okNC := toUint64(meta["node_count"])
	recordSize64, okRS := toUint64(meta["record_size"])
	ipVersion64, okIV := toUint64(meta["ip_version"])
	if !okNC || nodeCount64 == 0 || nodeCount64 > math.MaxUint32 ||
		!okRS || (recordSize64 != 24 && recordSize64 != 28 && recordSize64 != 32) ||
		!okIV || (ipVersion64 != 4 && ipVersion64 != 6) {
		return nil, fmt.Errorf("invalid mmdb metadata: node_count=%v record_size=%v ip_version=%v", meta["node_count"], meta["record_size"], meta["ip_version"])
	}
	nodeBytes64 := recordSize64 * 2 / 8
	treeSize64 := nodeCount64 * nodeBytes64
	dataStart64 := treeSize64 + 16
	if dataStart64 > uint64(len(raw)) || dataStart64 > math.MaxUint32 {
		return nil, errors.New("mmdb truncated before data section")
	}

	nodeCount := uint32(nodeCount64)
	recordSize := uint16(recordSize64)
	ipVersion := uint16(ipVersion64)
	nodeBytes := uint32(nodeBytes64)
	treeSize := uint32(treeSize64)
	dataStart := uint32(dataStart64)

	db := &DB{
		data:       raw,
		nodeCount:  nodeCount,
		recordSize: recordSize,
		ipVersion:  ipVersion,
		nodeBytes:  nodeBytes,
		treeSize:   treeSize,
		dataStart:  dataStart,
	}
	if ipVersion == 6 {
		db.ipv4Start = db.findIPv4Start()
	}
	return db, nil
}

func (db *DB) findIPv4Start() uint32 {
	node := uint32(0)
	for i := 0; i < 96 && node < db.nodeCount; i++ {
		node = db.readNode(node, 0)
	}
	return node
}

func (db *DB) readNode(node uint32, bit byte) uint32 {
	off := node * db.nodeBytes
	b := db.data
	switch db.recordSize {
	case 24:
		if bit == 0 {
			return uint32(b[off])<<16 | uint32(b[off+1])<<8 | uint32(b[off+2])
		}
		return uint32(b[off+3])<<16 | uint32(b[off+4])<<8 | uint32(b[off+5])
	case 28:
		mid := b[off+3]
		if bit == 0 {
			return uint32(mid&0xF0)<<20 | uint32(b[off])<<16 | uint32(b[off+1])<<8 | uint32(b[off+2])
		}
		return uint32(mid&0x0F)<<24 | uint32(b[off+4])<<16 | uint32(b[off+5])<<8 | uint32(b[off+6])
	case 32:
		if bit == 0 {
			return binary.BigEndian.Uint32(b[off : off+4])
		}
		return binary.BigEndian.Uint32(b[off+4 : off+8])
	default:
		return db.nodeCount
	}
}

func (db *DB) lookupRecord(ipStr string) (string, map[string]any) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return "", nil
	}
	addr = addr.Unmap()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return "PRIVATE", nil
	}
	if db == nil {
		return "", nil
	}

	var ipBytes []byte
	var node uint32
	if addr.Is4() {
		a4 := addr.As4()
		ipBytes = a4[:]
		if db.ipVersion == 6 {
			node = db.ipv4Start
		}
	} else {
		if db.ipVersion == 4 {
			return "", nil
		}
		a6 := addr.As16()
		ipBytes = a6[:]
	}

	bitLen := len(ipBytes) * 8
	for i := 0; i < bitLen && node < db.nodeCount; i++ {
		bit := (ipBytes[i/8] >> uint(7-(i%8))) & 1
		node = db.readNode(node, bit)
	}
	if uint64(node) < uint64(db.nodeCount)+16 {
		return "", nil
	}
	rel := uint64(node) - uint64(db.nodeCount) - 16
	off64 := uint64(db.dataStart) + rel
	if off64 < uint64(db.dataStart) || off64 >= uint64(len(db.data)) {
		return "", nil
	}
	offset := int(off64)
	val, _, err := decodeValue(db.data, offset, int(db.dataStart), 0)
	if err != nil {
		return "", nil
	}
	rec, ok := val.(map[string]any)
	if !ok {
		return "", nil
	}
	return "", rec
}

// LookupCountryCode returns the uppercase ISO 3166-1 alpha-2 country code (e.g. "US", "CN"),
// "PRIVATE" for local/private addresses, or "" if not found.
func (db *DB) LookupCountryCode(ipStr string) string {
	special, rec := db.lookupRecord(ipStr)
	if special != "" || rec == nil {
		return special
	}
	if cc := extractISOCode(rec, "country"); cc != "" {
		return cc
	}
	if cc := extractISOCode(rec, "registered_country"); cc != "" {
		return cc
	}
	if cc, ok := rec["iso_code"].(string); ok && cc != "" {
		return strings.ToUpper(cc)
	}
	return ""
}

// LookupLabel returns a human-readable Chinese region label like "美国" or "未知".
// Prefers concise local overrides (e.g. 香港/台湾/中国), then falls back to the
// built-in zh-CN name from MaxMind GeoLite2-Country.mmdb so every country displays in Chinese.
func (db *DB) LookupLabel(ipStr string) string {
	special, rec := db.lookupRecord(ipStr)
	if special != "" {
		return FormatCountry(special)
	}
	if rec == nil {
		return "未知"
	}
	cc := extractISOCode(rec, "country")
	nameZH := extractZHName(rec, "country")
	if cc == "" {
		cc = extractISOCode(rec, "registered_country")
		nameZH = extractZHName(rec, "registered_country")
	}
	if cc == "" {
		if s, ok := rec["iso_code"].(string); ok && s != "" {
			cc = strings.ToUpper(s)
		}
	}
	if cc != "" {
		if zh, ok := countryNamesZH[cc]; ok {
			return zh
		}
	}
	if nameZH != "" {
		return nameZH
	}
	return FormatCountry(cc)
}

func extractISOCode(rec map[string]any, key string) string {
	sub, ok := rec[key].(map[string]any)
	if !ok {
		return ""
	}
	if cc, ok := sub["iso_code"].(string); ok && cc != "" {
		return strings.ToUpper(cc)
	}
	return ""
}

func extractZHName(rec map[string]any, key string) string {
	sub, ok := rec[key].(map[string]any)
	if !ok {
		return ""
	}
	names, ok := sub["names"].(map[string]any)
	if !ok {
		return ""
	}
	if zh, ok := names["zh-CN"].(string); ok && strings.TrimSpace(zh) != "" {
		return strings.TrimSpace(zh)
	}
	return ""
}

func toUint64(v any) (uint64, bool) {
	switch n := v.(type) {
	case uint64:
		return n, true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	default:
		return 0, false
	}
}

func decodeValue(buf []byte, pos int, base int, depth int) (any, int, error) {
	if depth > 32 {
		return nil, pos, errors.New("mmdb decode depth exceeded")
	}
	if pos < 0 || pos >= len(buf) {
		return nil, pos, errors.New("mmdb unexpected EOF")
	}
	ctrl := buf[pos]
	pos++
	typeNum := int(ctrl >> 5)

	// Pointer
	if typeNum == 1 {
		ptrSize := (ctrl >> 3) & 0x03
		val := int(ctrl & 0x07)
		var ptr int
		switch ptrSize {
		case 0:
			if pos >= len(buf) {
				return nil, pos, errors.New("mmdb pointer EOF")
			}
			ptr = (val << 8) | int(buf[pos])
			pos++
		case 1:
			if pos+1 >= len(buf) {
				return nil, pos, errors.New("mmdb pointer EOF")
			}
			ptr = ((val << 16) | (int(buf[pos]) << 8) | int(buf[pos+1])) + 2048
			pos += 2
		case 2:
			if pos+2 >= len(buf) {
				return nil, pos, errors.New("mmdb pointer EOF")
			}
			ptr = ((val << 24) | (int(buf[pos]) << 16) | (int(buf[pos+1]) << 8) | int(buf[pos+2])) + 526336
			pos += 3
		case 3:
			if pos+3 >= len(buf) {
				return nil, pos, errors.New("mmdb pointer EOF")
			}
			ptr = int(binary.BigEndian.Uint32(buf[pos : pos+4]))
			pos += 4
		}
		target, _, err := decodeValue(buf, base+ptr, base, depth+1)
		return target, pos, err
	}

	if typeNum == 0 {
		if pos >= len(buf) {
			return nil, pos, errors.New("mmdb extended type EOF")
		}
		typeNum = int(buf[pos]) + 7
		pos++
	}

	size := int(ctrl & 0x1f)
	switch size {
	case 29:
		if pos >= len(buf) {
			return nil, pos, errors.New("mmdb size29 EOF")
		}
		size = 29 + int(buf[pos])
		pos++
	case 30:
		if pos+1 >= len(buf) {
			return nil, pos, errors.New("mmdb size30 EOF")
		}
		size = 285 + (int(buf[pos])<<8 | int(buf[pos+1]))
		pos += 2
	case 31:
		if pos+2 >= len(buf) {
			return nil, pos, errors.New("mmdb size31 EOF")
		}
		size = 65821 + (int(buf[pos])<<16 | int(buf[pos+1])<<8 | int(buf[pos+2]))
		pos += 3
	}

	switch typeNum {
	case 2: // UTF-8 string
		if size < 0 || size > len(buf)-pos {
			return nil, pos, errors.New("mmdb string EOF")
		}
		return string(buf[pos : pos+size]), pos + size, nil
	case 3: // double
		if 8 > len(buf)-pos {
			return nil, pos, errors.New("mmdb double EOF")
		}
		return nil, pos + 8, nil
	case 4: // bytes
		if size < 0 || size > len(buf)-pos {
			return nil, pos, errors.New("mmdb bytes EOF")
		}
		return buf[pos : pos+size], pos + size, nil
	case 5, 6, 9: // uint16, uint32, uint64
		if size < 0 || size > len(buf)-pos {
			return nil, pos, errors.New("mmdb uint EOF")
		}
		var v uint64
		for i := 0; i < size; i++ {
			v = (v << 8) | uint64(buf[pos+i])
		}
		return v, pos + size, nil
	case 7: // map
		if size < 0 || size*2 > len(buf)-pos {
			return nil, pos, errors.New("mmdb map EOF")
		}
		prealloc := size
		if prealloc > 64 {
			prealloc = 64
		}
		m := make(map[string]any, prealloc)
		for i := 0; i < size; i++ {
			k, nextPos, err := decodeValue(buf, pos, base, depth+1)
			if err != nil {
				return nil, nextPos, err
			}
			v, nextPos2, err := decodeValue(buf, nextPos, base, depth+1)
			if err != nil {
				return nil, nextPos2, err
			}
			pos = nextPos2
			if ks, ok := k.(string); ok {
				m[ks] = v
			}
		}
		return m, pos, nil
	case 8: // int32
		if size < 0 || size > len(buf)-pos {
			return nil, pos, errors.New("mmdb int32 EOF")
		}
		var v int64
		for i := 0; i < size; i++ {
			v = (v << 8) | int64(buf[pos+i])
		}
		return v, pos + size, nil
	case 10: // uint128
		if size < 0 || size > len(buf)-pos {
			return nil, pos, errors.New("mmdb uint128 EOF")
		}
		return nil, pos + size, nil
	case 11: // array
		if size < 0 || size > len(buf)-pos {
			return nil, pos, errors.New("mmdb array EOF")
		}
		prealloc := size
		if prealloc > 64 {
			prealloc = 64
		}
		arr := make([]any, 0, prealloc)
		for i := 0; i < size; i++ {
			v, nextPos, err := decodeValue(buf, pos, base, depth+1)
			if err != nil {
				return nil, nextPos, err
			}
			pos = nextPos
			arr = append(arr, v)
		}
		return arr, pos, nil
	case 14: // boolean
		return size != 0, pos, nil
	case 15: // float
		if 4 > len(buf)-pos {
			return nil, pos, errors.New("mmdb float EOF")
		}
		return nil, pos + 4, nil
	default:
		if size < 0 || size > len(buf)-pos {
			return nil, pos, errors.New("mmdb unknown type EOF")
		}
		return nil, pos + size, nil
	}
}

var countryNamesZH = map[string]string{
	"PRIVATE": "内网",
	"CN":      "中国",
	"HK":      "香港",
	"MO":      "澳门",
	"TW":      "台湾",
	"US":      "美国",
	"JP":      "日本",
	"SG":      "新加坡",
	"KR":      "韩国",
	"DE":      "德国",
	"GB":      "英国",
	"FR":      "法国",
	"NL":      "荷兰",
	"RU":      "俄罗斯",
	"IN":      "印度",
	"BR":      "巴西",
	"CA":      "加拿大",
	"AU":      "澳大利亚",
	"VN":      "越南",
	"ID":      "印度尼西亚",
	"TH":      "泰国",
	"MY":      "马来西亚",
	"PH":      "菲律宾",
	"UA":      "乌克兰",
	"PL":      "波兰",
	"IT":      "意大利",
	"ES":      "西班牙",
	"SE":      "瑞典",
	"CH":      "瑞士",
	"TR":      "土耳其",
	"IR":      "伊朗",
	"ZA":      "南非",
	"MX":      "墨西哥",
	"AR":      "阿根廷",
	"CL":      "智利",
	"CO":      "哥伦比亚",
	"RO":      "罗马尼亚",
	"BG":      "保加利亚",
	"CZ":      "捷克",
	"FI":      "芬兰",
	"NO":      "挪威",
	"IE":      "爱尔兰",
	"BE":      "比利时",
	"AT":      "奥地利",
	"DK":      "丹麦",
	"PT":      "葡萄牙",
	"GR":      "希腊",
	"HU":      "匈牙利",
	"PK":      "巴基斯坦",
	"BD":      "孟加拉",
	"IL":      "以色列",
	"AE":      "阿联酋",
	"SA":      "沙特",
	"EG":      "埃及",
	"KZ":      "哈萨克斯坦",
	"NZ":      "新西兰",
	"SC":      "塞舌尔",
	"PA":      "巴拿马",
	"BZ":      "伯利兹",
	"VG":      "英属维尔京群岛",
	"CW":      "库拉索",
	"CY":      "塞浦路斯",
	"MT":      "马耳他",
	"IS":      "冰岛",
	"BY":      "白俄罗斯",
	"GE":      "格鲁吉亚",
	"LT":      "立陶宛",
	"LV":      "拉脱维亚",
	"EE":      "爱沙尼亚",
	"LU":      "卢森堡",
	"MD":      "摩尔多瓦",
	"SK":      "斯洛伐克",
	"RS":      "塞尔维亚",
	"HR":      "克罗地亚",
	"SI":      "斯洛文尼亚",
}

// FormatCountry formats an ISO country code into a clean Chinese name.
func FormatCountry(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		return "未知"
	}
	if zh, ok := countryNamesZH[code]; ok {
		return zh
	}
	return code
}

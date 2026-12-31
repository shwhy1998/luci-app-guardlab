//go:build ignore

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var execPaths = map[string]bool{
	"etc/init.d/guardlab":               true,
	"etc/hotplug.d/iface/96-guardlab":   true,
	"etc/uci-defaults/99-guardlab-init": true,
	"usr/bin/guardlab-ctl":              true,
}

// Keep the generated job pattern aligned with managedCronLine in guardlab-ctl.
// sed succeeds with empty output when the last managed line is removed.
const removeCronJob = `(
	cron=/etc/crontabs/root
	[ ! -L "$cron" ] || exit 1
	[ -e "$cron" ] || exit 0
	[ -f "$cron" ] || exit 1
	job='^(0|15) ([0-9]|1[0-9]|2[0-3]) [*] [*] [*] /usr/bin/guardlab-ctl sync >/dev/null 2>&1 # guardlab-auto-update'"$(printf '\r')"'?$'
	grep -Eq "$job" "$cron" || { [ "$?" -eq 1 ] && exit 0; exit 1; }
	tmp=$(mktemp "${cron%/*}/.guardlab-cron.XXXXXX") || exit 1
	trap 'rm -f "$tmp"' EXIT
	cp -p "$cron" "$tmp" &&
		sed -E -i "\%$job%d" "$tmp" &&
		mv -f "$tmp" "$cron" || exit 1
	/etc/init.d/cron reload >/dev/null 2>&1 || echo 'WARNING: cron reload failed during GuardLab uninstall' >&2
) || echo 'WARNING: could not remove GuardLab cron job' >&2`

func main() {
	var (
		stageDir = flag.String("stage", "", "staged rootfs directory")
		outPath  = flag.String("out", "", "output .apk path")
		pkgName  = flag.String("name", "luci-app-guardlab", "package name")
		pkgVer   = flag.String("version", "2.0.4-r1", "package version")
		pkgArch  = flag.String("arch", "x86_64", "package architecture")
		pkgDesc  = flag.String("desc", "OpenWrt 25.12 dual-layer WAN firewall and Nginx reverse-proxy guard", "package description")
		pkgLic   = flag.String("license", "MIT", "package license")
		depends  = flag.String("depends", "luci-base rpcd-mod-ucode ca-bundle nftables-json nginx", "space-separated dependencies")
	)
	flag.Parse()

	if *stageDir == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "usage: mkapk.go -stage <dir> -out <file.apk>")
		os.Exit(2)
	}

	now := time.Now().UTC().Truncate(time.Second)
	dataGzip, installedSize, fileCount, err := buildDataTarGz(*stageDir, now)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build data.tar.gz: %v\n", err)
		os.Exit(1)
	}

	dataSum := sha256.Sum256(dataGzip)
	dataHash := hex.EncodeToString(dataSum[:])

	var pkgInfo strings.Builder
	fmt.Fprintf(&pkgInfo, "pkgname = %s\n", *pkgName)
	fmt.Fprintf(&pkgInfo, "pkgver = %s\n", *pkgVer)
	fmt.Fprintf(&pkgInfo, "pkgdesc = %s\n", *pkgDesc)
	fmt.Fprintf(&pkgInfo, "builddate = %d\n", now.Unix())
	fmt.Fprintf(&pkgInfo, "packager = GuardLab\n")
	fmt.Fprintf(&pkgInfo, "size = %d\n", installedSize)
	fmt.Fprintf(&pkgInfo, "arch = %s\n", *pkgArch)
	fmt.Fprintf(&pkgInfo, "license = %s\n", *pkgLic)
	for _, dep := range strings.Fields(*depends) {
		fmt.Fprintf(&pkgInfo, "depend = %s\n", dep)
	}
	fmt.Fprintf(&pkgInfo, "datahash = %s\n", dataHash)

	postInstall := strings.Join([]string{
		"#!/bin/sh",
		"mkdir -p /etc/guardlab/feeds /var/run/guardlab",
		"if [ -x /etc/uci-defaults/99-guardlab-init ]; then",
		"\t/etc/uci-defaults/99-guardlab-init && rm -f /etc/uci-defaults/99-guardlab-init",
		"fi",
		"rm -f /tmp/luci-indexcache*",
		"rm -rf /tmp/luci-modulecache/",
		"/etc/init.d/rpcd restart >/dev/null 2>&1 || true",
		"if uci -q get guardlab.linkage.enabled >/dev/null 2>&1; then",
		"\techo 'WARNING: legacy guardlab.linkage.enabled detected; GuardLab V2 will not auto-reload or overwrite your config. Please migrate to V2 config manually.' >&2",
		"elif uci -q get guardlab.main >/dev/null 2>&1 && [ -x /etc/init.d/guardlab ]; then",
		"\t_gl_reload=0",
		"\t[ \"$(uci -q get guardlab.main.enabled 2>/dev/null)\" = \"1\" ] && _gl_reload=1",
		"\t_gl_lmode=\"$(uci -q get guardlab.linkage.mode 2>/dev/null || true)\"",
		"\tif [ -n \"$_gl_lmode\" ] && [ \"$_gl_lmode\" != \"off\" ]; then",
		"\t\t_gl_reload=1",
		"\tfi",
		"\tif [ \"$_gl_reload\" = \"0\" ]; then",
		"\t\tfor _gl_sec in $(uci -q show guardlab 2>/dev/null | sed -n \"s/^guardlab\\.\\([^.=]*\\)=site$/\\1/p\"); do",
		"\t\t\t[ \"$(uci -q get \"guardlab.${_gl_sec}.enabled\" 2>/dev/null)\" = \"1\" ] && _gl_reload=1 && break",
		"\t\tdone",
		"\tfi",
		"\tif [ \"$_gl_reload\" = \"1\" ]; then",
		"\t\t/etc/init.d/guardlab reload >/dev/null || echo 'WARNING: GuardLab reload failed. Check guardlab-ctl status and retry /etc/init.d/guardlab reload.' >&2",
		"\tfi",
		"fi",
		"exit 0",
		"",
	}, "\n")

	preDeinstall := strings.Join([]string{
		"#!/bin/sh",
		"if [ -x /usr/bin/guardlab-ctl ]; then",
		"\t/usr/bin/guardlab-ctl entry-recover >/dev/null 2>&1 || true",
		"fi",
		"if [ -x /etc/init.d/guardlab ]; then",
		"\t/etc/init.d/guardlab stop >/dev/null 2>&1 || true",
		"\t/etc/init.d/guardlab disable >/dev/null 2>&1 || true",
		"fi",
		removeCronJob,
		"_gl_nginx_removed=0",
		"if [ -f /etc/nginx/conf.d/guardlab.conf ]; then",
		"\t_gl_hdr=\"\"",
		"\tIFS= read -r _gl_hdr < /etc/nginx/conf.d/guardlab.conf || true",
		"\tif [ \"$_gl_hdr\" = \"# Managed by GuardLab V2. Do not edit manually.\" ]; then",
		"\t\trm -f /etc/nginx/conf.d/guardlab.conf",
		"\t\t_gl_nginx_removed=1",
		"\tfi",
		"fi",
		"if [ -f /etc/nginx/conf.d/guardlab-entry.locations ]; then",
		"\t_gl_hdr=\"\"",
		"\tIFS= read -r _gl_hdr < /etc/nginx/conf.d/guardlab-entry.locations || true",
		"\tcase \"$_gl_hdr\" in",
		"\t\t\"# Managed by GuardLab V2.\"*)",
		"\t\t\trm -f /etc/nginx/conf.d/guardlab-entry.locations",
		"\t\t\t_gl_nginx_removed=1",
		"\t\t\t;;",
		"\tesac",
		"fi",
		"if [ \"$_gl_nginx_removed\" = \"1\" ]; then",
		"\tnginx -t -c /etc/nginx/uci.conf -g \"daemon off;\" >/dev/null 2>&1 && /etc/init.d/nginx reload >/dev/null 2>&1 || echo 'WARNING: nginx check/reload failed during GuardLab uninstall' >&2",
		"fi",
		"exit 0",
		"",
	}, "\n")

	postDeinstall := strings.Join([]string{
		"#!/bin/sh",
		"rm -f /tmp/luci-indexcache*",
		"rm -rf /tmp/luci-modulecache/",
		"/etc/init.d/rpcd restart >/dev/null 2>&1 || true",
		"exit 0",
		"",
	}, "\n")

	ctrlEntries := []struct {
		name string
		mode int64
		body string
	}{
		{".PKGINFO", 0o644, pkgInfo.String()},
		{".post-install", 0o755, postInstall},
		{".post-upgrade", 0o755, postInstall},
		{".pre-deinstall", 0o755, preDeinstall},
		{".post-deinstall", 0o755, postDeinstall},
	}

	ctrlGzip, err := buildControlTarGz(ctrlEntries, now)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build control.tar.gz: %v\n", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir out: %v\n", err)
		os.Exit(1)
	}
	var apkBuf bytes.Buffer
	apkBuf.Write(ctrlGzip)
	apkBuf.Write(dataGzip)
	if err := os.WriteFile(*outPath, apkBuf.Bytes(), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write apk: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Built %s (%d files, %d bytes installed, %d bytes apk)\n", *outPath, fileCount, installedSize, apkBuf.Len())
}

func buildControlTarGz(entries []struct {
	name string
	mode int64
	body string
}, now time.Time) ([]byte, error) {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Size:     int64(len(e.body)),
			ModTime:  now,
			Typeflag: tar.TypeReg,
			Uname:    "root",
			Gname:    "root",
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	// Strip trailing 1024-byte EOF zero blocks for APK v2 concatenated stream compatibility
	tarBytes := raw.Bytes()
	if len(tarBytes) >= 1024 {
		tarBytes = tarBytes[:len(tarBytes)-1024]
	}
	var gz bytes.Buffer
	gw, err := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := gw.Write(tarBytes); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return gz.Bytes(), nil
}

func buildDataTarGz(stageDir string, now time.Time) ([]byte, int64, int, error) {
	var paths []string
	err := filepath.WalkDir(stageDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(stageDir, path)
		if err != nil || rel == "." {
			return err
		}
		paths = append(paths, rel)
		return nil
	})
	if err != nil {
		return nil, 0, 0, err
	}
	sort.Strings(paths)

	var gz bytes.Buffer
	gw, err := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	if err != nil {
		return nil, 0, 0, err
	}
	tw := tar.NewWriter(gw)
	var totalSize int64
	var fileCount int

	for _, rel := range paths {
		full := filepath.Join(stageDir, rel)
		info, err := os.Stat(full)
		if err != nil {
			return nil, 0, 0, err
		}
		tarName := filepath.ToSlash(rel)
		if info.IsDir() {
			hdr := &tar.Header{
				Name:     tarName + "/",
				Mode:     0o755,
				ModTime:  now,
				Typeflag: tar.TypeDir,
				Uname:    "root",
				Gname:    "root",
				Format:   tar.FormatPAX,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return nil, 0, 0, err
			}
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return nil, 0, 0, err
		}
		mode := int64(0o644)
		if execPaths[tarName] {
			mode = 0o755
		}
		sum := sha1.Sum(data)
		hdr := &tar.Header{
			Name:     tarName,
			Mode:     mode,
			Size:     int64(len(data)),
			ModTime:  now,
			Typeflag: tar.TypeReg,
			Uname:    "root",
			Gname:    "root",
			Format:   tar.FormatPAX,
			PAXRecords: map[string]string{
				"APK-TOOLS.checksum.SHA1": hex.EncodeToString(sum[:]),
			},
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, 0, 0, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, 0, 0, err
		}
		totalSize += int64(len(data))
		fileCount++
	}
	if err := tw.Close(); err != nil {
		return nil, 0, 0, err
	}
	if err := gw.Close(); err != nil {
		return nil, 0, 0, err
	}
	return gz.Bytes(), totalSize, fileCount, nil
}

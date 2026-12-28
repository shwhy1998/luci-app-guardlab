#!/bin/sh
set -eu

PKG_NAME="luci-app-guardlab"
PKG_VERSION="${PKG_VERSION:-0.1.2}"
PKG_RELEASE="${PKG_RELEASE:-1}"
PKG_ARCH="${PKG_ARCH:-x86_64}"
PKG_DESC="Lightweight OpenWrt 25.12 LuCI WAN inbound nftables firewall"
PKG_LICENSE="MIT"
PKG_DEPENDS="luci-base rpcd-mod-ucode ca-bundle"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$REPO_ROOT/build"
STAGE_DIR="$BUILD_DIR/apk-stage"
OUT_APK="$BUILD_DIR/${PKG_NAME}_${PKG_VERSION}-r${PKG_RELEASE}_${PKG_ARCH}.apk"

echo "[1/4] Preparing clean staging tree..."
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/usr/bin"
cp -R "$REPO_ROOT/rootfs/." "$STAGE_DIR/"

echo "[2/4] Cross-compiling guardlab-ctl (linux/amd64)..."
(
    cd "$REPO_ROOT/go"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
        go build -trimpath -ldflags="-s -w" -o "$STAGE_DIR/usr/bin/guardlab-ctl" ./cmd/guardlab-ctl
)

chmod 755 \
    "$STAGE_DIR/etc/init.d/guardlab" \
    "$STAGE_DIR/etc/hotplug.d/iface/96-guardlab" \
    "$STAGE_DIR/etc/uci-defaults/99-guardlab-init" \
    "$STAGE_DIR/usr/bin/guardlab-ctl"
chmod 644 \
    "$STAGE_DIR/etc/config/guardlab" \
    "$STAGE_DIR/lib/upgrade/keep.d/luci-app-guardlab" \
    "$STAGE_DIR/usr/share/rpcd/ucode/luci.guardlab" \
    "$STAGE_DIR/usr/share/luci/menu.d/luci-app-guardlab.json" \
    "$STAGE_DIR/usr/share/rpcd/acl.d/luci-app-guardlab.json" \
    "$STAGE_DIR/www/luci-static/resources/view/guardlab/main.js"

echo "[3/4] Running syntax checks..."
sh -n "$STAGE_DIR/etc/init.d/guardlab"
sh -n "$STAGE_DIR/etc/hotplug.d/iface/96-guardlab"
sh -n "$STAGE_DIR/etc/uci-defaults/99-guardlab-init"

echo "[4/4] Packaging APK..."
rm -f "$OUT_APK"
go run "$SCRIPT_DIR/mkapk.go" \
    -stage "$STAGE_DIR" \
    -out "$OUT_APK" \
    -name "$PKG_NAME" \
    -version "${PKG_VERSION}-r${PKG_RELEASE}" \
    -arch "$PKG_ARCH" \
    -desc "$PKG_DESC" \
    -license "$PKG_LICENSE" \
    -depends "$PKG_DEPENDS"

echo "Done: $OUT_APK"

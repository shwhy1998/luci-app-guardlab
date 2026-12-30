#!/bin/sh
set -eu

PKG_NAME="luci-app-guardlab"
PKG_VERSION="${PKG_VERSION:-2.0.1}"
PKG_RELEASE="${PKG_RELEASE:-1}"
PKG_ARCH="${PKG_ARCH:-x86_64}"
PKG_DESC="OpenWrt 25.12 dual-layer WAN firewall and Nginx reverse-proxy guard"
PKG_LICENSE="MIT"
PKG_DEPENDS="luci-base rpcd-mod-ucode ca-bundle nftables-json nginx"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$REPO_ROOT/build"
STAGE_DIR="$BUILD_DIR/apk-stage"
OUT_APK="$BUILD_DIR/${PKG_NAME}_${PKG_VERSION}-r${PKG_RELEASE}_${PKG_ARCH}.apk"
TMP_CHECK_DIR=""

cleanup() {
    if [ -n "$TMP_CHECK_DIR" ] && [ -d "$TMP_CHECK_DIR" ]; then
        rm -rf "$TMP_CHECK_DIR"
    fi
}
trap cleanup EXIT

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
    "$STAGE_DIR/usr/share/ucode/luci/controller/guardlab.uc" \
    "$STAGE_DIR/usr/share/luci/menu.d/luci-app-guardlab.json" \
    "$STAGE_DIR/usr/share/rpcd/acl.d/luci-app-guardlab.json"
find "$STAGE_DIR/www/luci-static/resources" -type f -name '*.js' -exec chmod 644 {} +

echo "[3/4] Running syntax checks..."
sh -n "$STAGE_DIR/etc/init.d/guardlab"
sh -n "$STAGE_DIR/etc/hotplug.d/iface/96-guardlab"
sh -n "$STAGE_DIR/etc/uci-defaults/99-guardlab-init"
TMP_CHECK_DIR="$(mktemp -d)"
if command -v node >/dev/null 2>&1; then
    find "$STAGE_DIR/www/luci-static/resources" -type f -name '*.js' > "$TMP_CHECK_DIR/js.list.raw"
    LC_ALL=C sort "$TMP_CHECK_DIR/js.list.raw" > "$TMP_CHECK_DIR/js.list"
    while IFS= read -r js_file; do
        [ -n "$js_file" ] || continue
        node --check "$js_file"
    done < "$TMP_CHECK_DIR/js.list"
fi
if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$STAGE_DIR/usr/share/luci/menu.d/luci-app-guardlab.json" >/dev/null
    python3 -m json.tool "$STAGE_DIR/usr/share/rpcd/acl.d/luci-app-guardlab.json" >/dev/null
fi
if command -v ucode >/dev/null 2>&1; then
    ucode -c -o "$TMP_CHECK_DIR/luci.guardlab.uc" "$STAGE_DIR/usr/share/rpcd/ucode/luci.guardlab"
    ucode -c -o "$TMP_CHECK_DIR/guardlab.uc" "$STAGE_DIR/usr/share/ucode/luci/controller/guardlab.uc"
fi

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

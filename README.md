# luci-app-guardlab

Lightweight OpenWrt 25.12 LuCI WAN inbound firewall powered by native `nftables` (`table inet guardlab`) and a zero-dependency Go helper (`guardlab-ctl`).

## Features
- **WAN Inbound Only**: Protects router `input` and `forward` chains on WAN interfaces (`ct state new` only), leaving `established,related` traffic, LAN outbound, DNSLab, and ProxyLab untouched.
- **Curated Threat Feeds**: Built-in low-false-positive feeds (FireHOL Level 1, Spamhaus DROP v4/v6, CINSscore) plus custom URLs, with proxy-aware sync, offline cache fallback, and exact IPv4/IPv6 CIDR interval merging.
- **GeoIP Inbound Control**: Off, Allowlist-only (e.g. `CN`), or Blocklist mode for IPv4 & IPv6, with optional port exemptions (e.g. IKEv2 `udp/500`, `udp/4500`).
- **Kernel-Level Anti-Scan**: `nftables` dynamic timeout sets automatically ban high-rate inbound scanners without userspace polling, with one-click unban in LuCI.
- **Allowlist & Blocklist**: Highest-priority permanent allowlist and manual blocklist (IPv4/IPv6 single IP or CIDR), plus automatic preservation of loopback, RFC1918/ULA, NDP, and DHCPv6.
- **100% Native LuCI**: Clean 3-tab interface (`Overview & Logs`, `Policy`, `Lists`) with standard Save & Apply flow.

## Installation (OpenWrt 25.12 x86_64)
Download the latest `.apk` from GitHub Releases and install:
```sh
apk add --allow-untrusted luci-app-guardlab_<version>-r1_x86_64.apk
```

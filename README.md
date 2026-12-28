# luci-app-guardlab

面向 OpenWrt / ImmortalWrt 25.12+（`x86_64` / `apk`）的轻量级 WAN 入站防火墙插件，基于原生 `nftables`（独立 `table inet guardlab`）与零外部依赖 Go 核心工具 `guardlab-ctl`，可与 `luci-app-dnslab` 和 `luci-app-proxylab` 无冲突共存。

## 核心特性

- **仅拦截 WAN 新建入站连接**：仅挂载于 WAN 接口的 `input` / `forward` 链（`ct state new`），不干扰已建立连接、局域网出站流量及 `fw4` / ProxyLab / DNSLab。
- **精简高信噪比威胁情报**：默认内置 **LittleJake 全量聚合**（聚合国内 USTC 与主流国际源，覆盖 IPv4 + IPv6）和 **Spamhaus DROPv6**，支持自定义纯文本订阅 URL，同步时优先走本地代理并自动回退直连，单源失败自动保留本地缓存，内置 IPv4/IPv6 CIDR 精确区间合并与内网/保留段过滤。
- **内核级动态防扫描**：纯 `nftables` 动态限速集合实现高频探测自动临时拉黑（默认 10 秒超 15 次封禁 1 小时），零后台进程、零日志轮询，支持一键解封或转入永久黑名单。
- **离线 GeoIP 归属地与区域策略**：内置纯 Go 零依赖 MMDB 解析器，自动同步 MaxMind `GeoLite2-Country.mmdb` 为动态封禁与拦截统计标注归属地区；同时支持按国家/地区配置入站放行或封禁策略。
- **完整安全护栏与端口豁免**：自动放行回环、RFC1918/ULA、IPv6 NDP/PMTU 与 DHCPv6；支持永久白名单（最高优先）、永久黑名单及业务端口豁免（如 `both/51798`、`udp/500`、`udp/4500`）。
- **100% 原生 LuCI 界面**：五页签布局（概览 / 防护策略 / 黑白名单 / 动态封禁 / 拦截统计），低频高级项折叠收纳，拦截统计按规则、来源地区与目标端口表格汇总。

## 安装

在 GitHub Releases 下载最新 `.apk` 后安装：

```sh
apk update && apk add --allow-untrusted ./luci-app-guardlab_*.apk
```

安装后默认处于停用状态，进入 LuCI **服务 → GuardLab → 防护策略** 启用并保存应用即可。

## 许可证

[MIT](./LICENSE)

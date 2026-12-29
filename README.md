# luci-app-guardlab

面向 OpenWrt / ImmortalWrt 25.12+（`x86_64` / `apk`）的轻量级 WAN 入站防火墙插件，基于原生 `nftables`（独立 `table inet guardlab`）与零外部依赖 Go 核心工具 `guardlab-ctl`，可与 `luci-app-dnslab` 和 `luci-app-proxylab` 无冲突共存。

## 核心特性

- **WAN 入站防护**：在连接跟踪前由 `raw_prerouting` 拦截畸形 TCP 报文及命中封禁规则的纯 SYN，再由 `input` / `forward` 对 WAN 入站的 `ct state new` 流量执行防护策略。局域网出站流量不受影响。
- **威胁情报**：默认订阅 LittleJake 全量聚合和 Spamhaus DROPv6，支持自定义纯文本订阅 URL。同步时优先走本地代理，失败后回退直连。订阅或 GeoIP 数据下载、校验失败时保留原有可用缓存。
- **内核级动态防扫描**：对未豁免的 WAN 新建入站流量按源 IP 限速。默认按每分钟 90 个包的速率补充令牌，允许突发 15 个包，超限封禁 1 小时。阈值和时间窗口用于换算速率，不按固定窗口计数。支持一键解封或转入永久黑名单。
- **离线 GeoIP 归属地与区域策略**：内置纯 Go 零依赖 MMDB 解析器，自动同步 MaxMind `GeoLite2-Country.mmdb` 为动态封禁与拦截统计标注归属地区；同时支持按国家/地区配置入站放行或封禁策略。
- **完整安全护栏与端口豁免**：自动放行回环、RFC1918/ULA、IPv6 NDP/PMTU 与 DHCPv6；支持永久白名单（最高优先）、永久黑名单及业务端口豁免（如 `both/51798`、`udp/500`、`udp/4500`）。
- **100% 原生 LuCI 界面**：五页签布局（概览 / 防护策略 / 黑白名单 / 动态封禁 / 拦截统计），低频高级项折叠收纳，拦截统计按规则、来源地区与目标端口表格汇总。

## 安装

在 GitHub Releases 下载最新 `.apk` 后安装：

```sh
apk update && apk add --allow-untrusted ./luci-app-guardlab_*.apk
```

安装后默认处于停用状态，进入 LuCI **服务 → GuardLab → 防护策略** 启用并保存应用即可。停用期间可手动同步缓存，GuardLab 不会应用防护规则。

## GeoIP 同步与排查

「仅放行指定国家」分别检查 IPv4 和 IPv6。若某个国家缺少可用的 IPv4 网段，GuardLab 会跳过整个 IPv4 地区限制，避免误拦允许访问的国家。IPv6 数据完整时仍按策略过滤，其他防护规则照常生效。总览会提示未生效的地址族。请检查两位国家代码，重新同步并应用后确认提示消失。

归属地数据库用于显示来源地区，与入站过滤使用的国家网段列表独立更新。更新失败时，「上次同步」会提示是否仍有可用旧库。

## 许可证

[MIT](./LICENSE)

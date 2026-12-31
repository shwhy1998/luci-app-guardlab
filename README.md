# luci-app-guardlab

面向 OpenWrt / ImmortalWrt 25.12+（`x86_64` / `apk`）的轻量级 WAN 入站防火墙、反向代理与 LuCI 管理入口插件。采用纯 Go 标准库核心工具 `guardlab-ctl`、独立 `table inet guardlab`、受管系统 Nginx 配置 `/etc/nginx/conf.d/guardlab.conf`、可选 `procd` 联动进程 `watch` 及 100% 原生 LuCI 五页签界面，可与 `luci-app-dnslab` 和 `luci-app-proxylab` 无冲突共存。

## 核心特性

- **WAN 入站防护**：在连接跟踪前由 `raw_prerouting`（`priority raw - 5`）拦截畸形 TCP 标志位扫描及命中黑名单、威胁情报和动态封禁的纯 SYN；再由 `input` / `forward`（`priority filter - 5`）对 WAN 新建入站连接执行防护策略，不干扰局域网出站流量。
- **威胁情报与离线 GeoIP**：默认订阅 LittleJake 全量聚合（V4+V6）与 Spamhaus DROPv6，支持自定义 HTTP(S) 订阅与每日定时同步；内置纯 Go MMDB 解析器读取 `GeoLite2-Country.mmdb` 提供中文地区识别；支持全局与按端口（`geo_rule`）双模式地区过滤。下载或校验失败时保留原有可用缓存。
- **防扫描与端口豁免**：仅统计 WAN 入站中未豁免且处于新建状态（`ct state new`）的 TCP 初始 SYN 和 UDP 包，ESP 不计入。同一源 IP 在统计周期内重复访问同一协议的同一目的端口只计一次，TCP 和 UDP 同号端口分开计数。每个源 IP 的两种协议共用一个令牌桶，超限后临时封禁。“触发次数”是突发上限，额度随时间恢复，并非滑动窗口内的固定次数上限。支持手动配置协议/端口豁免（如 `udp/500`、`udp/4500`、`both/51798`），以及自动豁免已确认生效的非局域网反向代理 TCP 端口（豁免仅跳过防扫描，不会自动解除已有封禁，黑名单、威胁情报和联动封禁仍生效）。
- **DDNS 直连反向代理**：单文件原子管理 `/etc/nginx/conf.d/guardlab.conf`，支持 HTTP/HTTPS 与 WebSocket、多域名/通配符、ACME 证书只读发现与配对校验、TLS 1.2/1.3 与 HTTP/2、未知 SNI 拒绝握手、命名 `@gl_https` 497→307 跳转（校验已配域名，保留路径编码、查询参数与端口）、三态访问范围（仅局域网 / 仅白名单 / 公开访问）、站点级限流与敏感路径探测拦截。统一按直连策略处理转发头（`X-Real-IP` / `X-Forwarded-For` 写 `$remote_addr`，`Host` / `X-Forwarded-Host` 写 `$http_host`，`X-Forwarded-Proto` 写 `$scheme`，`X-Forwarded-Port` 写 `$server_port`，清除客户端自带 `Forwarded`）。
- **实时联动封禁（可选）**：仅在联动开启时由 `procd` 托管单个 `guardlab-ctl watch` 进程（关闭时 0 常驻进程），通过 Unix socket 接收受限脱敏事件，支持敏感路径探测快封与异常状态码突发封禁。硬编码最高优先豁免回环、RFC1918/ULA、链路本地、永久白名单与路由器动态 WAN 公网 IP（防内网 DDNS 回流误封）。
- **受控 LuCI 管理入口**：通过原生 `/etc/config/nginx` 的 `_lan` 与 `_redirect2ssl` 管理监听地址、IPv6、HTTP/HTTPS、局域网限制与跳转（与反代站点端口双向隔离）。变更采用 90 秒设备端限时确认机制，超时、取消或未确认中断时自动恢复旧入口并核验。
- **100% 原生 LuCI 五页签**：**概览 / 反向代理 / 入站防护 / 安全事件 / 管理入口**，无自定义皮肤、无构建链。

## 安装与升级边界

> **重要**：GuardLab V2 为全新架构设计，**与 v0.1.x 不兼容**。不保留旧版 UCI 配置、旧 RPCD 方法或旧 CLI 兼容层，不提供跨版本自动迁移。

从 v0.1.x 切换时，请先备份所需信息、核实管理入口与恢复通道，**卸载旧包并确认无残留规则或同名反代文件后再全新安装 V2**（切换期间旧防护和反代会短暂中断）。

运行依赖：`luci-base`、`rpcd-mod-ucode`、`ca-bundle`、`nftables-json`、`nginx`（OpenWrt 25.12 默认解析为 `nginx-ssl` 并自动带入 `nginx-ssl-util`；兼容已安装 `nginx-full` 的环境）。「管理入口」页签依赖由 `luci-nginx` 托管 LuCI（本插件不会静默替换系统 `uhttpd`）。从 GitHub Releases 下载对应 `.apk` 后安装：

```sh
apk update && apk add --allow-untrusted ./luci-app-guardlab_*.apk
```

全新安装默认停用入站防火墙、站点列表为空且不修改现有 LuCI 管理入口。进入 LuCI **服务 → GuardLab** 按需配置站点、豁免、情报和联动后应用即可。

## 联动进程重启

启用实时联动后，升级或异常退出可能使 `watch` 重新创建日志套接字。若受管站点正使用该套接字，GuardLab 会校验系统 Nginx 配置，并请求主进程平滑重载，让新工作进程连接新套接字。平滑重载会重新读取整个 Nginx 配置。普通的联动配置刷新不会触发这一操作。

管理入口变更待确认、配置校验失败或重启过于频繁时，GuardLab 会跳过这次重载，保留事件接收服务。进程切换期间的日志无法补发。若系统日志出现 `nginx sender refresh failed`，请检查 Nginx 配置和管理入口状态。

## GeoIP 同步与排查

- 「仅允许指定地区」模式按 IPv4、IPv6 分别检查所选国家的网段缓存。若某一地址族缺少可用数据，GuardLab 会跳过该族的地区限制并在概览提示，避免误拦允许访问的地区；其余防护规则照常生效。
- 全局地区过滤与按端口地区规则（`geo_rule`）独立配置并在概览同行展示启用状态；公网端口放行仍由系统 `fw4` 管理。
- 归属地数据库（`GeoLite2-Country.mmdb`）用于展示封禁来源地区，与入站过滤使用的国家网段列表独立更新。

## 许可证

[MIT](./LICENSE)

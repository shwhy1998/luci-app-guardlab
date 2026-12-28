# Changelog

## v0.1.0 (2026-12-28)

### 新增
- 初版 `guardlab-ctl`（纯 Go 标准库，零外部依赖）：支持 IPv4/IPv6 CIDR 精确区间合并、威胁情报与 GeoIP 订阅缓存、纯 Go MMDB 离线地区查询（`GeoLite2-Country.mmdb`）、原子 `nftables` 规则生成与热重载。
- 独立 `table inet guardlab`：仅拦截 WAN 新建入站连接（自动通过 `ubus` 识别 `wan`/`wan6` 出口），内置回环/内网/NDP/DHCPv6 安全护栏、端口豁免与内核级动态防扫描。
- 默认精简双情报源：LittleJake 全量聚合（V4+V6）与 Spamhaus DROPv6，支持自定义 URL 与每日定时自动更新。
- 100% 原生 LuCI 五页签界面（概览、防护策略、黑白名单、动态封禁分页、拦截统计三表汇总）与 `rpcd` ucode 后端。
- OpenWrt 25.12 APK 打包脚本、纯 Go `mkapk.go` 与 GitHub Actions 自动构建发布工作流。

# Changelog

## v0.1.0 (Unreleased)

### 新增
- 初版 `guardlab-ctl`（纯 Go 标准库，支持 IPv4/IPv6 CIDR 精确区间合并、威胁情报与 GeoIP 订阅缓存、原子 `nftables` 生成与校验、实时状态与动态封禁管理）。
- 独立 `table inet guardlab`（仅拦 WAN 新建入站连接，自动豁免回环/内网/NDP/DHCPv6，支持端口豁免与内核级动态防扫描）。
- 100% 原生 LuCI 三页签界面（概览与日志、防护策略、黑白名单）及 `rpcd` ucode 后端。
- OpenWrt 25.12 APK 打包脚本、纯 Go `mkapk.go` 与 GitHub Actions 自动构建发布工作流。

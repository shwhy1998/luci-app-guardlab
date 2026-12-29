# Changelog

## v0.1.4 (2026-12-29)

### 修复
- GeoIP 仅放行模式按 IPv4、IPv6 分别检查所选国家的网段缓存。某一地址族缺少可用数据时，跳过该族的地区限制并在总览提示，避免误拦允许访问的地区。
- 同步结果和上次同步记录现在会提示归属地数据库更新失败、旧库回退或记录保存失败。自定义订阅下载报错时隐藏 URL。
- 修复使用制表符分隔的 UCI 配置段可能被忽略或混入其他段的问题。校验两位国家代码，配置读取失败时明确报错，避免误报停用或按默认配置同步。

## v0.1.3 (2026-12-28)

### 修复
- 将 `nftables` 规则应用改为分阶段低内存加载：先对轻量骨架执行 `nft -c` 校验，再建表与空集合，按每批 2,500 条分批写入区间与动态集合元素，全部就绪后再挂载规则链；中途失败自动清表，避免 1 GB 内存设备上重载数万条情报 CIDR 时触发内核 Slab 暴涨与 OOM。

## v0.1.2 (2026-12-28)

### 修改
- 升级时重载已启用的 GuardLab，保留动态封禁及剩余时间。
- LuCI 区分同步成功、使用旧缓存、无可用缓存和停用未应用，并提示重载失败。

### 修复
- 拒绝不完整的 HTTP 响应、超过 16 MiB 的下载、读取中断及地址族错配的 GeoIP 数据，避免覆盖有效缓存。
- 应用前复核启用状态，停止失败时保留统计并返回错误。手动封解与重载共用文件锁，获取锁失败时停止操作。
- 临时封禁转永久黑名单时，先保存并应用新规则，再清除临时记录。

## v0.1.1 (2026-12-28)

### 新增与优化
- **前置 `raw` 链防畸形扫描与黑名单 SYN 洪泛**：新增 `raw_prerouting`（`priority raw - 5`）与 `wan_raw`，在 `conntrack` 建表前直接丢弃畸形 TCP 标志位扫描（NULL / SYN+FIN / SYN+RST / XMAS）以及命中黑名单/威胁情报/动态封禁的纯 TCP SYN 洪泛，不干扰正常出站回包。
- **WAN/WAN6 热插拔自动重载**：新增 `/etc/hotplug.d/iface/96-guardlab`，解决 PPPoE 开机晚于 init 启动或断线重拨后规则未挂接的问题。
- **状态查询提速**：`apply` 成功后写入 `/var/run/guardlab/applied_counts.json`，`guardlab-ctl status` 优先读取实时计数，轮询耗时降至 ~0.01s 且与内核规则保持一致。
- **完整中文地区识别**：`mmdb.go` 优先使用简洁中文地名，未收录时自动读取 `GeoLite2-Country.mmdb` 内置 `zh-CN` 字段，全球国家/地区均显示中文（如 `PA` → `巴拿马`）。
- **并发与数据安全**：`sync`/`apply`/`stop` 引入 `/var/run/guardlab/guardlab.lock` 文件锁，`WriteAtomic` 改用唯一临时文件原子替换；`Country.mmdb` 下载覆盖前校验格式完整性；自定义订阅源按 URL 哈希隔离缓存。

### 修复
- **规则优先级调整**：威胁情报黑名单（`@feed_v4/v6`）现在对防扫描豁免端口同样生效，豁免端口仅跳过动态封禁与动态防扫描。
- **内核计数与防扫描丢包修复**：拆分 `limit rate` 日志规则与 `counter name ... drop` 规则（并拆出 `drop_scan_v4/v6` 辅助链），彻底消除双倍计数以及高并发扫描时限速日志截断 `drop` 的问题。
- **UCI 空订阅源解析修复**：LuCI 中取消勾选全部内置威胁源（或清空 GeoIP 国家）后不再静默回退到默认全选。
- **前端与 rpcd 交互完善**：`sync_and_apply` 失败时透传具体错误，重载/解封/永久拉黑按钮补齐 `res.ok` 校验、错误提示与防连点；`listDynamicEntries` 兼容 nftables JSON 浮点 `expires`。

## v0.1.0 (2026-12-28)

### 新增
- 初版 `guardlab-ctl`（纯 Go 标准库，零外部依赖）：支持 IPv4/IPv6 CIDR 精确区间合并、威胁情报与 GeoIP 订阅缓存、纯 Go MMDB 离线地区查询（`GeoLite2-Country.mmdb`）、原子 `nftables` 规则生成与热重载。
- 独立 `table inet guardlab`：仅拦截 WAN 新建入站连接（自动通过 `ubus` 识别 `wan`/`wan6` 出口），内置回环/内网/NDP/DHCPv6 安全护栏、端口豁免与内核级动态防扫描。
- 默认精简双情报源：LittleJake 全量聚合（V4+V6）与 Spamhaus DROPv6，支持自定义 URL 与每日定时自动更新。
- 100% 原生 LuCI 五页签界面（概览、防护策略、黑白名单、动态封禁分页、拦截统计三表汇总）与 `rpcd` ucode 后端。
- OpenWrt 25.12 APK 打包脚本、纯 Go `mkapk.go` 与 GitHub Actions 自动构建发布工作流。

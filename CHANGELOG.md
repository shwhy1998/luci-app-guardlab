# Changelog

## v2.0.6 (2026-12-31)

### 修复
- 修复 Linux 6.12 内核在同步或全量刷新超过 5 万条区间规则（情报源 + 地区策略）时，同一 nftables 事务内 `flush set` + `add element` 触发内核不可回收内存暴涨（~1.63 GB）导致 `nft apply failed: signal: killed` 甚至触发系统 OOM 的问题。
- 当待刷新前缀总量超过阈值时，改为按每批 16,000 条向未被引用的备用集合（`*_alt`）分批写入，再在同一原子事务内切换链引用并销毁旧槽位集合，实测 5.8 万条真实规则全量热切换峰值内核内存仅约 40 MB，且无规则空窗期。

## v2.0.5 (2026-12-31)

### 修复
- 修复启用实时联动时，升级或异常退出重启 `watch` 重新创建日志套接字后，Nginx 已连接的旧发送端丢失首条安全日志的问题。现在 `watch` 就绪前会校验受管配置并请求系统 Nginx 主进程平滑重载，使新工作进程连接到新套接字。
- 管理入口变更待确认、配置校验失败或重启过于频繁（30 秒内超过 3 次）时自动跳过重载并保留事件接收服务；普通的联动配置刷新不再触发额外重载。

## v2.0.4 (2026-12-31)

### 修复
- 修复防扫描将原生 ESP 等无端口协议计入扫描次数、导致来源 IP 被误封的问题。现在仅统计未豁免的 WAN 新建入站 TCP 初始 SYN 和 UDP 流量。
- 同一来源 IP 在统计周期内重复访问同一协议的同一目的端口只计一次，避免正常重试触发封禁。TCP 和 UDP 的同号端口分别计数，共用原有的限速和封禁阈值。
- 升级后即使配置未变，已启用防扫描的设备也会自动刷新规则。保留已有封禁，并同步更新 LuCI 中的阈值和统计周期说明。

## v2.0.3 (2026-12-30)

### 修复
- 修复从其他 LuCI 页面切回 GuardLab「反向代理 / 入站防护」时，`ui.tabs.initTabGroup` 延迟一帧触发的非激活页签 `cbi-tab-active` 事件误隐藏底部「保存并应用 / 保存 / 重置」操作栏的问题（预置已保存页签状态并拦截非激活页签迟到事件，同时在 `addFooter()` 中直接提取 `.cbi-page-actions` 节点）。

## v2.0.2 (2026-12-30)

### 修复
- TLS 监听的 `default_server` 增加 `error_page 400 497 = @gl_drop; location @gl_drop { return 444; }`，明文 HTTP 直接探测 HTTPS 端口时静默断连，不再回吐 Nginx 400 错误页泄露服务器指纹。
- 关闭强制跳转 HTTPS（`force_https=0`）的 TLS 站点同样将 `497` 导向 `@gl_drop` 静默断连 `444`（开启 `force_https=1` 时保持原有 `@gl_https` 307 跳转）。
- 优化 GitHub Release 发布工作流，自动提取对应版本 `CHANGELOG.md` 变更日志并附带 `SHA256SUMS.txt`。

## v2.0.1 (2026-12-30)

### 修复
- `init.d/guardlab` 的 `procd` `watch` 实例补充 `procd_set_param file "$CTL_BIN"`，确保 APK 升级执行 `reload` 时自动切换至新二进制，同时不影响防火墙规则且在普通配置重载时不误重启。
- 修复「反向代理」新增站点弹窗取消时未设置 `this.map.addedSection`（及复制站点清理 `self.map.addedSection`）导致残留无效空站点配置段的问题。
- 加固 MMDB 与证书解析边界：防止畸形 MMDB 触发 `node_count` / `dataStart` 的 `uint32` 溢出与超大容器预分配，限制证书/私钥必须为不超过 1 MiB 的常规文件（兼容 ACME 软链），并在 `entry.defaultValidateCert` 补齐 `CERT_NOT_YET_VALID` 校验。

## v2.0.0 (2026-12-30)

### 新增
- 反向代理单文件管理（`/etc/nginx/conf.d/guardlab.conf`）：支持 HTTP/HTTPS 与 WebSocket、多域名/通配符、ACME 证书只读发现与配对校验、TLS 1.2/1.3 与 HTTP/2、未知 SNI 拒绝握手、三态访问范围（仅局域网 / 仅白名单 / 公开访问）、固定 DDNS 直连转发头（覆盖 `X-Real-IP` / `X-Forwarded-For` 为 `$remote_addr` 并清除客户端 `Forwarded`）、站点级限流与敏感路径探测拦截。
- 实时联动守护 `guardlab-ctl watch`：支持探测快封与异常状态码突发封禁（关闭联动时 0 常驻进程），硬编码豁免回环、内网、白名单与动态 WAN 公网 IP 以防 NAT 回流误封。
- 受控 LuCI 管理入口：直接读写系统 `/etc/config/nginx` 的 `_lan` / `_redirect2ssl`（与反代端口双向隔离），引入 90 秒设备端限时确认与断电可恢复自动回滚机制。
- 按端口 GeoIP 规则（`geo_rule`）：支持针对指定协议/端口单独配置国家/地区允许或拒绝策略，与全局 GeoIP 独立共存。
- 100% 原生 LuCI 五页签界面：**概览 / 反向代理 / 入站防护 / 安全事件 / 管理入口**。

### 修改
- 后端重构为单一应用协调器（`reconcile`）按模块差异执行，拆分轻量分域 RPCD 接口与文件锁（`reconcile.lock` / `guardlab.lock` / `nginx.lock` / `sync.lock`）。
- 规则更新与订阅同步改为同盘暂存、按源原子发布，发布前复核 UCI 版本避免下载期间配置变更导致脏写；MMDB 跳过下载时保留上次成功时间；DROPv6 严格过滤 IPv4 条目。

### 移除
- 移除 v0.1.x 旧版 UCI 字段、旧 RPCD 方法与旧 CLI 兼容层。V2 不提供跨版本自动迁移；从 v0.1.x 切换须先卸载旧包并确认无残留后再全新安装，切换期间原有防护与反代会短暂中断。

### 修复
- HTTPS 497→307 跳转改由命名 `@gl_https` 校验已配置域名/通配符并保留路径编码、查询参数与端口，未匹配域名返回 444。
- GeoIP 全局与按端口允许集合强制重填并计入内存预算；刷新规则链后按历史集合差集 `destroy set` 清理失效 `gr_*` 集合；规则优先级变更计入防火墙哈希。
- 概览新增 `firewall.geo_rules_enabled` 同步展示按端口地区规则启用数；防护页拆分全局/按端口缺库告警、强制非空并以 LuCI 原生行内提示报错且保留草稿；`cmdFeeds` 缓存缺失或地址族不匹配时返回 `unavailable` 与零计数。
- 自定义订阅 URL 校验失败时隐藏地址与凭据，规范化时仅将协议名转为小写。
- `watch` 封禁队列改为取得 `guardlab.lock` 后再复核模式、站点、规则、豁免与截止时间，并取消剩余 TTL 的 60 秒下限，防止解封后旧任务复封。
- `ReconcileDeps.LockReconcile` 串行化 `state.json` 读写，`cmdStop` 先释放防火墙锁再通知 watch IPC。
- Go 定时同步与 APK 卸载钩子精确匹配 GuardLab crontab 任务，保留权限与其他任务并原子替换，拒绝改写符号链接。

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

'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require rpc';
'require poll';
'require dom';

var callStatus = rpc.declare({
	object: 'luci.guardlab',
	method: 'status',
	expect: {}
});

var callDynamicList = rpc.declare({
	object: 'luci.guardlab',
	method: 'dynamic_list',
	expect: { entries: [] }
});

var callLogs = rpc.declare({
	object: 'luci.guardlab',
	method: 'logs',
	params: [ 'limit' ],
	expect: { entries: [] }
});

var callSyncAndApply = rpc.declare({
	object: 'luci.guardlab',
	method: 'sync_and_apply',
	expect: {}
});

var callServiceAction = rpc.declare({
	object: 'luci.guardlab',
	method: 'service_action',
	params: [ 'action' ],
	expect: {}
});

var callUnban = rpc.declare({
	object: 'luci.guardlab',
	method: 'unban',
	params: [ 'ip' ],
	expect: {}
});

var callBanPermanent = rpc.declare({
	object: 'luci.guardlab',
	method: 'ban_permanent',
	params: [ 'ip' ],
	expect: {}
});

function fmtBytes(n) {
	n = Number(n || 0);
	if (n < 1024) return n + ' B';
	if (n < 1048576) return (n / 1024).toFixed(1) + ' KiB';
	if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MiB';
	return (n / 1073741824).toFixed(2) + ' GiB';
}

function fmtTimeout(sec) {
	sec = Number(sec || 0);
	if (sec <= 0) return '-';
	var h = Math.floor(sec / 3600);
	var m = Math.floor((sec % 3600) / 60);
	var s = sec % 60;
	if (h > 0) return h + 'h ' + m + 'm';
	if (m > 0) return m + 'm ' + s + 's';
	return s + 's';
}

var REASON_LABELS = {
	block: '黑名单',
	dynamic: '动态封禁',
	feed: '威胁订阅',
	geo: 'GeoIP',
	scan: '防扫描触发'
};

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('guardlab'),
			callStatus().catch(function() { return {}; }),
			callDynamicList().catch(function() { return []; }),
			callLogs(60).catch(function() { return []; })
		]);
	},

	render: function(data) {
		var statusBox = E('div');
		var dynBox = E('div');
		var logBox = E('div');
		var busy = false;

		function renderStatus(st) {
			st = st || {};
			var stats = st.stats || {};
			var runningBadge = st.active
				? E('span', { style: 'color:#15803d;font-weight:600;' }, '运行中')
				: E('span', { style: 'color:#b91c1c;font-weight:600;' }, st.enabled ? '未生效' : '已停用');

			var syncText = '尚未同步';
			if (st.last_sync && st.last_sync.time) {
				syncText = st.last_sync.time + (st.last_sync.ok ? '（成功）' : '（部分源失败，已保留缓存）');
			}

			var ifaces = (Array.isArray(st.wan_ifaces) && st.wan_ifaces.length)
				? st.wan_ifaces.join(', ')
				: '未检测到 WAN 接口';

			var rows = [
				[ '运行状态', [ runningBadge, ' · 版本 ', st.version || '-' ] ],
				[ '监控 WAN 接口', ifaces ],
				[ '规则规模', '威胁源 ' + ((st.feed_v4 || 0) + (st.feed_v6 || 0)) + ' 条 (V4 ' + (st.feed_v4 || 0) + ' / V6 ' + (st.feed_v6 || 0) + ') · GeoIP ' + ((st.geo_v4 || 0) + (st.geo_v6 || 0)) + ' 条 · 白/黑名单 ' + ((st.allow_v4 || 0) + (st.allow_v6 || 0)) + ' / ' + ((st.block_v4 || 0) + (st.block_v6 || 0)) ],
				[ '累计拦截', (stats.total_dropped_packets || 0) + ' 包（' + fmtBytes(stats.total_dropped_bytes || 0) + '）· 威胁 ' + (stats.feed_packets || 0) + ' / GeoIP ' + (stats.geo_packets || 0) + ' / 动态 ' + ((stats.dynamic_packets || 0) + (stats.scan_packets || 0)) + ' / 黑名单 ' + (stats.block_packets || 0) ],
				[ '上次订阅同步', syncText ]
			];

			var tbl = E('table', { 'class': 'table' }, rows.map(function(r) {
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', style: 'width:26%;font-weight:600;' }, r[0]),
					E('td', { 'class': 'td left' }, r[1])
				]);
			}));

			var syncBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-action',
				click: function() {
					if (busy) return;
					busy = true;
					ui.showModal('更新规则', [ E('p', { 'class': 'spinning' }, '正在同步威胁情报与 GeoIP 列表并应用规则…') ]);
					callSyncAndApply().then(function(res) {
						ui.hideModal();
						ui.addNotification(null, E('p', res && res.ok ? '规则同步并应用成功' : '部分源同步失败，已保留本地缓存'), res && res.ok ? 'info' : 'warning');
						return refreshAll();
					}).catch(function(err) {
						ui.hideModal();
						ui.addNotification(null, E('p', '同步失败：' + (err.message || err)), 'error');
					}).finally(function() { busy = false; });
				}
			}, '立即同步并应用');

			var reloadBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-neutral',
				style: 'margin-left:8px;',
				click: function() {
					if (busy) return;
					busy = true;
					callServiceAction('reload').then(function() {
						ui.addNotification(null, E('p', '防火墙规则已重载'), 'info');
						return refreshAll();
					}).catch(function(err) {
						ui.addNotification(null, E('p', '重载失败：' + (err.message || err)), 'error');
					}).finally(function() { busy = false; });
				}
			}, '重载规则');

			dom.content(statusBox, [
				tbl,
				E('div', { style: 'margin:10px 0 16px;' }, [ syncBtn, reloadBtn ])
			]);
		}

		function renderDynamic(entries) {
			entries = Array.isArray(entries) ? entries : [];
			var header = E('h4', {}, '当前动态封禁（' + entries.length + '）');
			if (!entries.length) {
				dom.content(dynBox, [ header, E('p', { style: 'color:#666;' }, '当前无动态封禁记录。') ]);
				return;
			}
			var tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, '源 IP'),
					E('th', { 'class': 'th' }, '协议族'),
					E('th', { 'class': 'th' }, '剩余时长'),
					E('th', { 'class': 'th right' }, '操作')
				])
			].concat(entries.map(function(item) {
				var unbanBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-neutral',
					click: function() {
						callUnban(item.ip).then(function() {
							ui.addNotification(null, E('p', '已解封 ' + item.ip), 'info');
							return refreshAll();
						});
					}
				}, '解封');

				var permBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-remove',
					style: 'margin-left:6px;',
					click: function() {
						callBanPermanent(item.ip).then(function() {
							ui.addNotification(null, E('p', '已将 ' + item.ip + ' 加入永久黑名单'), 'info');
							return refreshAll();
						});
					}
				}, '永久拉黑');

				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, item.ip),
					E('td', { 'class': 'td' }, item.family === 'ipv6' ? 'IPv6' : 'IPv4'),
					E('td', { 'class': 'td' }, fmtTimeout(item.expires_sec)),
					E('td', { 'class': 'td right' }, [ unbanBtn, permBtn ])
				]);
			})));
			dom.content(dynBox, [ header, tbl ]);
		}

		function renderLogs(entries) {
			entries = Array.isArray(entries) ? entries : [];
			var header = E('h4', { style: 'margin-top:16px;' }, '最近拦截日志（最多 60 条，限速采样）');
			if (!entries.length) {
				dom.content(logBox, [ header, E('p', { style: 'color:#666;' }, '暂无拦截日志。') ]);
				return;
			}
			var tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, '时间'),
					E('th', { 'class': 'th' }, '触发规则'),
					E('th', { 'class': 'th' }, '源 IP'),
					E('th', { 'class': 'th' }, '协议 / 目标端口')
				])
			].concat(entries.map(function(e) {
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, e.time || '-'),
					E('td', { 'class': 'td' }, REASON_LABELS[e.reason] || e.reason || '-'),
					E('td', { 'class': 'td' }, e.src || '-'),
					E('td', { 'class': 'td' }, (e.proto || '-') + (e.dpt ? (' / ' + e.dpt) : ''))
				]);
			})));
			dom.content(logBox, [ header, tbl ]);
		}

		function refreshAll() {
			return Promise.all([
				callStatus().catch(function() { return {}; }),
				callDynamicList().catch(function() { return []; }),
				callLogs(60).catch(function() { return []; })
			]).then(function(res) {
				renderStatus(res[0]);
				renderDynamic(res[1]);
				renderLogs(res[2]);
			});
		}

		renderStatus(data[1]);
		renderDynamic(data[2]);
		renderLogs(data[3]);

		poll.add(function() {
			if (!busy) return refreshAll();
		}, 15);

		var m = new form.Map('guardlab', 'GuardLab', '轻量级 WAN 入站防护（独立 table inet guardlab，仅拦截 WAN 新建入站连接，不影响已建立连接与 ProxyLab / DNSLab）。');
		var s = m.section(form.NamedSection, 'main', 'guardlab');
		s.addremove = false;
		s.anonymous = false;

		s.tab('overview', '概览与日志');
		s.tab('policy', '防护策略');
		s.tab('lists', '黑白名单');

		var ov = s.taboption('overview', form.DummyValue, '_overview');
		ov.rawhtml = true;
		ov.render = function() {
			return E('div', {}, [ statusBox, dynBox, logBox ]);
		};

		// Policy Tab
		var o;
		o = s.taboption('policy', form.Flag, 'enabled', '启用 GuardLab');
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('policy', form.DynamicList, 'wan_ifaces', 'WAN 接口（可选）', '留空自动识别默认路由出口（如 pppoe-wan）。');
		o.placeholder = 'pppoe-wan';

		o = s.taboption('policy', form.MultiValue, 'feeds', '威胁情报订阅', '精选低误杀源，自动合并去重并过滤内网/保留段。');
		o.value('firehol_level1', 'FireHOL Level 1（综合高危 IP）');
		o.value('spamhaus_drop', 'Spamhaus DROP（IPv4）');
		o.value('spamhaus_dropv6', 'Spamhaus DROPv6（IPv6）');
		o.value('cinsscore', 'CINSscore Badguys（活跃扫描源）');
		o.value('blocklist_de', 'Blocklist.de All（暴力破解源）');

		o = s.taboption('policy', form.DynamicList, 'custom_feeds', '自定义订阅 URL', '支持每行一个 IP/CIDR 的纯文本 HTTP/HTTPS 列表。');
		o.placeholder = 'https://example.com/blocklist.txt';

		o = s.taboption('policy', form.ListValue, 'geoip_mode', 'GeoIP 入站策略', '按国家/地区过滤 WAN 新建入站连接（IPv4 + IPv6）。');
		o.value('off', '关闭');
		o.value('allow', '仅放行指定国家（推荐：仅 CN）');
		o.value('block', '封禁指定国家');
		o.default = 'off';

		o = s.taboption('policy', form.DynamicList, 'geoip_countries', '国家代码（ISO-2）', '两位国家代码，例如 CN、HK、US。');
		o.depends('geoip_mode', 'allow');
		o.depends('geoip_mode', 'block');
		o.placeholder = 'CN';

		o = s.taboption('policy', form.DynamicList, 'exempt_ports', '豁免端口（跳过威胁源/GeoIP/防扫描）', '格式：udp/500、udp/4500、tcp/51798 或 both/51798。建议对 IKEv2 回家端口配置豁免。');
		o.placeholder = 'udp/500';

		o = s.taboption('policy', form.Flag, 'antiscan_enabled', '启用内核级动态防扫描', '高频探测未开放端口时自动临时拉黑。');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('policy', form.Value, 'antiscan_threshold', '触发阈值（新建连接数）');
		o.depends('antiscan_enabled', '1');
		o.datatype = 'range(3,1000)';
		o.default = '15';

		o = s.taboption('policy', form.Value, 'antiscan_window', '统计窗口（秒）');
		o.depends('antiscan_enabled', '1');
		o.datatype = 'range(1,300)';
		o.default = '10';

		o = s.taboption('policy', form.Value, 'antiscan_ban_timeout', '动态封禁时长（秒）');
		o.depends('antiscan_enabled', '1');
		o.datatype = 'range(60,604800)';
		o.default = '3600';

		o = s.taboption('policy', form.Flag, 'log_enabled', '记录拦截日志（限速采样）');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('policy', form.Value, 'log_rate', '日志限速', '例如 5/minute、10/minute。');
		o.depends('log_enabled', '1');
		o.default = '5/minute';

		o = s.taboption('policy', form.Flag, 'auto_update', '每日自动更新订阅');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('policy', form.Value, 'update_hour', '自动更新小时（0–23）', '在该小时的 15 分自动同步并应用规则。');
		o.depends('auto_update', '1');
		o.datatype = 'range(0,23)';
		o.default = '4';

		// Lists Tab
		o = s.taboption('lists', form.DynamicList, 'allowlist', '永久白名单（最高优先）', '支持 IPv4 / IPv6 单 IP 或 CIDR，永远优先放行。');
		o.placeholder = '1.2.3.4 或 240e::/20';

		o = s.taboption('lists', form.DynamicList, 'blocklist', '永久黑名单', '支持 IPv4 / IPv6 单 IP 或 CIDR，无条件丢弃 WAN 入站。');
		o.placeholder = '203.0.113.0/24';

		return m.render();
	}
});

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
	expect: {}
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

var REASON_LABELS = {
	block: '永久黑名单',
	dynamic: '动态封禁',
	feed: '威胁情报订阅',
	geo: 'GeoIP 区域过滤',
	scan: '防扫描触发'
};

var MONO_STYLE = 'font-variant-numeric:tabular-nums;';

function fmtBytes(n) {
	n = Number(n || 0);
	if (n < 1024) return n + ' B';
	if (n < 1048576) return (n / 1024).toFixed(1) + ' KiB';
	if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MiB';
	return (n / 1073741824).toFixed(2) + ' GiB';
}

function fmtNum(n) {
	return Number(n || 0).toLocaleString('en-US');
}

function syncSummary(report) {
	var sources = report && Array.isArray(report.sources) ? report.sources : [];
	var feeds = sources.filter(function(s) { return s.id !== 'mmdb' && s.id !== 'sync_report'; });
	var cached = feeds.filter(function(s) { return s.cached; }).length;
	var failed = feeds.filter(function(s) { return !s.ok && !s.cached; }).length;
	var parts = [];
	if (failed) parts.push(failed + ' 个源同步失败且无可用缓存');
	if (cached) parts.push(cached + ' 个源更新失败，已使用旧缓存');
	sources.forEach(function(s) {
		if (s.id === 'mmdb' && !s.ok)
			parts.push(s.cached ? '归属地数据库更新失败，已使用旧库' : '归属地数据库更新失败且无可用旧库');
		if (s.id === 'sync_report' && !s.ok)
			parts.push('本次同步记录保存失败');
	});
	if (!parts.length) parts.push(report && report.ok ? '同步成功' : '同步失败');
	return { text: parts.join('，'), warning: sources.some(function(s) { return s.cached; }) };
}

function fmtTimeout(sec) {
	sec = Number(sec || 0);
	if (sec <= 0) return '-';
	var h = Math.floor(sec / 3600);
	var m = Math.floor((sec % 3600) / 60);
	var s = sec % 60;
	if (h > 0) return h + ' 小时 ' + m + ' 分';
	if (m > 0) return m + ' 分 ' + s + ' 秒';
	return s + ' 秒';
}

function kvRow(label, content) {
	var cells = Array.isArray(content) ? content : [ content ];
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', style: 'width:28%;' }, label),
		E('td', { 'class': 'td left' }, cells)
	]);
}

function stripNestedMapStyle(node) {
	if (!node) return node;
	node.style.marginTop = '0';
	node.style.paddingTop = '0';
	return node;
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('guardlab'),
			callStatus().catch(function() { return {}; }),
			callDynamicList().catch(function() { return []; }),
			callLogs(200).catch(function() { return {}; })
		]);
	},

	handleSave: function(ev) {
		var maps = this._maps || [];
		return maps.reduce(function(p, m) {
			return p.then(function() { return m.save(null, true); });
		}, Promise.resolve());
	},

	handleSaveApply: function(ev, mode) {
		var self = this;
		return this.handleSave(ev).then(function() {
			return ui.changes.apply(mode == '0');
		}).then(function() {
			return callServiceAction('reload').then(function(res) {
				if (!res || !res.ok)
					ui.addNotification(null, E('p', '配置已保存，但 GuardLab 重载失败，请检查服务状态。'), 'danger');
			}, function() {
				ui.addNotification(null, E('p', '配置已保存，但无法确认 GuardLab 重载结果，请检查服务状态。'), 'danger');
			});
		}).then(function() {
			if (self._refresh) return self._refresh();
		});
	},

	handleReset: function() {
		var maps = this._maps || [];
		return maps.reduce(function(p, m) {
			return p.then(function() { return m.reset(); });
		}, Promise.resolve());
	},

	render: function(data) {
		var self = this;
		var statusBox = E('div');
		var dynBox = E('div');
		var logBox = E('div');
		var busy = false;
		var dynPage = 1;
		var DYN_PAGE_SIZE = 10;
		var lastStatus = data[1] || {};
		var lastDyn = Array.isArray(data[2]) ? data[2] : [];
		var lastLogs = data[3] || {};

		function syncFooterVisibility(activeTab) {
			window.requestAnimationFrame(function() {
				var actions = document.querySelector('.cbi-page-actions');
				if (actions)
					actions.style.display = (activeTab === 'policy' || activeTab === 'lists') ? '' : 'none';
			});
		}

		var syncBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-action',
			click: function() {
				if (busy) return;
				busy = true;
				syncBtn.disabled = true;
				reloadBtn.disabled = true;
				syncBtn.textContent = '同步中…';
				callSyncAndApply().then(function(res) {
					var summary = syncSummary(res && res.sync);
					var message = summary.text;
					if (res && res.apply === null)
						message += '。GuardLab 已停用，未应用规则';
					else if (res && res.apply)
						message += res.apply.ok ? '。规则已应用' : '。规则应用失败';
					ui.addNotification(null, E('p', message + '。'),
						!res || !res.ok ? 'danger' : summary.warning ? 'warning' : 'info');
				}).catch(function() {
					ui.addNotification(null, E('p', '未能获取同步结果，请检查上次同步记录和服务状态。'), 'danger');
				}).finally(function() {
					busy = false;
					syncBtn.disabled = false;
					reloadBtn.disabled = false;
					syncBtn.textContent = '立即同步并应用';
					refreshAll();
				});
			}
		}, '立即同步并应用');

		var reloadBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() {
				if (busy) return;
				busy = true;
				syncBtn.disabled = true;
				reloadBtn.disabled = true;
				reloadBtn.textContent = '重载中…';
				callServiceAction('reload').then(function(res) {
					if (res && res.ok)
						ui.addNotification(null, E('p', '防火墙规则已重载。'), 'info');
					else
						ui.addNotification(null, E('p', '重载失败：' + ((res && (res.error || res.output)) || '未知错误')), 'danger');
				}).catch(function(err) {
					ui.addNotification(null, E('p', '重载失败：' + String(err)), 'danger');
				}).finally(function() {
					busy = false;
					syncBtn.disabled = false;
					reloadBtn.disabled = false;
					reloadBtn.textContent = '重载规则';
					refreshAll();
				});
			}
		}, '重载规则');

		function renderStatus(st) {
			st = st || {};
			lastStatus = st;
			if (!st.ok) {
				var error = st.error === 'read GuardLab config failed'
					? 'GuardLab 配置读取失败，请检查防护策略设置。'
					: 'GuardLab 状态读取失败，请稍后重试。';
				dom.content(statusBox, [ E('p', { role: 'alert' }, error) ]);
				return;
			}
			var stats = st.stats || {};
			var statusBadge = st.active
				? E('strong', { style: 'color:#15803d;' }, '运行中')
				: E('strong', { style: 'color:#b91c1c;' }, st.enabled ? '未生效' : '已停用');

			var ifaces = (Array.isArray(st.wan_ifaces) && st.wan_ifaces.length)
				? st.wan_ifaces.join(', ')
				: '未检测到 WAN 接口';

			var feedTotal = (st.feed_v4 || 0) + (st.feed_v6 || 0);
			var ruleParts = [ '威胁源 ' + fmtNum(feedTotal) + ' 条（IPv4 ' + fmtNum(st.feed_v4 || 0) + ' / IPv6 ' + fmtNum(st.feed_v6 || 0) + '）' ];
			var geoTotal = (st.geo_v4 || 0) + (st.geo_v6 || 0);
			if (geoTotal > 0) ruleParts.push('GeoIP ' + fmtNum(geoTotal) + ' 条');
			if (st.active && st.geoip_mode === 'allow') {
				var missing = [];
				if (st.geo_v4 === 0) missing.push('IPv4');
				if (st.geo_v6 === 0) missing.push('IPv6');
				if (missing.length)
					ruleParts.push(missing.join(' 和 ') + ' 未启用地区限制，请检查所选地区的缓存是否完整');
			}
			var allowTotal = (st.allow_v4 || 0) + (st.allow_v6 || 0);
			var blockTotal = (st.block_v4 || 0) + (st.block_v6 || 0);
			if (allowTotal > 0 || blockTotal > 0)
				ruleParts.push('白/黑名单 ' + allowTotal + ' / ' + blockTotal);

			var syncText = '尚未同步';
			if (st.last_sync && st.last_sync.time) {
				syncText = st.last_sync.time + '（' + syncSummary(st.last_sync).text + '）';
			}

			var rows = [
				kvRow('服务状态', [ statusBadge, document.createTextNode(' · v' + (st.version || '0.1.3')) ]),
				kvRow('监控接口', E('span', { style: MONO_STYLE }, ifaces)),
				kvRow('规则规模', ruleParts.join(' · ')),
				kvRow('累计拦截', fmtNum(stats.total_dropped_packets || 0) + ' 包（' + fmtBytes(stats.total_dropped_bytes || 0) + '）· 动态封禁 ' + (st.dynamic_count || 0) + ' 个 IP'),
				kvRow('上次同步', E('span', { style: MONO_STYLE }, syncText)),
				kvRow('快捷操作', E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:8px;' }, [ syncBtn, reloadBtn ]))
			];

			dom.content(statusBox, [ E('table', { 'class': 'table' }, rows) ]);
		}

		function renderDynamic(entries) {
			entries = Array.isArray(entries) ? entries : [];
			lastDyn = entries;
			var totalPages = Math.max(1, Math.ceil(entries.length / DYN_PAGE_SIZE));
			if (dynPage > totalPages) dynPage = totalPages;
			var start = (dynPage - 1) * DYN_PAGE_SIZE;
			var slice = entries.slice(start, start + DYN_PAGE_SIZE);

			var title = E('h3', { style: 'margin-top:0;' }, '动态封禁（' + entries.length + '）');
			if (!entries.length) {
				dom.content(dynBox, [ title, E('p', { style: 'color:#666;' }, '当前无动态封禁记录。') ]);
				return;
			}

			var tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, '源 IP'),
					E('th', { 'class': 'th' }, '地区'),
					E('th', { 'class': 'th' }, '协议族'),
					E('th', { 'class': 'th' }, '剩余时长'),
					E('th', { 'class': 'th right' }, '操作')
				])
			].concat(slice.map(function(item) {
				var unbanBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-neutral',
					click: function() {
						unbanBtn.disabled = true;
						permBtn.disabled = true;
						callUnban(item.ip).then(function(res) {
							if (res && res.ok)
								ui.addNotification(null, E('p', '已解封 ' + item.ip), 'info');
							else
								ui.addNotification(null, E('p', '解封失败：' + ((res && res.error) || '未知错误')), 'danger');
							return refreshAll();
						}).catch(function(err) {
							ui.addNotification(null, E('p', '解封异常：' + String(err)), 'danger');
							unbanBtn.disabled = false;
							permBtn.disabled = false;
						});
					}
				}, '解封');

				var permBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-remove',
					style: 'margin-left:6px;',
					click: function() {
						unbanBtn.disabled = true;
						permBtn.disabled = true;
						callBanPermanent(item.ip).then(function(res) {
							if (res && res.ok && res.warning)
								ui.addNotification(null, E('p', res.warning), 'warning');
							else if (res && res.ok)
								ui.addNotification(null, E('p', '已将 ' + item.ip + ' 加入永久黑名单'), 'info');
							else
								ui.addNotification(null, E('p', '拉黑失败：' + ((res && res.error) || '未知错误')), 'danger');
							return refreshAll();
						}).catch(function(err) {
							ui.addNotification(null, E('p', '拉黑异常：' + String(err)), 'danger');
							unbanBtn.disabled = false;
							permBtn.disabled = false;
						});
					}
				}, '永久拉黑');

				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', style: MONO_STYLE }, item.ip),
					E('td', { 'class': 'td' }, item.country || '未知'),
					E('td', { 'class': 'td' }, item.family === 'ipv6' ? 'IPv6' : 'IPv4'),
					E('td', { 'class': 'td', style: 'font-variant-numeric:tabular-nums;' }, fmtTimeout(item.expires_sec)),
					E('td', { 'class': 'td right' }, [ unbanBtn, permBtn ])
				]);
			})));

			var children = [ title, tbl ];
			if (totalPages > 1) {
				var prevBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-neutral',
					disabled: dynPage <= 1 ? 'disabled' : null,
					click: function() { if (dynPage > 1) { dynPage--; renderDynamic(lastDyn); } }
				}, '上一页');
				var nextBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-neutral',
					disabled: dynPage >= totalPages ? 'disabled' : null,
					click: function() { if (dynPage < totalPages) { dynPage++; renderDynamic(lastDyn); } }
				}, '下一页');
				children.push(E('div', { style: 'margin-top:10px;display:flex;align-items:center;gap:10px;' }, [
					prevBtn,
					E('span', { style: 'font-variant-numeric:tabular-nums;' }, '第 ' + dynPage + ' / ' + totalPages + ' 页'),
					nextBtn
				]));
			}

			dom.content(dynBox, children);
		}

		function renderLogs(logData, st) {
			logData = logData || {};
			lastLogs = logData;
			st = st || lastStatus || {};
			var stats = st.stats || {};

			var reasonMap = {};
			(Array.isArray(logData.by_reason) ? logData.by_reason : []).forEach(function(r) {
				reasonMap[r.reason] = r;
			});

			var ruleRows = [
				{ key: 'feed', pkts: stats.feed_packets || 0 },
				{ key: 'geo', pkts: stats.geo_packets || 0 },
				{ key: 'scan', pkts: stats.scan_packets || 0 },
				{ key: 'dynamic', pkts: stats.dynamic_packets || 0 },
				{ key: 'block', pkts: stats.block_packets || 0 }
			];

			var ruleSection = E('div', { 'class': 'cbi-section', style: 'margin-top:0;margin-bottom:20px;' }, [
				E('h3', { style: 'margin-top:0;' }, '按规则分类'),
				E('div', { 'class': 'cbi-section-descr' }, '内核计数器实时累加；日志采样 ' + fmtNum(logData.total_events || 0) + ' 次，涉及 ' + fmtNum(logData.unique_ips || 0) + ' 个独立源 IP。'),
				E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, '触发规则'),
						E('th', { 'class': 'th' }, '内核拦截包数'),
						E('th', { 'class': 'th' }, '采样次数'),
						E('th', { 'class': 'th' }, '独立 IP'),
						E('th', { 'class': 'th' }, '最近命中')
					])
				].concat(ruleRows.map(function(row) {
					var m = reasonMap[row.key] || {};
					return E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, REASON_LABELS[row.key] || row.key),
						E('td', { 'class': 'td', style: MONO_STYLE }, st.ok ? fmtNum(row.pkts) : '—'),
						E('td', { 'class': 'td', style: MONO_STYLE }, fmtNum(m.count || 0)),
						E('td', { 'class': 'td', style: MONO_STYLE }, fmtNum(m.unique_ips || 0)),
						E('td', { 'class': 'td', style: MONO_STYLE }, m.last_time || '-')
					]);
				})))
			]);

			var countries = Array.isArray(logData.by_country) ? logData.by_country : [];
			var countrySection = E('div', { 'class': 'cbi-section', style: 'margin-bottom:20px;' }, [
				E('h3', {}, '来源地区排行（Top 15）'),
				!countries.length
					? E('p', { style: 'color:#666;' }, '暂无来源地区采样数据。')
					: E('table', { 'class': 'table' }, [
						E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, '地区'),
							E('th', { 'class': 'th' }, '采样次数'),
							E('th', { 'class': 'th' }, '独立 IP'),
							E('th', { 'class': 'th' }, '最近命中')
						])
					].concat(countries.map(function(c) {
						return E('tr', { 'class': 'tr' }, [
							E('td', { 'class': 'td' }, c.country || '未知'),
							E('td', { 'class': 'td', style: MONO_STYLE }, fmtNum(c.count || 0)),
							E('td', { 'class': 'td', style: MONO_STYLE }, fmtNum(c.unique_ips || 0)),
							E('td', { 'class': 'td', style: MONO_STYLE }, c.last_time || '-')
						]);
					})))
			]);

			var ports = Array.isArray(logData.by_port) ? logData.by_port : [];
			var portSection = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '目标端口排行（Top 15）'),
				!ports.length
					? E('p', { style: 'color:#666;' }, '暂无端口采样数据。')
					: E('table', { 'class': 'table' }, [
						E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, '协议'),
							E('th', { 'class': 'th' }, '端口'),
							E('th', { 'class': 'th' }, '采样次数'),
							E('th', { 'class': 'th' }, '独立 IP'),
							E('th', { 'class': 'th' }, '最近命中')
						])
					].concat(ports.map(function(p) {
						return E('tr', { 'class': 'tr' }, [
							E('td', { 'class': 'td' }, p.proto || '-'),
							E('td', { 'class': 'td', style: MONO_STYLE }, p.port || '-'),
							E('td', { 'class': 'td', style: MONO_STYLE }, fmtNum(p.count || 0)),
							E('td', { 'class': 'td', style: MONO_STYLE }, fmtNum(p.unique_ips || 0)),
							E('td', { 'class': 'td', style: MONO_STYLE }, p.last_time || '-')
						]);
					})))
			]);

			dom.content(logBox, [ ruleSection, countrySection, portSection ]);
		}

		function refreshAll() {
			return Promise.all([
				callStatus().catch(function() { return {}; }),
				callDynamicList().catch(function() { return []; }),
				callLogs(200).catch(function() { return {}; })
			]).then(function(res) {
				renderStatus(res[0]);
				renderDynamic(res[1]);
				renderLogs(res[2], res[0]);
			});
		}
		this._refresh = refreshAll;

		// Policy Map (high-frequency options + collapsible advanced options)
		var policyMap = new form.Map('guardlab');
		var ps = policyMap.section(form.NamedSection, 'main', 'guardlab', '防护策略',
			'修改后点击底部“保存并应用”立即生效。');
		ps.addremove = false;
		ps.anonymous = false;

		var o;
		o = ps.option(form.Flag, 'enabled', '启用 GuardLab');
		o.default = '0';
		o.rmempty = false;

		function addFeedFlag(id, title, desc) {
			var f = ps.option(form.Flag, '_feed_' + id, title, desc);
			f.rmempty = false;
			f.cfgvalue = function(section_id) {
				var cur = uci.get('guardlab', section_id, 'feeds');
				if (!Array.isArray(cur)) cur = cur ? [ cur ] : [];
				return cur.indexOf(id) !== -1 ? '1' : '0';
			};
			f.write = function(section_id, value) {
				var cur = uci.get('guardlab', section_id, 'feeds');
				if (!Array.isArray(cur)) cur = cur ? [ cur ] : [];
				var next = cur.filter(function(x) { return x !== id; });
				if (value === '1') next.push(id);
				uci.set('guardlab', section_id, 'feeds', next);
			};
			f.remove = function(section_id) { f.write(section_id, '0'); };
			return f;
		}

		addFeedFlag('littlejake_all', '订阅 LittleJake 全量聚合', '国内 USTC + 主流国际威胁源聚合（IPv4 + IPv6）。');
		addFeedFlag('spamhaus_dropv6', '订阅 Spamhaus DROPv6', '权威恶意 IPv6 网段列表。');

		o = ps.option(form.ListValue, 'geoip_mode', 'GeoIP 入站策略', '按国家/地区过滤 WAN 新建入站连接（IPv4 + IPv6）。');
		o.value('off', '关闭');
		o.value('allow', '仅放行指定国家（如仅 CN）');
		o.value('block', '封禁指定国家');
		o.default = 'off';

		o = ps.option(form.DynamicList, 'geoip_countries', '国家代码（ISO-2）', '两位国家代码，例如 CN、HK、US。');
		o.depends('geoip_mode', 'allow');
		o.depends('geoip_mode', 'block');
		o.retain = true;
		o.placeholder = 'CN';
		o.validate = function(section_id, value) {
			var codes = Array.isArray(value) ? value : [ value ];
			return codes.every(function(code) {
				var cc = String(code || '').trim();
				return !cc || /^[A-Za-z]{2}$/.test(cc);
			}) || '每个国家代码须为两个英文字母，例如 CN。';
		};

		o = ps.option(form.Flag, 'antiscan_enabled', '内核级动态防扫描', '同一来源的非豁免 WAN 入站新建流量超过阈值时，自动临时封禁该来源。');
		o.default = '1';
		o.rmempty = false;

		o = ps.option(form.Flag, 'auto_update', '每日自动更新订阅', '默认每日凌晨自动同步情报源并重载规则。');
		o.default = '1';
		o.rmempty = false;

		var showAdv = ps.option(form.Flag, '_show_advanced', '显示高级设置',
			'一般保持默认即可；展开后可调整 WAN 接口、豁免端口、防扫描阈值与日志限速。');
		showAdv.default = '0';
		showAdv.cfgvalue = function() { return '0'; };
		showAdv.write = function() {};
		showAdv.remove = function() {};

		o = ps.option(form.DynamicList, 'wan_ifaces', 'WAN 接口（可选）', '留空自动识别默认 WAN 出口（如 pppoe-wan）。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.placeholder = 'pppoe-wan';

		o = ps.option(form.DynamicList, 'custom_feeds', '自定义订阅 URL', '每行一个 IP/CIDR 的纯文本 HTTP/HTTPS 列表。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.placeholder = 'https://example.com/blocklist.txt';

		o = ps.option(form.DynamicList, 'exempt_ports', '防扫描豁免端口', '仅跳过动态防扫描与动态封禁，威胁情报黑名单仍照常拦截；格式如 udp/500、tcp/51798、both/51798。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.placeholder = 'udp/500';

		o = ps.option(form.Value, 'antiscan_threshold', '防扫描触发阈值（新建连接数）');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.datatype = 'range(3,1000)';
		o.default = '15';

		o = ps.option(form.Value, 'antiscan_window', '防扫描统计窗口（秒）');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.datatype = 'range(1,300)';
		o.default = '10';

		o = ps.option(form.Value, 'antiscan_ban_timeout', '动态封禁时长（秒）');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.datatype = 'range(60,604800)';
		o.default = '3600';

		o = ps.option(form.Flag, 'log_enabled', '记录拦截日志（限速采样）');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.default = '1';
		o.rmempty = false;

		o = ps.option(form.Value, 'log_rate', '日志限速', '例如 5/minute、10/minute。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.default = '5/minute';

		o = ps.option(form.Value, 'update_hour', '自动更新小时（0–23）', '在该小时的 15 分自动同步并应用规则。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.datatype = 'range(0,23)';
		o.default = '4';

		// Lists Map
		var listsMap = new form.Map('guardlab');
		var ls = listsMap.section(form.NamedSection, 'main', 'guardlab', '黑白名单',
			'支持 IPv4 / IPv6 单 IP 或 CIDR 网段，白名单优先级最高。');
		ls.addremove = false;
		ls.anonymous = false;

		o = ls.option(form.DynamicList, 'allowlist', '永久白名单', '匹配后永远优先放行，不受威胁源、GeoIP 或防扫描影响。');
		o.placeholder = '1.2.3.4 或 240e::/20';

		o = ls.option(form.DynamicList, 'blocklist', '永久黑名单', '无条件丢弃来自该地址的 WAN 入站连接。');
		o.placeholder = '203.0.113.0/24';

		this._maps = [ policyMap, listsMap ];

		renderStatus(lastStatus);
		renderDynamic(lastDyn);
		renderLogs(lastLogs, lastStatus);

		return Promise.all([
			policyMap.render(),
			listsMap.render()
		]).then(function(rendered) {
			var overviewPane = E('div', {
				'data-tab': 'overview',
				'data-tab-title': '概览'
			}, [
				E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [
					E('h3', { style: 'margin-top:0;' }, '运行状态'),
					statusBox
				])
			]);

			var policyPane = E('div', {
				'data-tab': 'policy',
				'data-tab-title': '防护策略'
			}, [ stripNestedMapStyle(rendered[0]) ]);

			var listsPane = E('div', {
				'data-tab': 'lists',
				'data-tab-title': '黑白名单'
			}, [ stripNestedMapStyle(rendered[1]) ]);

			var dynPane = E('div', {
				'data-tab': 'dynamic',
				'data-tab-title': '动态封禁'
			}, [
				E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [ dynBox ])
			]);

			var logsPane = E('div', {
				'data-tab': 'logs',
				'data-tab-title': '拦截统计'
			}, [ logBox ]);

			var tabGroup = E('div', {}, [ overviewPane, policyPane, listsPane, dynPane, logsPane ]);
			var root = E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, 'GuardLab'),
				E('div', { 'class': 'cbi-map-descr' }, 'WAN 入站防火墙，仅过滤新建入站连接。'),
				tabGroup
			]);

			[ overviewPane, policyPane, listsPane, dynPane, logsPane ].forEach(function(pane) {
				pane.addEventListener('cbi-tab-active', function(ev) {
					var tab = (ev && ev.detail && ev.detail.tab) || pane.getAttribute('data-tab');
					syncFooterVisibility(tab);
					if (tab === 'overview' || tab === 'dynamic' || tab === 'logs')
						refreshAll();
				});
			});

			ui.tabs.initTabGroup(tabGroup.childNodes);
			syncFooterVisibility('overview');

			poll.add(function() {
				if (busy || document.hidden) return;
				if (overviewPane.offsetParent !== null || dynPane.offsetParent !== null || logsPane.offsetParent !== null)
					return refreshAll();
			}, 10);

			return root;
		});
	}
});

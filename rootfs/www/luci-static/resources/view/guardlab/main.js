'use strict';
'require view';
'require uci';
'require ui';
'require rpc';
'require poll';
'require dom';
'require guardlab.tab-luci-entry as tabLuciEntry';
'require guardlab.tab-sites as tabSites';
'require guardlab.tab-firewall as tabFirewall';
'require guardlab.tab-dynamic as tabDynamic';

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
	params: [ 'limit', 'source' ],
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

var callBan = rpc.declare({
	object: 'luci.guardlab',
	method: 'ban',
	params: [ 'ip', 'timeout' ],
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

var callNginxApply = rpc.declare({
	object: 'luci.guardlab',
	method: 'nginx_apply',
	expect: {}
});

var callLuciEntryGet = rpc.declare({
	object: 'luci.guardlab',
	method: 'luci_entry_get',
	expect: {}
});

var callLuciEntrySetRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'luci_entry_set',
	params: [
		'listen_ip',
		'ipv6',
		'http_enabled',
		'http_port',
		'https_enabled',
		'https_port',
		'cert_path',
		'key_path',
		'redirect_https',
		'lan_only'
	],
	expect: {}
});

function callLuciEntrySet(payload) {
	payload = payload || {};
	return callLuciEntrySetRaw(
		payload.listen_ip,
		payload.ipv6,
		payload.http_enabled,
		payload.http_port,
		payload.https_enabled,
		payload.https_port,
		payload.cert_path,
		payload.key_path,
		payload.redirect_https,
		payload.lan_only
	);
}

var callListCerts = rpc.declare({
	object: 'luci.guardlab',
	method: 'list_certs',
	expect: {}
});

var REASON_LABELS = {
	block: '永久黑名单',
	dynamic: '动态封禁',
	nginx: 'Nginx 联动',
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

function fmtEpoch(sec) {
	sec = Number(sec || 0);
	if (sec <= 0) return '-';
	var d = new Date(sec * 1000);
	var pad = function(v) { return v < 10 ? '0' + v : String(v); };
	return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
		pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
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

function formatLuciEntrySummary(entry) {
	if (!entry) return '未知';
	var parts = [];
	if (entry.http_enabled) parts.push('HTTP:' + (entry.http_port || 80));
	if (entry.https_enabled) parts.push('HTTPS:' + (entry.https_port || 443));
	if (entry.redirect_https && entry.http_enabled && entry.https_enabled)
		parts.push('HTTP→HTTPS');
	parts.push(entry.lan_only === false ? '非仅局域网' : '仅局域网');
	return parts.length ? parts.join(' · ') : '未启用';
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

function formatLogsText(logData, source) {
	logData = logData || {};
	var lines = [];

	if (source === 'all' || source === 'firewall') {
		var byReason = Array.isArray(logData.by_reason) ? logData.by_reason : [];
		var byCountry = Array.isArray(logData.by_country) ? logData.by_country : [];
		var byPort = Array.isArray(logData.by_port) ? logData.by_port : [];
		lines.push('=== 防火墙拦截汇总（采样 ' + fmtNum(logData.total_events || 0) + ' 次，独立 IP ' + fmtNum(logData.unique_ips || 0) + ' 个）===');
		if (!byReason.length && !byCountry.length && !byPort.length) {
			lines.push('暂无防火墙采样日志。');
		} else {
			if (byReason.length) {
				lines.push('[按规则]');
				byReason.forEach(function(r) {
					lines.push('  ' + (REASON_LABELS[r.reason] || r.reason) + ' | 采样 ' + fmtNum(r.count) + ' | 独立 IP ' + fmtNum(r.unique_ips) + ' | 最近 ' + (r.last_time || '-'));
				});
			}
			if (byCountry.length) {
				lines.push('[来源地区 Top 15]');
				byCountry.forEach(function(c) {
					lines.push('  ' + (c.country || '未知') + ' | 采样 ' + fmtNum(c.count) + ' | 独立 IP ' + fmtNum(c.unique_ips) + ' | 最近 ' + (c.last_time || '-'));
				});
			}
			if (byPort.length) {
				lines.push('[目标端口 Top 15]');
				byPort.forEach(function(p) {
					lines.push('  ' + (p.proto || '-') + '/' + (p.port || '-') + ' | 采样 ' + fmtNum(p.count) + ' | 独立 IP ' + fmtNum(p.unique_ips) + ' | 最近 ' + (p.last_time || '-'));
				});
			}
		}
	}

	if (source === 'all' || source === 'nginx') {
		var events = Array.isArray(logData.nginx_events) ? logData.nginx_events : [];
		if (lines.length) lines.push('');
		lines.push('=== Nginx 安全事件（' + events.length + ' 条）===');
		if (!events.length) {
			lines.push('暂无 Nginx 安全事件。');
		} else {
			events.forEach(function(ev) {
				var bits = [
					'[' + (ev.time || '-') + ']',
					ev.ip || '-',
					(ev.host || '-') + (ev.port ? (':' + ev.port) : ''),
					ev.status || 0,
					(ev.method || '-') + ' ' + (ev.uri || '/')
				];
				if (ev.probe) bits.push('probe=1');
				if (ev.limit) bits.push('limit=' + ev.limit);
				if (ev.action) bits.push('action=' + ev.action);
				if (ev.reason) bits.push('reason=' + ev.reason);
				lines.push(bits.join(' '));
			});
		}
	}

	if (source === 'all' || source === 'linkage') {
		var bans = Array.isArray(logData.linkage_bans) ? logData.linkage_bans : [];
		if (lines.length) lines.push('');
		lines.push('=== 联动封禁记录（' + bans.length + ' 条）===');
		if (!bans.length) {
			lines.push('暂无联动封禁记录。');
		} else {
			bans.forEach(function(b) {
				var bits = [
					'[' + (b.time || '-') + ']',
					b.ip || '-',
					(b.host || '-') + (b.port ? (':' + b.port) : ''),
					'reason=' + (b.reason || '-'),
					'expires=' + fmtEpoch(b.expires_at)
				];
				if (b.monitor_only) bits.push('[仅观察]');
				lines.push(bits.join(' '));
			});
		}
	}

	return lines.join('\n');
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('guardlab'),
			callStatus().catch(function() { return {}; }),
			callDynamicList().catch(function() { return []; }),
			callLogs(200, 'all').catch(function() { return {}; }),
			callLuciEntryGet().catch(function() { return { ok: false }; }),
			callListCerts().catch(function() { return { ok: false, certs: [] }; })
		]);
	},

	_saveMapsForApply: function() {
		var maps = this._maps || [];
		var siteIDs = {};
		uci.sections('guardlab', 'site').forEach(function(sec) {
			siteIDs[sec['.name']] = true;
		});

		return maps.reduce(function(p, m) {
			return p.then(function() {
				if (typeof m.checkDepends === 'function') m.checkDepends();
				return m.parse();
			});
		}, Promise.resolve()).then(function() {
			uci.sections('guardlab', 'site').forEach(function(sec) {
				siteIDs[sec['.name']] = true;
			});
			return uci.save();
		}).then(function() {
			return uci.changes();
		}).then(function(staged) {
			var list = (staged && Array.isArray(staged.guardlab)) ? staged.guardlab : [];
			var flags = {
				any: list.length > 0,
				firewall: false,
				sites: false,
				linkage: false
			};
			list.forEach(function(entry) {
				if (!Array.isArray(entry) || !entry.length) return;
				var op = entry[0];
				var sid = entry[1];
				var opt = entry[2];
				if (sid === 'main') {
					flags.firewall = true;
				} else if (sid === 'linkage') {
					flags.linkage = true;
				} else if (siteIDs[sid] || (op === 'add' && opt === 'site') || op === 'order' || ((op === 'remove' || op === 'set') && !!sid)) {
					flags.sites = true;
				}
			});
			return ui.changes.init().then(function() { return flags; });
		});
	},

	handleSave: function(ev) {
		var maps = this._maps || [];
		return maps.reduce(function(p, m) {
			return p.then(function() {
				if (typeof m.checkDepends === 'function') m.checkDepends();
				return m.parse();
			});
		}, Promise.resolve()).then(function() {
			return uci.save();
		}).then(function() {
			return ui.changes.init();
		}).then(function() {
			return uci.load('guardlab');
		}).then(function() {
			return maps.reduce(function(p, m) {
				return p.then(function() { return m.renderContents(); });
			}, Promise.resolve());
		});
	},

	handleSaveApply: function(ev, mode) {
		var self = this;
		var flags;
		return this._saveMapsForApply().then(function(f) {
			flags = f;
			return ui.changes.apply(mode == '0');
		}).then(function() {
			var chain = Promise.resolve();
			var reloadFailed = false;

			if (flags.firewall || flags.linkage) {
				chain = chain.then(function() {
					return callServiceAction('reload').then(function(res) {
						if (!res || !res.ok) {
							reloadFailed = true;
							ui.addNotification(null, E('p', '配置已保存，但 GuardLab 重载失败：' + ((res && (res.error || res.output)) || '请检查服务状态。')), 'danger');
						}
					}, function() {
						reloadFailed = true;
						ui.addNotification(null, E('p', '配置已保存，但无法确认 GuardLab 重载结果，请检查服务状态。'), 'danger');
					});
				});
			}

			if (flags.sites || flags.linkage) {
				chain = chain.then(function() {
					return callNginxApply().then(function(res) {
						if (!res || !res.ok) {
							ui.addNotification(null, E('p', '配置草稿已保存，但 Nginx 应用失败：' + ((res && res.error) || '未知错误')), 'danger');
						} else if (res.firewall_error) {
							ui.addNotification(null, E('p', 'Nginx 配置已生效，但防火墙自动豁免同步失败：' + res.firewall_error), 'warning');
						} else if (!reloadFailed) {
							ui.addNotification(null, E('p', '配置已保存，Nginx 反代规则已应用。'), 'info');
						}
					}, function(err) {
						ui.addNotification(null, E('p', '配置草稿已保存，但无法确认 Nginx 应用结果：' + String(err)), 'danger');
					});
				});
			} else if (flags.firewall && !reloadFailed) {
				chain = chain.then(function() {
					ui.addNotification(null, E('p', '防火墙护栏配置已保存并重载。'), 'info');
				});
			}

			return chain;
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
		var lastStatus = data[1] || {};
		var lastDyn = Array.isArray(data[2]) ? data[2] : [];
		var lastLogs = data[3] || {};
		var initialEntry = data[4] || { ok: false };
		var certRes = data[5] || {};
		var initialCerts = Array.isArray(certRes.certs) ? certRes.certs : [];

		var busy = false;
		var logSource = 'all';
		var pollTick = 0;

		var overviewErrBox = E('div', { 'class': 'alert-message danger', style: 'display:none;' });
		var statusBox = E('div');
		var logStatsBox = E('div');
		var logTextarea = E('textarea', {
			readonly: 'readonly',
			rows: '20',
			style: 'width:100%;font-family:monospace;font-size:12px;box-sizing:border-box;resize:vertical;'
		});
		var logSourceSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { value: 'all' }, '全部'),
			E('option', { value: 'firewall' }, '防火墙'),
			E('option', { value: 'nginx' }, 'Nginx 安全事件'),
			E('option', { value: 'linkage' }, '联动封禁记录')
		]);
		var logRefreshBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() { refreshLogsOnly(); }
		}, '刷新日志');

		function syncFooterVisibility(activeTab) {
			window.requestAnimationFrame(function() {
				var actions = document.querySelector('.cbi-page-actions');
				if (actions)
					actions.style.display = (activeTab === 'sites' || activeTab === 'firewall' || activeTab === 'dynamic') ? '' : 'none';
			});
		}

		function setActionButtonsDisabled(disabled) {
			syncBtn.disabled = disabled;
			reloadNginxBtn.disabled = disabled;
			reloadFwBtn.disabled = disabled;
		}

		function runNginxApplyAction() {
			if (busy) return Promise.resolve();
			busy = true;
			setActionButtonsDisabled(true);
			reloadNginxBtn.textContent = '重载中…';
			return callNginxApply().then(function(res) {
				if (!res || !res.ok) {
					ui.addNotification(null, E('p', 'Nginx 重载失败：' + ((res && res.error) || '未知错误')), 'danger');
				} else if (res.firewall_error) {
					ui.addNotification(null, E('p', 'Nginx 配置已生效，但防火墙自动豁免同步失败：' + res.firewall_error), 'warning');
				} else {
					ui.addNotification(null, E('p', 'Nginx 反代配置已应用并重载。'), 'info');
				}
			}).catch(function(err) {
				ui.addNotification(null, E('p', 'Nginx 重载异常：' + String(err)), 'danger');
			}).finally(function() {
				busy = false;
				setActionButtonsDisabled(false);
				reloadNginxBtn.textContent = '重载 Nginx';
				refreshAll();
			});
		}

		var syncBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-action',
			click: function() {
				if (busy) return;
				busy = true;
				setActionButtonsDisabled(true);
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
					setActionButtonsDisabled(false);
					syncBtn.textContent = '立即同步并应用';
					refreshAll();
				});
			}
		}, '立即同步并应用');

		var reloadNginxBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: runNginxApplyAction
		}, '重载 Nginx');

		var reloadFwBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() {
				if (busy) return;
				busy = true;
				setActionButtonsDisabled(true);
				reloadFwBtn.textContent = '重载中…';
				callServiceAction('reload').then(function(res) {
					if (res && res.ok)
						ui.addNotification(null, E('p', '防火墙规则与守护进程已重载。'), 'info');
					else
						ui.addNotification(null, E('p', '重载失败：' + ((res && (res.error || res.output)) || '未知错误')), 'danger');
				}).catch(function(err) {
					ui.addNotification(null, E('p', '重载失败：' + String(err)), 'danger');
				}).finally(function() {
					busy = false;
					setActionButtonsDisabled(false);
					reloadFwBtn.textContent = '重载防火墙';
					refreshAll();
				});
			}
		}, '重载防火墙');

		function renderOverviewErrorBanner(errObj) {
			if (!errObj || !errObj.message) {
				overviewErrBox.style.display = 'none';
				dom.content(overviewErrBox, []);
				return;
			}
			var meta = [];
			if (errObj.stage) meta.push('阶段: ' + errObj.stage);
			if (errObj.time) meta.push('时间: ' + errObj.time);
			overviewErrBox.style.display = '';
			dom.content(overviewErrBox, [
				E('p', {}, [
					E('strong', {}, '最近一次 Nginx 应用失败：'),
					document.createTextNode(errObj.message)
				]),
				meta.length ? E('p', { style: 'margin-bottom:0;' + MONO_STYLE }, meta.join(' · ')) : ''
			]);
		}

		function renderStatus(st) {
			st = st || {};
			lastStatus = st;
			renderOverviewErrorBanner(st.nginx_last_error || (st.nginx && st.nginx.last_error) || null);
			if (sitesPanel)
				sitesPanel.updateErrorBanner(st.nginx_last_error || (st.nginx && st.nginx.last_error) || null);

			if (!st.ok) {
				var error = st.error === 'read GuardLab config failed'
					? 'GuardLab 配置读取失败，请检查防火墙护栏设置。'
					: 'GuardLab 状态读取失败，请稍后重试。';
				dom.content(statusBox, [ E('p', { role: 'alert' }, error) ]);
				return;
			}

			var stats = st.stats || {};
			var nginx = st.nginx || {};
			var linkage = st.linkage || {};

			var fwText = st.active ? '运行中' : (st.enabled ? '未生效' : '已停用');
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
					ruleParts.push(missing.join(' 和 ') + ' 未启用地区限制，请检查所选地区缓存');
			}
			var allowTotal = (st.allow_v4 || 0) + (st.allow_v6 || 0);
			var blockTotal = (st.block_v4 || 0) + (st.block_v6 || 0);
			if (allowTotal > 0 || blockTotal > 0)
				ruleParts.push('白/黑名单 ' + allowTotal + ' / ' + blockTotal);

			var nginxText = nginx.running ? '运行中' : '未运行';
			var siteSummary = '已启用站点 ' + fmtNum(nginx.enabled_sites || 0) + ' / ' + fmtNum(nginx.total_sites || 0);
			var luciSummary = formatLuciEntrySummary(nginx.luci_entry);

			var linkState = !linkage.enabled ? '已停用' : (linkage.running ? '运行中' : '未运行');
			var linkParts = [ linkState ];
			if (linkage.monitor_only)
				linkParts.push('仅观察模式（防火墙未启用）');
			else if (linkage.running && linkage.enabled)
				linkParts.push('主动封禁模式');
			var linkStats = '收包 ' + fmtNum(linkage.received || 0) +
				' · 豁免 ' + fmtNum(linkage.exempted || 0) +
				' · 封禁 ' + fmtNum(linkage.triggered || 0) +
				' · 观察 ' + fmtNum(linkage.monitor_bans || 0) +
				' · 追踪 ' + fmtNum(linkage.tracked_ips || 0) + ' IP';

			var autoPorts = Array.isArray(st.auto_exempt_ports) ? st.auto_exempt_ports :
				(Array.isArray(nginx.auto_exempt_ports) ? nginx.auto_exempt_ports : []);
			var autoPortText = autoPorts.length ? ('TCP ' + autoPorts.join(', ')) : '无';

			var syncText = '尚未同步';
			if (st.last_sync && st.last_sync.time)
				syncText = st.last_sync.time + '（' + syncSummary(st.last_sync).text + '）';

			var rows = [
				kvRow('防火墙护栏', [
					E('strong', {}, fwText),
					document.createTextNode(' · v' + (st.version || '2.0.0') + ' · 接口：' + ifaces)
				]),
				kvRow('规则规模', ruleParts.join(' · ')),
				kvRow('累计拦截', E('span', { style: MONO_STYLE },
					fmtNum(stats.total_dropped_packets || 0) + ' 包（' + fmtBytes(stats.total_dropped_bytes || 0) +
					'）· 动态封禁 ' + fmtNum(st.dynamic_count || 0) + ' 个 IP · Nginx 联动 ' + fmtNum(stats.nginx_packets || 0) + ' 包')),
				kvRow('Nginx 反代', [
					E('strong', {}, nginxText),
					document.createTextNode(' · ' + siteSummary + ' · LuCI 入口：' + luciSummary)
				]),
				kvRow('联动守护', [
					E('strong', {}, linkParts.join(' · ')),
					E('div', { 'class': 'cbi-value-description', style: MONO_STYLE }, linkStats)
				]),
				kvRow('自动豁免端口', E('span', { style: MONO_STYLE }, autoPortText)),
				kvRow('上次同步', E('span', { style: MONO_STYLE }, syncText)),
				kvRow('快捷操作', E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:8px;' }, [
					syncBtn, reloadNginxBtn, reloadFwBtn
				]))
			];

			dom.content(statusBox, [ E('table', { 'class': 'table' }, rows) ]);
		}

		function renderLogs(logData, st) {
			logData = logData || {};
			lastLogs = logData;
			st = st || lastStatus || {};
			var stats = st.stats || {};

			var counterTable = E('table', { 'class': 'table', style: 'margin-bottom:10px;' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, '威胁源'),
					E('th', { 'class': 'th' }, 'GeoIP'),
					E('th', { 'class': 'th' }, '防扫'),
					E('th', { 'class': 'th' }, '动态封禁'),
					E('th', { 'class': 'th' }, 'Nginx 联动'),
					E('th', { 'class': 'th' }, '永久黑名单'),
					E('th', { 'class': 'th' }, '采样事件 / IP')
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', style: MONO_STYLE }, st.ok ? fmtNum(stats.feed_packets || 0) : '—'),
					E('td', { 'class': 'td', style: MONO_STYLE }, st.ok ? fmtNum(stats.geo_packets || 0) : '—'),
					E('td', { 'class': 'td', style: MONO_STYLE }, st.ok ? fmtNum(stats.scan_packets || 0) : '—'),
					E('td', { 'class': 'td', style: MONO_STYLE }, st.ok ? fmtNum(stats.dynamic_packets || 0) : '—'),
					E('td', { 'class': 'td', style: MONO_STYLE }, st.ok ? fmtNum(stats.nginx_packets || 0) : '—'),
					E('td', { 'class': 'td', style: MONO_STYLE }, st.ok ? fmtNum(stats.block_packets || 0) : '—'),
					E('td', { 'class': 'td', style: MONO_STYLE }, fmtNum(logData.total_events || 0) + ' / ' + fmtNum(logData.unique_ips || 0))
				])
			]);
			dom.content(logStatsBox, [ counterTable ]);
			logTextarea.value = formatLogsText(logData, logSource);
		}

		function refreshLogsOnly() {
			return Promise.all([
				callLogs(200, logSource).catch(function() { return {}; }),
				callStatus().catch(function() { return lastStatus; })
			]).then(function(res) {
				renderStatus(res[1]);
				renderLogs(res[0], res[1]);
			});
		}

		function refreshAll() {
			return Promise.all([
				callStatus().catch(function() { return {}; }),
				callDynamicList().catch(function() { return []; }),
				callLogs(200, logSource).catch(function() { return {}; })
			]).then(function(res) {
				renderStatus(res[0]);
				lastDyn = Array.isArray(res[1]) ? res[1] : [];
				dynPanel.renderDynamic(lastDyn);
				renderLogs(res[2], res[0]);
			});
		}
		this._refresh = refreshAll;

		logSourceSelect.addEventListener('change', function() {
			logSource = logSourceSelect.value || 'all';
			refreshLogsOnly();
		});

		// Build sub-tab panels using baseclass modules AFTER uci.load('guardlab') completed
		var sitesPanel = tabSites.createPanel({
			initialCerts: initialCerts,
			initialLuciEntry: initialEntry.ok !== false ? initialEntry : (lastStatus.nginx && lastStatus.nginx.luci_entry) || {},
			initialLastError: lastStatus.nginx_last_error || (lastStatus.nginx && lastStatus.nginx.last_error) || null,
			onRetryApply: runNginxApplyAction
		});

		var luciPanel = tabLuciEntry.createPanel({
			initialEntry: initialEntry,
			initialCerts: initialCerts,
			callLuciEntryGet: callLuciEntryGet,
			callLuciEntrySet: callLuciEntrySet,
			callListCerts: callListCerts,
			onUpdated: function(entry, certs) {
				if (entry && entry.ok !== false)
					sitesPanel.updateLuciEntry(entry);
				if (Array.isArray(certs))
					sitesPanel.updateCerts(certs);
				refreshAll();
			}
		});

		var firewallMap = tabFirewall.createMap();

		var dynPanel = tabDynamic.createPanel({
			initialEntries: lastDyn,
			callBan: callBan,
			callUnban: callUnban,
			callBanPermanent: callBanPermanent,
			onRefresh: refreshAll
		});

		this._maps = [ sitesPanel.map, firewallMap ];
		if (dynPanel.linkageMap)
			this._maps.push(dynPanel.linkageMap);

		renderStatus(lastStatus);
		renderLogs(lastLogs, lastStatus);

		var renderPromises = [
			sitesPanel.map.render(),
			firewallMap.render()
		];
		if (dynPanel.linkageMap)
			renderPromises.push(dynPanel.linkageMap.render());
		renderPromises.push(luciPanel.render());

		return Promise.all(renderPromises).then(function(rendered) {
			var overviewPane = E('div', {
				'data-tab': 'overview',
				'data-tab-title': '概览'
			}, [
				E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [
					E('h3', { style: 'margin-top:0;' }, '运行状态'),
					overviewErrBox,
					statusBox
				])
			]);

			var luciPane = E('div', {
				'data-tab': 'luci_entry',
				'data-tab-title': 'LuCI 入口'
			}, [ luciPanel.node ]);

			var sitesPane = E('div', {
				'data-tab': 'sites',
				'data-tab-title': '反代站点'
			}, [
				sitesPanel.errorBox,
				stripNestedMapStyle(rendered[0])
			]);

			var firewallPane = E('div', {
				'data-tab': 'firewall',
				'data-tab-title': '防火墙护栏'
			}, [ stripNestedMapStyle(rendered[1]) ]);

			var dynChildren = [ dynPanel.manualSection ];
			if (dynPanel.linkageMap && rendered[2])
				dynChildren.push(stripNestedMapStyle(rendered[2]));
			else if (dynPanel.missingNotice)
				dynChildren.push(dynPanel.missingNotice);

			var dynPane = E('div', {
				'data-tab': 'dynamic',
				'data-tab-title': '动态封禁'
			}, dynChildren);

			var logsPane = E('div', {
				'data-tab': 'logs',
				'data-tab-title': '日志'
			}, [
				E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [
					E('h3', { style: 'margin-top:0;' }, '拦截与安全日志'),
					E('div', { 'class': 'cbi-section-descr' }, '内核计数器实时累加；Nginx 日志仅记录脱敏路径，不含查询参数、Cookie 或 Authorization。'),
					logStatsBox,
					E('div', { style: 'display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;' }, [
						E('span', { 'class': 'cbi-value-description' }, '仅在当前标签页可见时每 5 秒自动刷新。'),
						E('div', { style: 'display:flex;align-items:center;gap:8px;' }, [
							logSourceSelect,
							logRefreshBtn
						])
					]),
					logTextarea
				])
			]);

			var tabGroup = E('div', {}, [
				overviewPane,
				luciPane,
				sitesPane,
				firewallPane,
				dynPane,
				logsPane
			]);
			var root = E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, 'GuardLab'),
				E('div', { 'class': 'cbi-map-descr' }, 'WAN 入站防火墙护栏与 Nginx 反向代理安全网关。'),
				tabGroup
			]);

			[ overviewPane, luciPane, sitesPane, firewallPane, dynPane, logsPane ].forEach(function(pane) {
				pane.addEventListener('cbi-tab-active', function(ev) {
					var tab = (ev && ev.detail && ev.detail.tab) || pane.getAttribute('data-tab');
					syncFooterVisibility(tab);
					if (tab === 'logs') {
						refreshLogsOnly();
					} else if (tab === 'overview' || tab === 'dynamic') {
						refreshAll();
					} else if (tab === 'sites' || tab === 'luci_entry') {
						Promise.all([
							callListCerts().catch(function() { return null; }),
							tab === 'sites' ? callStatus().catch(function() { return null; }) : Promise.resolve(null)
						]).then(function(res) {
							if (res[0] && Array.isArray(res[0].certs)) {
								sitesPanel.updateCerts(res[0].certs);
								luciPanel.refreshCerts(res[0].certs);
							}
							if (res[1])
								renderStatus(res[1]);
						});
					}
				});
			});

			// Attach tabGroup into root BEFORE calling ui.tabs.initTabGroup
			ui.tabs.initTabGroup(tabGroup.childNodes);
			syncFooterVisibility('overview');

			poll.add(function() {
				pollTick++;
				if (busy || document.hidden) return;
				if (logsPane.offsetParent !== null)
					return refreshLogsOnly();
				if (pollTick % 2 === 0 && (overviewPane.offsetParent !== null || dynPane.offsetParent !== null))
					return refreshAll();
			}, 5);

			return root;
		});
	}
});

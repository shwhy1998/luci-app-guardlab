'use strict';
'require baseclass';
'require dom';
'require guardlab.api as api';

function pickNum() {
	for (var i = 0; i < arguments.length; i++) {
		var v = arguments[i];
		if (typeof v === 'number' && isFinite(v))
			return v;
		if (typeof v === 'string' && v.trim() !== '' && isFinite(Number(v)))
			return Number(v);
	}
	return null;
}

function firstNonEmpty() {
	for (var i = 0; i < arguments.length; i++) {
		var v = arguments[i];
		if (v != null && String(v).trim() !== '')
			return String(v).trim();
	}
	return '';
}

function modeText(mode) {
	switch (String(mode || '').toLowerCase()) {
	case 'active': return '主动封禁';
	case 'monitor': return '仅观察';
	case 'off': return '已关闭';
	default: return '未知';
	}
}

function degradedText(reason) {
	var key = String(reason || '').trim();
	if (!key) return '';
	if (key === 'firewall_inactive')
		return '入站防护未生效，联动已降级为仅观察';
	if (key === 'wan_unverified')
		return 'WAN 公网地址无法确认，已暂停自动实封以防误封';
	return api.translateError(key, key);
}

function geoModeText(mode) {
	switch (String(mode || '').toLowerCase()) {
	case 'off': return '已关闭';
	case 'allow': return '仅允许指定地区';
	case 'block': return '拒绝指定地区';
	default: return '未知';
	}
}

function extractSnapshot(st) {
	var fw = (st.firewall && typeof st.firewall === 'object') ? st.firewall : {};
	var nx = (st.nginx && typeof st.nginx === 'object') ? st.nginx : {};
	var w1 = (st.watch && typeof st.watch === 'object') ? st.watch : {};
	var w2 = (st.linkage && typeof st.linkage === 'object') ? st.linkage : {};
	var watch = Object.assign({}, w2, w1);
	var entryStateObj = (st.entry && typeof st.entry === 'object') ? st.entry :
		((st.luci_entry_state && typeof st.luci_entry_state === 'object') ? st.luci_entry_state : {});
	var stats = (st.stats && typeof st.stats === 'object') ? st.stats : {};
	var cron = (st.cron && typeof st.cron === 'object') ? st.cron : {};
	var counts = (fw.applied_counts && typeof fw.applied_counts === 'object') ? fw.applied_counts :
		((st.applied_counts && typeof st.applied_counts === 'object') ? st.applied_counts : {});

	var appliedSitesMap = (nx.applied_sites && typeof nx.applied_sites === 'object') ? nx.applied_sites : null;
	var appliedSitesCount = pickNum(nx.applied_sites_count, nx.applied_count);
	var failedSitesCount = 0;
	if (appliedSitesMap) {
		var keys = Object.keys(appliedSitesMap);
		var okCount = 0;
		for (var i = 0; i < keys.length; i++) {
			var siteInfo = appliedSitesMap[keys[i]];
			if (siteInfo && siteInfo.state === 'applied')
				okCount++;
			else if (siteInfo && siteInfo.state === 'failed')
				failedSitesCount++;
		}
		if (appliedSitesCount == null)
			appliedSitesCount = okCount;
	}

	var configuredMode = firstNonEmpty(watch.configured_mode);
	if (!configuredMode && typeof watch.enabled === 'boolean')
		configuredMode = watch.enabled ? 'active' : 'off';

	var effectiveMode = firstNonEmpty(watch.effective_mode);
	if (!effectiveMode) {
		if (watch.enabled === false && !watch.running)
			effectiveMode = 'off';
		else if (watch.monitor_only)
			effectiveMode = 'monitor';
		else if (watch.running)
			effectiveMode = 'active';
	}

	var entryState = firstNonEmpty(
		entryStateObj.state,
		entryStateObj.pending ? 'pending' : '',
		st.entry_pending ? 'pending' : '',
		st.entry_state
	);
	var entryRemainingSec = pickNum(entryStateObj.remaining_sec, st.entry_remaining_sec);
	if (entryRemainingSec == null && typeof entryStateObj.deadline_unix === 'number' && entryStateObj.deadline_unix > 0) {
		var diff = Math.floor(entryStateObj.deadline_unix - Date.now() / 1000);
		entryRemainingSec = diff > 0 ? diff : 0;
	}

	var autoPorts = Array.isArray(fw.applied_auto_exempt_ports) ? fw.applied_auto_exempt_ports :
		(Array.isArray(nx.applied_auto_exempt_ports) ? nx.applied_auto_exempt_ports :
		(Array.isArray(st.applied_auto_exempt_ports) ? st.applied_auto_exempt_ports :
		(Array.isArray(st.auto_exempt_ports) ? st.auto_exempt_ports :
		(Array.isArray(nx.auto_exempt_ports) ? nx.auto_exempt_ports : null))));

	return {
		raw: st,
		version: firstNonEmpty(st.version),
		collectedAt: firstNonEmpty(st.collected_at, st.updated_at),
		fw: {
			enabled: fw.enabled !== undefined ? !!fw.enabled : (st.enabled !== undefined ? !!st.enabled : null),
			active: fw.active !== undefined ? !!fw.active : (st.active !== undefined ? !!st.active : null),
			wanIfaces: Array.isArray(fw.wan_ifaces) ? fw.wan_ifaces : (Array.isArray(st.wan_ifaces) ? st.wan_ifaces : null),
			feedV4: pickNum(counts.feed_v4, fw.feed_v4, st.feed_v4),
			feedV6: pickNum(counts.feed_v6, fw.feed_v6, st.feed_v6),
			allowV4: pickNum(counts.allow_v4, fw.allow_v4, st.allow_v4),
			allowV6: pickNum(counts.allow_v6, fw.allow_v6, st.allow_v6),
			blockV4: pickNum(counts.block_v4, fw.block_v4, st.block_v4),
			blockV6: pickNum(counts.block_v6, fw.block_v6, st.block_v6),
			geoV4: pickNum(counts.geo_v4, fw.geo_v4, st.geo_v4),
			geoV6: pickNum(counts.geo_v6, fw.geo_v6, st.geo_v6),
			geoMode: firstNonEmpty(fw.geoip_mode, st.geoip_mode),
			geoCountries: Array.isArray(fw.geoip_countries) ? fw.geoip_countries :
				(Array.isArray(st.geoip_countries) ? st.geoip_countries : []),
			geoV4Active: fw.geo_v4_active !== undefined ? !!fw.geo_v4_active :
				(st.geo_v4_active !== undefined ? !!st.geo_v4_active : null),
			geoV6Active: fw.geo_v6_active !== undefined ? !!fw.geo_v6_active :
				(st.geo_v6_active !== undefined ? !!st.geo_v6_active : null),
			geoWarning: firstNonEmpty(fw.geo_warning, st.geo_warning),
			autoExemptPorts: autoPorts,
			countersSince: firstNonEmpty(fw.counters_since, st.counters_since, stats.counters_since),
			lastSuccessAt: firstNonEmpty(fw.last_success_at, st.firewall_last_success_at),
			lastAttemptAt: firstNonEmpty(fw.last_attempt_at),
			lastError: firstNonEmpty(fw.last_error, st.firewall_last_error),
			errorCode: firstNonEmpty(fw.error_code)
		},
		nx: {
			running: nx.running !== undefined ? !!nx.running : (st.nginx_running !== undefined ? !!st.nginx_running : null),
			appliedSitesCount: appliedSitesCount,
			failedSitesCount: failedSitesCount,
			enabledSites: pickNum(nx.enabled_sites, st.enabled_sites),
			totalSites: pickNum(nx.total_sites, st.total_sites),
			luciEntry: nx.luci_entry || entryStateObj.current || st.luci_entry || null,
			directIPWarning: !!(nx.direct_ip_warning || st.direct_ip_warning),
			lastError: nx.last_error || st.nginx_last_error || null,
			errorCode: firstNonEmpty(nx.error_code),
			lastSuccessAt: firstNonEmpty(nx.last_success_at, st.nginx_last_success_at),
			lastAttemptAt: firstNonEmpty(nx.last_attempt_at)
		},
		watch: {
			running: watch.running !== undefined ? !!watch.running : null,
			configuredMode: configuredMode,
			effectiveMode: effectiveMode,
			degradedReason: firstNonEmpty(watch.degraded_reason,
				(watch.monitor_only && configuredMode === 'active') ? 'firewall_inactive' : ''),
			lastError: firstNonEmpty(watch.last_error),
			errorCode: firstNonEmpty(watch.error_code),
			lastSuccessAt: firstNonEmpty(watch.last_success_at, watch.last_reload_at),
			lastAttemptAt: firstNonEmpty(watch.last_attempt_at, watch.last_reload_at),
			received: pickNum(watch.received),
			trackedIPs: pickNum(watch.tracked_ips),
			exempted: pickNum(watch.exempted),
			monitorBans: pickNum(watch.monitor_bans),
			triggered: pickNum(watch.triggered),
			failed: pickNum(watch.failed, watch.ban_failures, watch.write_failures),
			dropped: pickNum(watch.dropped, watch.dropped_parse)
		},
		entry: {
			state: entryState,
			remainingSec: entryRemainingSec,
			createdAt: firstNonEmpty(entryStateObj.created_at),
			finishedAt: firstNonEmpty(entryStateObj.finished_at),
			errorCode: firstNonEmpty(entryStateObj.error_code),
			lastError: firstNonEmpty(entryStateObj.last_error, entryStateObj.message, st.entry_last_error)
		},
		cron: {
			scheduled: !!cron.scheduled,
			errorCode: firstNonEmpty(cron.error_code),
			lastError: firstNonEmpty(cron.last_error)
		},
		stats: {
			hasStats: Object.keys(stats).length > 0,
			totalDroppedPackets: pickNum(stats.total_dropped_packets),
			totalDroppedBytes: pickNum(stats.total_dropped_bytes)
		},
		lastSync: st.last_sync || null
	};
}

function formatSyncStatus(lastSync) {
	if (!lastSync || !lastSync.time)
		return '尚未同步';
	var timeText = api.fmtTime(lastSync.time);
	var sources = Array.isArray(lastSync.sources) ? lastSync.sources : [];
	var feeds = sources.filter(function(s) { return s && s.id !== 'mmdb' && s.id !== 'sync_report'; });
	var cachedCount = feeds.filter(function(s) { return s.cached; }).length;
	var failedCount = feeds.filter(function(s) { return !s.ok && !s.cached; }).length;
	var mmdb = sources.filter(function(s) { return s && s.id === 'mmdb'; })[0];

	var notes = [];
	if (failedCount > 0)
		notes.push(failedCount + ' 个源同步失败且无可用缓存');
	if (cachedCount > 0)
		notes.push(cachedCount + ' 个源回退旧缓存');
	if (mmdb && !mmdb.ok)
		notes.push(mmdb.cached ? '归属地库更新失败（使用旧库）' : '归属地库更新失败且无旧库');
	if (!notes.length)
		notes.push(lastSync.ok === false ? '同步异常' : '同步正常');
	return timeText + '（' + notes.join('，') + '）';
}

function collectAnomalies(snap, errState) {
	var list = [];

	if (errState.active) {
		list.push({
			severity: errState.isStale ? 'warning' : 'danger',
			module: '状态查询',
			reason: errState.isStale
				? ('状态读取失败，当前展示为 ' + (errState.lastCollectedAt || '未知时间') + ' 的过期数据' +
					(errState.message ? '（' + errState.message + '）' : ''))
				: ('状态读取失败：' + (errState.message || '未知错误')),
			runningState: errState.isStale ? '展示上次有效快照' : '未知',
			time: errState.failedAt || '未知',
			navTab: 'overview',
			reloadModule: 'all'
		});
	}

	if (!snap)
		return list;

	var fw = snap.fw;
	if ((fw.enabled === true && fw.active === false) || fw.lastError) {
		list.push({
			severity: 'danger',
			module: '入站防护',
			reason: api.translateError(fw.errorCode, fw.lastError || '入站防护已启用但当前未生效'),
			runningState: fw.active ? '旧规则仍在运行' : '未生效 / 未知',
			time: fw.lastAttemptAt ? api.fmtTime(fw.lastAttemptAt) :
				(fw.lastSuccessAt ? api.fmtTime(fw.lastSuccessAt) : '未知'),
			navTab: 'firewall',
			reloadModule: 'firewall'
		});
	}

	var geoIncomplete = fw.enabled && fw.active && fw.geoMode === 'allow' &&
		((fw.geoV4Active === false) || (fw.geoV6Active === false) ||
		(fw.geoV4Active == null && fw.geoV4 === 0) || (fw.geoV6Active == null && fw.geoV6 === 0));
	if (fw.geoWarning || geoIncomplete) {
		list.push({
			severity: 'warning',
			module: '地区过滤',
			reason: fw.geoWarning || '地区仅允许模式数据不完整，部分地址族未启用地区限制',
			runningState: fw.active ? '部分地址族沿用旧策略或未启用' : '未知',
			time: fw.lastSuccessAt ? api.fmtTime(fw.lastSuccessAt) :
				(fw.lastAttemptAt ? api.fmtTime(fw.lastAttemptAt) : '未知'),
			navTab: 'firewall',
			reloadModule: 'firewall'
		});
	}

	var nx = snap.nx;
	if (nx.lastError) {
		var nxReason = '';
		var nxTime = '';
		if (typeof nx.lastError === 'object') {
			var stg = nx.lastError.stage ? ('[' + nx.lastError.stage + '] ') : '';
			nxReason = stg + api.translateError(nx.lastError.code || nx.errorCode, nx.lastError.message || '反向代理应用失败');
			if (nx.lastError.time)
				nxTime = api.fmtTime(nx.lastError.time);
		} else {
			nxReason = api.translateError(nx.errorCode, String(nx.lastError));
		}
		if (!nxTime)
			nxTime = nx.lastAttemptAt ? api.fmtTime(nx.lastAttemptAt) :
				(nx.lastSuccessAt ? api.fmtTime(nx.lastSuccessAt) : '未知');

		list.push({
			severity: 'danger',
			module: '反向代理',
			reason: nxReason,
			runningState: nx.running ? '仍在运行上次已确认站点' : (nx.running === false ? '未运行' : '未知'),
			time: nxTime,
			navTab: 'sites',
			reloadModule: 'nginx'
		});
	}

	if (nx.directIPWarning) {
		list.push({
			severity: 'warning',
			module: '反向代理（直连假设）',
			reason: '检测到外部 Nginx 配置可能改写了客户端来源地址，直连假设不成立（未自动改写第三方配置）',
			runningState: nx.running ? '反代运行中' : (nx.running === false ? '未运行' : '未知'),
			time: nx.lastSuccessAt ? api.fmtTime(nx.lastSuccessAt) :
				(nx.lastAttemptAt ? api.fmtTime(nx.lastAttemptAt) : '未知'),
			navTab: 'sites',
			reloadModule: 'nginx'
		});
	}

	var entry = snap.entry;
	if (entry.state === 'pending') {
		var remText = entry.remainingSec != null ? ('，设备端剩余 ' + api.fmtDuration(entry.remainingSec)) : '';
		list.push({
			severity: 'warning',
			module: '管理入口',
			reason: '管理入口存在待确认变更，请从新地址访问并确认（超时将自动恢复旧入口）' + remText,
			runningState: '候选入口临时生效中',
			time: entry.createdAt ? api.fmtTime(entry.createdAt) : '未知',
			navTab: 'entry',
			reloadModule: 'nginx'
		});
	} else if (entry.state === 'rollback_failed' || entry.lastError) {
		list.push({
			severity: 'danger',
			module: '管理入口',
			reason: api.translateError(entry.errorCode, entry.lastError || '管理入口回滚失败，请尽快核对连接并恢复'),
			runningState: entry.state === 'rollback_failed' ? '回滚失败（已保留恢复资料）' : '未知',
			time: entry.finishedAt ? api.fmtTime(entry.finishedAt) :
				(entry.createdAt ? api.fmtTime(entry.createdAt) : '未知'),
			navTab: 'entry',
			reloadModule: 'nginx'
		});
	}

	var watch = snap.watch;
	if (watch.degradedReason || watch.lastError) {
		var wParts = [];
		if (watch.degradedReason)
			wParts.push(degradedText(watch.degradedReason));
		if (watch.lastError)
			wParts.push(api.translateError(watch.errorCode, watch.lastError));
		list.push({
			severity: watch.lastError ? 'danger' : 'warning',
			module: '站点联动',
			reason: wParts.join('；'),
			runningState: watch.effectiveMode ? ('当前实际模式：' + modeText(watch.effectiveMode)) :
				(watch.running === false ? '未运行' : '未知'),
			time: watch.lastAttemptAt ? api.fmtTime(watch.lastAttemptAt) :
				(watch.lastSuccessAt ? api.fmtTime(watch.lastSuccessAt) : '未知'),
			navTab: 'firewall',
			reloadModule: 'watch'
		});
	}

	if (snap.cron.lastError) {
		list.push({
			severity: 'warning',
			module: '定时同步',
			reason: api.translateError(snap.cron.errorCode, snap.cron.lastError),
			runningState: snap.cron.scheduled ? '已计划' : '未安排',
			time: snap.collectedAt ? api.fmtTime(snap.collectedAt) : '未知',
			navTab: 'firewall',
			reloadModule: 'firewall'
		});
	}

	return list;
}

return baseclass.extend({
	createPanel: function(opts) {
		opts = opts || {};
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : function() {};
		var onReloadModule = typeof opts.onReloadModule === 'function' ? opts.onReloadModule : function() {};
		var onSync = typeof opts.onSync === 'function' ? opts.onSync : function() {};

		var isBusy = false;
		var lastValidStatus = null;
		var lastCollectedAt = '';
		var anomalyActionBtns = [];

		var anomalyBox = E('div', { 'class': 'alert-message warning', style: 'display:none;margin-bottom:16px;' });
		var runtimeBody = E('tbody');
		var statsBody = E('tbody');
		var detailsBody = E('tbody');

		var syncBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-action',
			click: function() {
				if (isBusy) return;
				onSync();
			}
		}, '同步情报');

		var reloadFwBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() {
				if (isBusy) return;
				onReloadModule('firewall');
			}
		}, '重新应用防护');

		var reloadNxBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() {
				if (isBusy) return;
				onReloadModule('nginx');
			}
		}, '重载反代');

		var runtimeSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, '运行状态'),
			E('table', { 'class': 'table' }, [ runtimeBody ])
		]);

		var statsSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, '防护统计'),
			E('table', { 'class': 'table' }, [ statsBody ])
		]);

		var detailsToggle = E('details', {}, [
			E('summary', { style: 'cursor:pointer;font-weight:600;padding:6px 0;' }, '按需详情（点击展开）'),
			E('table', { 'class': 'table', style: 'margin-top:8px;' }, [ detailsBody ])
		]);

		var detailsSection = E('div', { 'class': 'cbi-section' }, [
			detailsToggle
		]);

		var actionsSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, '快捷操作'),
			E('table', { 'class': 'table' }, [
				api.kvRow('常用维护', E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, [
					syncBtn,
					reloadFwBtn,
					reloadNxBtn
				]))
			])
		]);

		var rootNode = E('div', {}, [
			anomalyBox,
			runtimeSection,
			statsSection,
			detailsSection,
			actionsSection
		]);

		function applyBusyState() {
			syncBtn.disabled = isBusy;
			reloadFwBtn.disabled = isBusy;
			reloadNxBtn.disabled = isBusy;
			for (var i = 0; i < anomalyActionBtns.length; i++)
				anomalyActionBtns[i].disabled = isBusy;
		}

		function renderAnomalies(anomalies) {
			anomalyActionBtns = [];
			if (!anomalies.length) {
				anomalyBox.style.display = 'none';
				dom.content(anomalyBox, []);
				return;
			}

			var hasDanger = anomalies.some(function(a) { return a.severity === 'danger'; });
			anomalyBox.className = hasDanger ? 'alert-message danger' : 'alert-message warning';
			anomalyBox.style.display = '';

			var items = anomalies.map(function(item) {
				var btnGroup = [
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-neutral',
						click: function() { onNavigate(item.navTab); }
					}, '前往修改')
				];

				var reloadBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-action',
					click: function() {
						if (isBusy) return;
						onReloadModule(item.reloadModule);
					}
				}, '重新应用');
				reloadBtn.disabled = isBusy;
				anomalyActionBtns.push(reloadBtn);
				btnGroup.push(reloadBtn);

				return E('div', { style: 'padding:6px 0;border-bottom:1px solid rgba(128,128,128,0.2);' }, [
					E('div', { style: api.WRAP_STYLE }, [
						E('strong', {}, item.module + '：'),
						document.createTextNode(item.reason)
					]),
					E('div', { 'class': 'cbi-value-description', style: api.MONO_STYLE + api.WRAP_STYLE + 'margin:4px 0 6px 0;' },
						'当前/旧状态：' + item.runningState + ' · 时间：' + item.time),
					E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, btnGroup)
				]);
			});

			dom.content(anomalyBox, [
				E('p', { style: 'margin-top:0;font-weight:600;' }, '检测到 ' + anomalies.length + ' 项状态异常或提示'),
				E('div', {}, items)
			]);
		}

		function renderUnknownTables() {
			dom.content(runtimeBody, [
				api.kvRow('防火墙与 WAN', '未知'),
				api.kvRow('反向代理与站点', '未知'),
				api.kvRow('联动实际模式', '未知'),
				api.kvRow('管理入口', '未知')
			]);
			dom.content(statsBody, [
				api.kvRow('情报规模', '未知'),
				api.kvRow('地区过滤', '未知'),
				api.kvRow('永久白 / 黑名单', '未知'),
				api.kvRow('当前封禁来源', [
					document.createTextNode('待查询（进入安全事件页查看） '),
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-link',
						click: function() { onNavigate('events'); }
					}, '查看安全事件')
				]),
				api.kvRow('累计拦截', '未知'),
				api.kvRow('上次同步', '未知')
			]);
			dom.content(detailsBody, [
				api.kvRow('自动豁免 TCP 端口', '未知'),
				api.kvRow('Watch 联动计数', '未知'),
				api.kvRow('模块最近确认时间', '未知'),
				api.kvRow('数据采集时间', '未知')
			]);
		}

		function renderSnapshotTables(snap) {
			var fw = snap.fw;
			var nx = snap.nx;
			var watch = snap.watch;
			var entry = snap.entry;

			// 1. 运行状态
			var fwStatusText = fw.active === true ? '运行中' :
				(fw.active === false ? (fw.enabled ? '已启用（未生效）' : '已停用') : '未知');
			var wanText = fw.wanIfaces === null ? '未知' :
				(fw.wanIfaces.length ? fw.wanIfaces.join(', ') : '未检测到 WAN 接口');
			var fwSummary = fwStatusText + (snap.version ? (' · v' + snap.version) : '') + ' · WAN：' + wanText;

			var nxRunText = nx.running === true ? '运行中' : (nx.running === false ? '未运行' : '未知');
			var appliedText = nx.appliedSitesCount != null ? api.fmtNum(nx.appliedSitesCount) : '未知';
			var enabledText = nx.enabledSites != null ? api.fmtNum(nx.enabledSites) : '未知';
			var totalText = nx.totalSites != null ? api.fmtNum(nx.totalSites) : '未知';
			var siteSummary = nxRunText + ' · 已生效 ' + appliedText + ' / 启用目标 ' + enabledText + ' / 总计 ' + totalText;
			if (nx.failedSitesCount > 0)
				siteSummary += '（' + nx.failedSitesCount + ' 个应用失败）';

			var watchSummary = watch.effectiveMode ? ('实际：' + modeText(watch.effectiveMode)) : '未知';
			if (watch.configuredMode && watch.effectiveMode && watch.configuredMode !== watch.effectiveMode)
				watchSummary += '（设定：' + modeText(watch.configuredMode) + '）';
			else if (watch.configuredMode && !watch.effectiveMode)
				watchSummary = '设定：' + modeText(watch.configuredMode) + '（实际：未知）';
			if (watch.degradedReason)
				watchSummary += ' · ' + degradedText(watch.degradedReason);

			var entryText = nx.luciEntry ? api.entrySummary(nx.luciEntry) : '未知';
			var entryNodes = [ E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, entryText) ];
			if (entry.state === 'pending') {
				var pendingMsg = ' · 待确认（' +
					(entry.remainingSec != null ? ('剩余 ' + api.fmtDuration(entry.remainingSec)) : '请尽快确认') +
					'）';
				entryNodes.push(E('strong', { style: 'margin-left:4px;' }, pendingMsg));
				entryNodes.push(E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-link',
					style: 'margin-left:6px;',
					click: function() { onNavigate('entry'); }
				}, '前往确认'));
			} else if (entry.state === 'rollback_failed') {
				entryNodes.push(E('strong', { style: 'margin-left:4px;' }, ' · 回滚失败'));
			}

			dom.content(runtimeBody, [
				api.kvRow('防火墙与 WAN', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, fwSummary)),
				api.kvRow('反向代理与站点', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, siteSummary)),
				api.kvRow('联动实际模式', E('span', { style: api.WRAP_STYLE }, watchSummary)),
				api.kvRow('管理入口', entryNodes)
			]);

			// 2. 防护统计
			var feedText = (fw.feedV4 != null || fw.feedV6 != null)
				? ('IPv4 ' + (fw.feedV4 != null ? api.fmtNum(fw.feedV4) : '未知') +
					' / IPv6 ' + (fw.feedV6 != null ? api.fmtNum(fw.feedV6) : '未知'))
				: '未知';

			var geoText = '未知';
			if (fw.geoMode) {
				if (fw.geoMode === 'off') {
					geoText = '已关闭';
				} else {
					var gParts = [ geoModeText(fw.geoMode) ];
					if (fw.geoCountries.length)
						gParts.push(fw.geoCountries.join(', '));
					var v4Status = fw.geoV4Active === true
						? ('IPv4 已生效' + (fw.geoV4 != null ? (' ' + api.fmtNum(fw.geoV4) + ' 条') : ''))
						: (fw.geoV4Active === false ? 'IPv4 未生效/无数据' :
							(fw.geoV4 != null ? ('IPv4 ' + api.fmtNum(fw.geoV4) + ' 条') : 'IPv4 未知'));
					var v6Status = fw.geoV6Active === true
						? ('IPv6 已生效' + (fw.geoV6 != null ? (' ' + api.fmtNum(fw.geoV6) + ' 条') : ''))
						: (fw.geoV6Active === false ? 'IPv6 未生效/无数据' :
							(fw.geoV6 != null ? ('IPv6 ' + api.fmtNum(fw.geoV6) + ' 条') : 'IPv6 未知'));
					gParts.push(v4Status + ' · ' + v6Status);
					if (fw.geoWarning)
						gParts.push('警告：' + fw.geoWarning);
					geoText = gParts.join(' · ');
				}
			}

			var listKnown = fw.allowV4 != null || fw.allowV6 != null || fw.blockV4 != null || fw.blockV6 != null;
			var listText = listKnown
				? ('白名单 V4 ' + (fw.allowV4 != null ? api.fmtNum(fw.allowV4) : '未知') +
					' / V6 ' + (fw.allowV6 != null ? api.fmtNum(fw.allowV6) : '未知') +
					' · 黑名单 V4 ' + (fw.blockV4 != null ? api.fmtNum(fw.blockV4) : '未知') +
					' / V6 ' + (fw.blockV6 != null ? api.fmtNum(fw.blockV6) : '未知'))
				: '未知';

			var dropText = '未知';
			if (snap.stats.hasStats && (snap.stats.totalDroppedPackets != null || snap.stats.totalDroppedBytes != null)) {
				var sinceLabel = fw.countersSince ? api.fmtTime(fw.countersSince) : '未知';
				dropText = api.fmtNum(snap.stats.totalDroppedPackets) + ' 包 · ' +
					api.fmtBytes(snap.stats.totalDroppedBytes) +
					'（统计起点：' + sinceLabel + '）';
			}

			var syncText = formatSyncStatus(snap.lastSync);

			dom.content(statsBody, [
				api.kvRow('情报规模', E('span', { style: api.MONO_STYLE }, feedText)),
				api.kvRow('地区过滤', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, geoText)),
				api.kvRow('永久白 / 黑名单', E('span', { style: api.MONO_STYLE }, listText)),
				api.kvRow('当前封禁来源', [
					document.createTextNode('待查询（进入安全事件页查看） '),
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-link',
						click: function() { onNavigate('events'); }
					}, '查看安全事件')
				]),
				api.kvRow('累计拦截', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, dropText)),
				api.kvRow('上次同步', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, syncText))
			]);

			// 3. 按需详情
			var exemptText = fw.autoExemptPorts === null ? '未知' :
				(fw.autoExemptPorts.length ? ('TCP ' + fw.autoExemptPorts.join(', ')) : '无');

			var hasWatchCounters = watch.received != null || watch.trackedIPs != null ||
				watch.exempted != null || watch.monitorBans != null || watch.triggered != null ||
				watch.failed != null || watch.dropped != null;
			var watchCountersText = hasWatchCounters
				? ('收包 ' + api.fmtNum(watch.received) +
					' · 追踪 ' + api.fmtNum(watch.trackedIPs) + ' IP' +
					' · 豁免 ' + api.fmtNum(watch.exempted) +
					' · 观察 ' + api.fmtNum(watch.monitorBans) +
					' · 实封 ' + api.fmtNum(watch.triggered) +
					' · 失败 ' + api.fmtNum(watch.failed) +
					' · 丢弃 ' + api.fmtNum(watch.dropped))
				: '未知';

			var confirmTimesText = '防火墙：' + (fw.lastSuccessAt ? api.fmtTime(fw.lastSuccessAt) : '未知') +
				' · 反代：' + (nx.lastSuccessAt ? api.fmtTime(nx.lastSuccessAt) : '未知') +
				' · 联动：' + (watch.lastSuccessAt ? api.fmtTime(watch.lastSuccessAt) : '未知');

			var collectedText = snap.collectedAt ? api.fmtTime(snap.collectedAt) : '未知';

			dom.content(detailsBody, [
				api.kvRow('自动豁免 TCP 端口', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, exemptText)),
				api.kvRow('Watch 联动计数', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, watchCountersText)),
				api.kvRow('模块最近确认时间', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, confirmTimesText)),
				api.kvRow('数据采集时间', E('span', { style: api.MONO_STYLE }, collectedText))
			]);
		}

		function updateStatus(st, fetchErr) {
			var isFailed = !!fetchErr || !st || typeof st !== 'object' || st.ok === false;

			if (isFailed) {
				var errMsg = '';
				if (fetchErr) {
					errMsg = (typeof fetchErr === 'string') ? fetchErr :
						api.translateError(fetchErr.error_code || fetchErr.code, fetchErr.message || '网络或 RPC 调用失败');
				} else if (st && (st.error_code || st.error || st.message)) {
					errMsg = api.translateError(st.error_code || st.error, st.message || st.error);
				} else {
					errMsg = '状态读取失败';
				}

				var failedAt = api.fmtEpoch(Math.floor(Date.now() / 1000));
				if (lastValidStatus) {
					var staleSnap = extractSnapshot(lastValidStatus);
					renderAnomalies(collectAnomalies(staleSnap, {
						active: true,
						isStale: true,
						lastCollectedAt: lastCollectedAt || '未知时间',
						message: errMsg,
						failedAt: failedAt
					}));
					renderSnapshotTables(staleSnap);
				} else {
					renderAnomalies(collectAnomalies(null, {
						active: true,
						isStale: false,
						lastCollectedAt: '',
						message: errMsg,
						failedAt: failedAt
					}));
					renderUnknownTables();
				}
				return;
			}

			lastValidStatus = st;
			var snap = extractSnapshot(st);
			lastCollectedAt = snap.collectedAt ? api.fmtTime(snap.collectedAt) :
				api.fmtEpoch(Math.floor(Date.now() / 1000));

			renderAnomalies(collectAnomalies(snap, { active: false }));
			renderSnapshotTables(snap);
		}

		function setBusy(busy) {
			isBusy = !!busy;
			applyBusyState();
		}

		renderUnknownTables();
		applyBusyState();

		return {
			node: rootNode,
			updateStatus: updateStatus,
			setBusy: setBusy
		};
	}
});

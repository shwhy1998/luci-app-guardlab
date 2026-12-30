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

function shortTime(val) {
	var t = api.fmtTime(val);
	if (!t || t === '—')
		return '';
	// 'YYYY-MM-DD HH:MM:SS' -> 'MM-DD HH:MM'
	if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(t))
		return t.slice(5, 16);
	return t;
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
		return '入站防护未生效，已降级为仅观察';
	if (key === 'wan_unverified')
		return 'WAN 公网地址无法确认，已暂停自动实封';
	return api.translateError(key, key);
}

function geoModeText(mode) {
	switch (String(mode || '').toLowerCase()) {
	case 'off': return '已关闭';
	case 'allow': return '仅允许';
	case 'block': return '拒绝';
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

	return {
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
			geoRulesEnabled: pickNum(fw.geo_rules_enabled),
			geoCountries: Array.isArray(fw.geoip_countries) ? fw.geoip_countries :
				(Array.isArray(st.geoip_countries) ? st.geoip_countries : []),
			geoV4Active: fw.geo_v4_active !== undefined ? !!fw.geo_v4_active :
				(st.geo_v4_active !== undefined ? !!st.geo_v4_active : null),
			geoV6Active: fw.geo_v6_active !== undefined ? !!fw.geo_v6_active :
				(st.geo_v6_active !== undefined ? !!st.geo_v6_active : null),
			geoWarning: firstNonEmpty(fw.geo_warning, st.geo_warning),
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
			lastAttemptAt: firstNonEmpty(watch.last_attempt_at, watch.last_reload_at)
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
			totalDroppedPackets: pickNum(stats.total_dropped_packets),
			totalDroppedBytes: pickNum(stats.total_dropped_bytes)
		},
		lastSync: st.last_sync || null
	};
}

function collectAnomalies(snap, errState) {
	var list = [];

	if (errState.active) {
		list.push({
			severity: errState.isStale ? 'warning' : 'danger',
			module: '状态查询',
			reason: errState.isStale
				? ('状态读取失败，当前展示为 ' + (errState.lastCollectedAt || '未知时间') + ' 的旧快照' +
					(errState.message ? '（' + errState.message + '）' : ''))
				: ('状态读取失败：' + (errState.message || '未知错误')),
			navTab: null,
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
			navTab: 'firewall',
			reloadModule: 'firewall'
		});
	}

	var nx = snap.nx;
	if (nx.lastError) {
		var nxReason = '';
		if (typeof nx.lastError === 'object') {
			var stg = nx.lastError.stage ? ('[' + nx.lastError.stage + '] ') : '';
			nxReason = stg + api.translateError(nx.lastError.code || nx.errorCode, nx.lastError.message || '反向代理应用失败');
		} else {
			nxReason = api.translateError(nx.errorCode, String(nx.lastError));
		}
		list.push({
			severity: 'danger',
			module: '反向代理',
			reason: nxReason,
			navTab: 'sites',
			reloadModule: 'nginx'
		});
	}

	if (nx.directIPWarning) {
		list.push({
			severity: 'warning',
			module: '反向代理',
			reason: '检测到外部 Nginx 配置可能改写了客户端来源地址，直连假设不成立',
			navTab: 'sites',
			reloadModule: 'nginx'
		});
	}

	var entry = snap.entry;
	if (entry.state === 'pending') {
		var remText = entry.remainingSec != null ? ('，剩余 ' + api.fmtDuration(entry.remainingSec)) : '';
		list.push({
			severity: 'warning',
			module: '管理入口',
			reason: '存在待确认的管理入口变更，请从新地址访问并确认（超时将自动恢复）' + remText,
			navTab: 'entry',
			reloadModule: null
		});
	} else if (entry.state === 'rollback_failed' || entry.lastError) {
		list.push({
			severity: 'danger',
			module: '管理入口',
			reason: api.translateError(entry.errorCode, entry.lastError || '管理入口回滚失败，请核对连接并恢复'),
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
			module: '联动封禁',
			reason: wParts.join('；'),
			navTab: 'firewall',
			reloadModule: 'watch'
		});
	}

	if (snap.cron.lastError) {
		list.push({
			severity: 'warning',
			module: '定时同步',
			reason: api.translateError(snap.cron.errorCode, snap.cron.lastError),
			navTab: 'firewall',
			reloadModule: 'firewall'
		});
	}

	return list;
}

function countText(n) {
	return n == null ? '未知' : api.fmtNum(n);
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

		var actionsNode = E('div', {
			style: 'display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;'
		}, [ syncBtn, reloadFwBtn, reloadNxBtn ]);

		var rootNode = E('div', {}, [
			anomalyBox,
			E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [
				E('h3', { style: 'margin-top:0;' }, '运行状态'),
				E('table', { 'class': 'table' }, [ runtimeBody ])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '防护概览'),
				E('table', { 'class': 'table' }, [ statsBody ])
			])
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

			var items = anomalies.map(function(item, idx) {
				var btnGroup = [];
				if (item.navTab) {
					btnGroup.push(E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-neutral',
						click: function() { onNavigate(item.navTab); }
					}, '前往处理'));
				}
				if (item.reloadModule) {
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
				}

				var rowStyle = idx === anomalies.length - 1
					? 'padding:4px 0 0 0;'
					: 'padding:4px 0 8px 0;border-bottom:1px solid rgba(128,128,128,0.2);';

				var children = [
					E('div', { style: api.WRAP_STYLE }, [
						E('strong', {}, item.module + '：'),
						document.createTextNode(item.reason)
					])
				];
				if (btnGroup.length) {
					children.push(E('div', {
						style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:6px;'
					}, btnGroup));
				}
				return E('div', { style: rowStyle }, children);
			});

			dom.content(anomalyBox, items);
		}

		function renderUnknownTables() {
			dom.content(runtimeBody, [
				api.kvRow('入站防护', '未知'),
				api.kvRow('反向代理', '未知'),
				api.kvRow('联动封禁', '未知'),
				api.kvRow('情报同步', '未知'),
				api.kvRow('快捷操作', actionsNode)
			]);
			dom.content(statsBody, [
				api.kvRow('累计拦截', '未知'),
				api.kvRow('威胁情报', '未知'),
				api.kvRow('地区过滤', '未知'),
				api.kvRow('永久名单', '未知'),
				api.kvRow('当前版本', '未知')
			]);
		}

		function sumPair(a, b) {
			if (a == null && b == null) return null;
			return (a || 0) + (b || 0);
		}

		function renderSnapshotTables(snap) {
			var fw = snap.fw;
			var nx = snap.nx;
			var watch = snap.watch;

			// 1. 运行状态（扫一眼即可，细节留在对应页签）
			var fwState = fw.active === true ? '生效中' :
				(fw.active === false ? (fw.enabled ? '已启用（未生效）' : '已停用') : '未知');
			var fwNode = (fw.active === true && Array.isArray(fw.wanIfaces) && !fw.wanIfaces.length)
				? E('span', {}, [ E('strong', {}, fwState), document.createTextNode(' · 未检测到 WAN 接口') ])
				: E('strong', {}, fwState);

			var nxState = nx.running == null ? '未知' : (nx.running ? '运行中' : '未运行');
			var sitesDetail = '';
			if (nx.failedSitesCount > 0) {
				sitesDetail = '已生效 ' + countText(nx.appliedSitesCount) + ' / 启用 ' + countText(nx.enabledSites) +
					'，失败 ' + countText(nx.failedSitesCount);
			} else if (nx.totalSites > 0) {
				if (nx.appliedSitesCount != null && nx.appliedSitesCount === nx.enabledSites)
					sitesDetail = countText(nx.appliedSitesCount) + ' 个站点生效';
				else
					sitesDetail = '已生效 ' + countText(nx.appliedSitesCount) + ' / 启用 ' + countText(nx.enabledSites);
			}
			var nxNode = sitesDetail
				? E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, [
					E('strong', {}, nxState),
					document.createTextNode(' · ' + sitesDetail)
				])
				: E('strong', {}, nxState);

			var watchState = (watch.running === false && watch.configuredMode !== 'off')
				? '未运行'
				: modeText(watch.effectiveMode);
			var watchNotes = [];
			if (watch.configuredMode && watch.effectiveMode && watch.configuredMode !== watch.effectiveMode)
				watchNotes.push('设定为' + modeText(watch.configuredMode));
			if (watch.degradedReason)
				watchNotes.push(degradedText(watch.degradedReason));
			var watchNode = watchNotes.length
				? E('span', { style: api.WRAP_STYLE }, [
					E('strong', {}, watchState),
					document.createTextNode('（' + watchNotes.join('，') + '）')
				])
				: E('strong', {}, watchState);

			var sync = snap.lastSync;
			var syncState = !sync || !sync.time ? '尚未同步' :
				(sync.ok === false ? '同步异常' : (sync.ok === true ? '正常' : '未知'));
			if (sync && Array.isArray(sync.sources)) {
				if (sync.sources.some(function(src) { return src && src.ok === false && !src.cached; }))
					syncState = '同步异常';
				else if (sync.sources.some(function(src) { return src && src.cached; }))
					syncState = '使用旧缓存';
			}
			var syncTime = (sync && sync.time) ? shortTime(sync.time) : '';
			var syncNode = syncTime
				? E('span', { style: api.MONO_STYLE }, [
					E('strong', {}, syncState),
					document.createTextNode(' · ' + syncTime)
				])
				: E('strong', {}, syncState);

			dom.content(runtimeBody, [
				api.kvRow('入站防护', fwNode),
				api.kvRow('反向代理', nxNode),
				api.kvRow('联动封禁', watchNode),
				api.kvRow('情报同步', syncNode),
				api.kvRow('快捷操作', actionsNode)
			]);

			// 2. 防护概览
			var packets = snap.stats.totalDroppedPackets;
			var bytes = snap.stats.totalDroppedBytes;
			var dropNode;
			if (packets != null || bytes != null) {
				var dropMain = [];
				if (packets != null) dropMain.push(countText(packets) + ' 包');
				if (bytes != null) dropMain.push(api.fmtBytes(bytes));
				var sinceShort = fw.countersSince ? shortTime(fw.countersSince) : '';
				dropNode = E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, [
					E('strong', {}, dropMain.join(' · ')),
					document.createTextNode(sinceShort ? ('（自 ' + sinceShort + ' 起）') : '')
				]);
			} else {
				dropNode = '暂无统计';
			}

			var feedTotal = sumPair(fw.feedV4, fw.feedV6);
			var feedNode = feedTotal == null
				? '未知'
				: E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, [
					E('strong', {}, countText(feedTotal) + ' 条'),
					document.createTextNode('（IPv4 ' + countText(fw.feedV4) + '，IPv6 ' + countText(fw.feedV6) + '）')
				]);

			var geoText = '未知';
			if (fw.geoMode) {
				if (fw.geoMode === 'off') {
					geoText = '已关闭';
				} else {
					var gHead = geoModeText(fw.geoMode) + (fw.geoCountries.length ? (' ' + fw.geoCountries.join(', ')) : '');
					var v4Part = fw.geoV4Active === false ? 'IPv4 未生效' : ('IPv4 ' + countText(fw.geoV4));
					var v6Part = fw.geoV6Active === false ? 'IPv6 未生效' : ('IPv6 ' + countText(fw.geoV6));
					geoText = gHead + '（' + v4Part + '，' + v6Part + '）';
				}
			}

			geoText = '全局' + geoText;
			if (fw.geoRulesEnabled != null)
				geoText += ' · 按端口配置启用 ' + countText(fw.geoRulesEnabled) + ' 条';

			var allowTotal = sumPair(fw.allowV4, fw.allowV6);
			var blockTotal = sumPair(fw.blockV4, fw.blockV6);
			var listText = '白名单 ' + countText(allowTotal) + ' 条 · 黑名单 ' + countText(blockTotal) + ' 条';

			var versionText = snap.version ? ('GuardLab v' + snap.version) : '未知';

			dom.content(statsBody, [
				api.kvRow('累计拦截', dropNode),
				api.kvRow('威胁情报', feedNode),
				api.kvRow('地区过滤', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, geoText)),
				api.kvRow('永久名单', E('span', { style: api.MONO_STYLE }, listText)),
				api.kvRow('当前版本', E('strong', {}, versionText))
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

				if (lastValidStatus) {
					var staleSnap = extractSnapshot(lastValidStatus);
					renderAnomalies(collectAnomalies(staleSnap, {
						active: true,
						isStale: true,
						lastCollectedAt: lastCollectedAt || '未知时间',
						message: errMsg
					}));
					renderSnapshotTables(staleSnap);
				} else {
					renderAnomalies(collectAnomalies(null, {
						active: true,
						isStale: false,
						lastCollectedAt: '',
						message: errMsg
					}));
					renderUnknownTables();
				}
				return;
			}

			lastValidStatus = st;
			var snap = extractSnapshot(st);
			lastCollectedAt = snap.collectedAt ? shortTime(snap.collectedAt) :
				shortTime(Math.floor(Date.now() / 1000));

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

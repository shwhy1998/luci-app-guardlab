'use strict';
'require baseclass';
'require ui';
'require dom';
'require guardlab.api as api';

var SOURCE_LABELS = {
	scan: '防扫描',
	nginx: 'Nginx 联动',
	manual: '手动封禁',
	unknown: '未知'
};

var REASON_LABELS = {
	probe: '敏感探测',
	burst: '异常突发',
	manual: '手动封禁',
	scan: '端口扫描',
	nginx: 'Nginx 联动',
	block: '永久黑名单',
	dynamic: '动态封禁',
	feed: '威胁情报',
	geo: '地区过滤'
};

var OUTCOME_LABELS = {
	banned: '已封禁',
	monitor: '仅观察',
	monitor_only: '仅观察',
	exempted: '已豁免',
	exempt: '已豁免',
	failed: '执行失败',
	ban_failed: '执行失败',
	error: '执行失败',
	unbanned: '已解除',
	unban: '已解除'
};

var LOG_SOURCE_NAMES = {
	nft: 'nftables 内核计数',
	syslog: '系统日志采样',
	watch: 'watch 内存事件',
	firewall: '系统日志采样',
	nginx: 'watch 内存事件',
	linkage: '联动记录'
};

function firstNonEmpty() {
	for (var i = 0; i < arguments.length; i++) {
		var v = arguments[i];
		if (v != null && String(v).trim() !== '')
			return String(v).trim();
	}
	return '';
}

function nowText() {
	return api.fmtEpoch(Math.floor(Date.now() / 1000));
}

function normalizeBanSources(item) {
	var list = [];
	if (item && Array.isArray(item.sources)) {
		item.sources.forEach(function(s) {
			var v = String(s == null ? '' : s).trim().toLowerCase();
			if (v && list.indexOf(v) === -1)
				list.push(v);
		});
	}
	if (!list.length && item && typeof item.source === 'string') {
		item.source.split(',').forEach(function(s) {
			var v = s.trim().toLowerCase();
			if (v && list.indexOf(v) === -1)
				list.push(v);
		});
	}
	return list.length ? list : [ 'unknown' ];
}

function renderSourceBadges(item) {
	var sources = normalizeBanSources(item);
	var nodes = [];
	sources.forEach(function(src, idx) {
		if (idx > 0)
			nodes.push(document.createTextNode(' '));
		nodes.push(E('span', { 'class': 'label' }, SOURCE_LABELS[src] || src || '未知'));
	});
	return E('div', { style: 'display:flex;flex-wrap:wrap;gap:4px;align-items:center;' }, nodes);
}

function formatSitePort(site, port) {
	var s = firstNonEmpty(site);
	if (!s || s === '__fallback__')
		return port ? ('兜底端口:' + port) : '';
	return port ? (s + ':' + port) : s;
}

function formatBanReasonSite(item) {
	if (!item || typeof item !== 'object')
		return '—';

	var reasonParts = [];
	if (Array.isArray(item.reasons) && item.reasons.length) {
		item.reasons.forEach(function(r) {
			var k = String(r == null ? '' : r).trim();
			if (k)
				reasonParts.push(REASON_LABELS[k] || k);
		});
	} else if (item.reason) {
		var rk = String(item.reason).trim();
		if (rk)
			reasonParts.push(REASON_LABELS[rk] || rk);
	}

	var siteParts = [];
	if (Array.isArray(item.sites) && item.sites.length) {
		item.sites.forEach(function(st) {
			var txt = (typeof st === 'object' && st !== null)
				? formatSitePort(st.site || st.host, st.port)
				: formatSitePort(st, 0);
			if (txt && siteParts.indexOf(txt) === -1)
				siteParts.push(txt);
		});
	} else {
		var sp = formatSitePort(item.site || item.host, item.port);
		if (sp)
			siteParts.push(sp);
	}

	var all = [];
	if (reasonParts.length)
		all.push(reasonParts.join('、'));
	if (siteParts.length)
		all.push(siteParts.join('、'));
	return all.length ? all.join(' · ') : '—';
}

function computeRemainingSec(item) {
	if (!item || typeof item !== 'object')
		return null;
	if (typeof item.expires_sec === 'number' && isFinite(item.expires_sec))
		return Math.max(0, Math.floor(item.expires_sec));
	if (typeof item.expires_at === 'number' && isFinite(item.expires_at) && item.expires_at > 0) {
		var now = Math.floor(Date.now() / 1000);
		return Math.max(0, Math.floor(item.expires_at - now));
	}
	return null;
}

function outcomeKey(rec) {
	if (!rec || typeof rec !== 'object')
		return 'unknown';
	var raw = firstNonEmpty(rec.outcome, rec.result).toLowerCase();
	if (!raw && rec.monitor_only === true)
		return 'monitor';
	if (raw === 'monitor_only')
		return 'monitor';
	if (raw === 'ban_failed' || raw === 'error')
		return 'failed';
	if (raw === 'exempt')
		return 'exempted';
	if (raw === 'unban')
		return 'unbanned';
	return raw || 'unknown';
}

function sanitizeUriCat(ev) {
	var raw = firstNonEmpty(ev && ev.uri_cat, ev && ev.uri, '/');
	var qIdx = raw.indexOf('?');
	if (qIdx !== -1)
		raw = raw.slice(0, qIdx);
	return raw.replace(/[\x00-\x1f\x7f]/g, '') || '/';
}

function normalizeErrorList(errors) {
	var out = [];
	if (!errors)
		return out;
	if (Array.isArray(errors)) {
		errors.forEach(function(item) {
			if (!item) return;
			if (typeof item === 'string') {
				out.push(api.translateError(item, item));
			} else if (typeof item === 'object') {
				var src = firstNonEmpty(item.source, item.module);
				var prefix = src ? ('[' + (LOG_SOURCE_NAMES[src] || src) + '] ') : '';
				var msg = api.translateError(item.error_code || item.code || item.error, item.message || item.error || '读取失败');
				out.push(prefix + msg);
			}
		});
		return out;
	}
	if (typeof errors === 'object') {
		Object.keys(errors).forEach(function(k) {
			var val = errors[k];
			if (!val) return;
			var label = LOG_SOURCE_NAMES[k] || k;
			var msg = (typeof val === 'object')
				? api.translateError(val.error_code || val.code || val.error, val.message || val.error || '读取失败')
				: api.translateError(val, String(val));
			out.push('[' + label + '] ' + msg);
		});
	}
	return out;
}

function renderAlert(box, level, title, messages) {
	var list = (Array.isArray(messages) ? messages : [ messages ]).filter(function(m) {
		return m != null && String(m).trim() !== '';
	});
	if (!list.length) {
		box.style.display = 'none';
		dom.content(box, []);
		return;
	}
	box.className = 'alert-message ' + (level || 'warning');
	box.style.display = '';
	var nodes = [];
	if (title)
		nodes.push(E('p', { style: 'margin-top:0;font-weight:600;' }, title));
	list.forEach(function(msg, idx) {
		nodes.push(E('p', {
			style: api.WRAP_STYLE + (idx === list.length - 1 ? 'margin-bottom:0;' : 'margin-bottom:4px;')
		}, String(msg)));
	});
	dom.content(box, nodes);
}

function copyTextToClipboard(text) {
	if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function' && window.isSecureContext) {
		return navigator.clipboard.writeText(text);
	}
	return new Promise(function(resolve, reject) {
		var prevFocus = document.activeElement;
		var prevScrollX = window.pageXOffset || 0;
		var prevScrollY = window.pageYOffset || 0;
		var helper = document.createElement('textarea');
		helper.value = text;
		helper.setAttribute('readonly', 'readonly');
		helper.style.position = 'fixed';
		helper.style.top = '-9999px';
		helper.style.left = '-9999px';
		document.body.appendChild(helper);
		helper.focus();
		helper.select();
		var ok = false;
		try {
			ok = document.execCommand('copy');
		} catch (e) {
			ok = false;
		}
		document.body.removeChild(helper);
		window.scrollTo(prevScrollX, prevScrollY);
		if (prevFocus && typeof prevFocus.focus === 'function') {
			try { prevFocus.focus({ preventScroll: true }); } catch (e) {}
		}
		if (ok) resolve();
		else reject(new Error('浏览器拒绝剪贴板写入'));
	});
}

function formatPermanentBanError(res) {
	var code = firstNonEmpty(res && res.error_code, res && res.code, res && res.error).toUpperCase();
	var base = api.translateError(res, '永久拉黑失败');
	if (code === 'UNCOMMITTED_UCI_CHANGES')
		return base + '（请先前往“反向代理”或“入站防护”提交或重置草稿后再试）';
	if (code === 'CONFLICT_ALLOWLIST')
		return base + '（请先前往“入站防护 → 黑白名单”移除白名单冲突项）';
	if (code === 'PROTECTED_ADDRESS')
		return base + '（保护地址不可加入永久黑名单）';
	return base;
}

function formatLogsOutput(res, source) {
	res = res || {};
	var lines = [];
	var includeNft = (source === 'all' || source === 'nft');
	var includeSyslog = (source === 'all' || source === 'syslog');
	var includeWatch = (source === 'all' || source === 'watch');

	var ret = (res.retention && typeof res.retention === 'object') ? res.retention : {};

	var nftData = res.counters_summary || res.nft_counters || res.counters || null;
	var nftCount = 0;
	if (includeNft) {
		var nftScope = firstNonEmpty(ret.nft, '自上次防火墙规则应用起的内核实时累计');
		lines.push('=== nftables 内核计数（' + nftScope + '） ===');
		if (Array.isArray(nftData)) {
			if (!nftData.length) {
				lines.push('暂无内核计数数据。');
			} else {
				nftCount = nftData.length;
				nftData.forEach(function(row) {
					if (typeof row === 'string') {
						lines.push(row);
					} else if (row && typeof row === 'object') {
						var label = firstNonEmpty(row.label, row.name, row.rule, row.chain, 'rule');
						var pkts = api.fmtNum(row.packets != null ? row.packets : row.count);
						var bytes = row.bytes != null ? (' / ' + api.fmtBytes(row.bytes)) : '';
						lines.push('  ' + label + ' | ' + pkts + ' 包' + bytes);
					}
				});
			}
		} else if (nftData && typeof nftData === 'object') {
			var since = nftData.counters_since ? api.fmtTime(nftData.counters_since) : '未知';
			var totalPkts = nftData.total_dropped_packets != null ? api.fmtNum(nftData.total_dropped_packets) : '未知';
			var totalBytes = nftData.total_dropped_bytes != null ? api.fmtBytes(nftData.total_dropped_bytes) : '未知';
			lines.push('统计起点：' + since + ' | 总丢弃：' + totalPkts + ' 包（' + totalBytes + '）');
			var metricPairs = [
				[ '威胁情报', nftData.feed_packets, nftData.feed_bytes ],
				[ '地区过滤', nftData.geo_packets, nftData.geo_bytes ],
				[ '防扫描拦截', nftData.scan_packets, nftData.scan_bytes ],
				[ '动态封禁', nftData.dynamic_packets, nftData.dynamic_bytes ],
				[ 'Nginx 联动', nftData.nginx_packets, nftData.nginx_bytes ],
				[ '永久黑名单', nftData.block_packets, nftData.block_bytes ]
			];
			metricPairs.forEach(function(p) {
				if (p[1] != null || p[2] != null) {
					nftCount++;
					var bPart = p[2] != null ? (' / ' + api.fmtBytes(p[2])) : '';
					lines.push('  ' + p[0] + ' | ' + api.fmtNum(p[1]) + ' 包' + bPart);
				}
			});
			if (nftCount === 0 && nftData.total_dropped_packets == null)
				lines.push('暂无内核计数明细。');
		} else {
			lines.push('暂无内核计数数据。');
		}
	}

	var syslogData = res.syslog_events || res.firewall_logs || res.syslog || null;
	var syslogCount = 0;
	if (includeSyslog) {
		if (lines.length) lines.push('');
		var sysScope = firstNonEmpty(ret.syslog, '内核日志环缓冲区限速采样，非内核全量丢包计数');
		lines.push('=== 系统日志采样（限速采样 · ' + sysScope + '） ===');
		if (Array.isArray(syslogData)) {
			syslogCount = syslogData.length;
			if (!syslogData.length) {
				lines.push('暂无系统日志采样记录。');
			} else {
				syslogData.forEach(function(ev) {
					if (typeof ev === 'string') {
						lines.push(ev);
					} else if (ev && typeof ev === 'object') {
						var bits = [
							'[' + (ev.time ? api.fmtTime(ev.time) : '-') + ']',
							firstNonEmpty(ev.reason && (REASON_LABELS[ev.reason] || ev.reason), ev.tag, '采样'),
							firstNonEmpty(ev.ip, ev.src, '-')
						];
						if (ev.country) bits.push('(' + ev.country + ')');
						if (ev.proto || ev.port || ev.dpt)
							bits.push(firstNonEmpty(ev.proto, '-') + '/' + firstNonEmpty(ev.port, ev.dpt, '-'));
						if (ev.message) bits.push(ev.message);
						lines.push(bits.join(' '));
					}
				});
			}
		} else if (syslogData && typeof syslogData === 'object') {
			var evList = Array.isArray(syslogData.events) ? syslogData.events :
				(Array.isArray(syslogData.lines) ? syslogData.lines : null);
			var sampledTotal = syslogData.total_events != null ? syslogData.total_events : (evList ? evList.length : 0);
			var uniq = syslogData.unique_ips != null ? syslogData.unique_ips : 0;
			lines.push('采样条数：' + api.fmtNum(sampledTotal) + ' | 独立 IP：' + api.fmtNum(uniq) + '（仅代表限速采样日志）');
			if (evList && evList.length) {
				syslogCount = evList.length;
				evList.forEach(function(ev) {
					lines.push(typeof ev === 'string' ? ev : JSON.stringify(ev));
				});
			} else {
				var byReason = Array.isArray(syslogData.by_reason) ? syslogData.by_reason : [];
				var byCountry = Array.isArray(syslogData.by_country) ? syslogData.by_country : [];
				var byPort = Array.isArray(syslogData.by_port) ? syslogData.by_port : [];
				if (!byReason.length && !byCountry.length && !byPort.length) {
					lines.push('暂无系统日志采样记录。');
				} else {
					if (byReason.length) {
						lines.push('[按规则采样]');
						byReason.forEach(function(r) {
							syslogCount++;
							lines.push('  ' + (REASON_LABELS[r.reason] || r.reason || '未知') +
								' | 采样 ' + api.fmtNum(r.count) +
								' | 独立 IP ' + api.fmtNum(r.unique_ips) +
								' | 最近 ' + (r.last_time ? api.fmtTime(r.last_time) : '-'));
						});
					}
					if (byCountry.length) {
						lines.push('[按地区 Top]');
						byCountry.forEach(function(c) {
							syslogCount++;
							lines.push('  ' + (c.country || '未知') +
								' | 采样 ' + api.fmtNum(c.count) +
								' | 独立 IP ' + api.fmtNum(c.unique_ips) +
								' | 最近 ' + (c.last_time ? api.fmtTime(c.last_time) : '-'));
						});
					}
					if (byPort.length) {
						lines.push('[按端口 Top]');
						byPort.forEach(function(p) {
							syslogCount++;
							lines.push('  ' + (p.proto || '-') + '/' + (p.port || '-') +
								' | 采样 ' + api.fmtNum(p.count) +
								' | 独立 IP ' + api.fmtNum(p.unique_ips) +
								' | 最近 ' + (p.last_time ? api.fmtTime(p.last_time) : '-'));
						});
					}
				}
			}
		} else {
			lines.push('暂无系统日志采样记录。');
		}
	}

	var watchEvents = Array.isArray(res.watch_events) ? res.watch_events :
		(Array.isArray(res.nginx_events) ? res.nginx_events : []);
	var watchCount = watchEvents.length;
	if (includeWatch) {
		if (lines.length) lines.push('');
		var watchScope = firstNonEmpty(ret.watch, 'watch 内存环形缓冲区，仅保留脱敏 uri_cat，不含查询参数或凭据');
		lines.push('=== watch 内存事件（' + watchCount + ' 条 · ' + watchScope + '） ===');
		if (!watchEvents.length) {
			lines.push('暂无 watch 内存事件。');
		} else {
			watchEvents.forEach(function(ev) {
				if (!ev || typeof ev !== 'object') return;
				var hostPart = formatSitePort(ev.site || ev.host, ev.port) || '未知站点';
				var bits = [
					'[' + (ev.time ? api.fmtTime(ev.time) : '-') + ']',
					ev.ip || '-',
					hostPart,
					ev.status != null ? ev.status : 0,
					(ev.method || '-') + ' ' + sanitizeUriCat(ev)
				];
				if (ev.probe) bits.push('probe=1');
				if (ev.limit) bits.push('limit=' + ev.limit);
				if (ev.action) bits.push('action=' + ev.action);
				if (ev.reason) bits.push('reason=' + (REASON_LABELS[ev.reason] || ev.reason));
				lines.push(bits.join(' '));
			});
		}
	}

	return {
		lines: lines,
		nftCount: nftCount,
		syslogCount: syslogCount,
		watchCount: watchCount
	};
}

return baseclass.extend({
	createPanel: function(opts) {
		opts = opts || {};
		var onStatusRefresh = typeof opts.onStatusRefresh === 'function' ? opts.onStatusRefresh : function() {};

		var reqGuard = api.createReqGuard();
		var activeSubTab = 'bans';
		var externalPaused = false;
		var manualPaused = {
			linkage: false,
			logs: false
		};

		// ============================================================
		// Sub-tab switch bar (native LuCI buttons, zero ui.tabs pitfalls)
		// ============================================================
		var subTabSpecs = [
			{ id: 'bans', title: '活跃封禁' },
			{ id: 'linkage', title: '联动记录' },
			{ id: 'logs', title: '拦截日志' }
		];
		var subTabBtns = {};
		var subTabPanes = {};

		var subTabBar = E('div', {
			role: 'tablist',
			style: 'display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;'
		}, subTabSpecs.map(function(spec) {
			var btn = E('button', {
				type: 'button',
				role: 'tab',
				'aria-selected': spec.id === activeSubTab ? 'true' : 'false',
				'class': spec.id === activeSubTab ? 'cbi-button cbi-button-action' : 'cbi-button cbi-button-neutral',
				click: function() { switchSubTab(spec.id); }
			}, spec.title);
			subTabBtns[spec.id] = btn;
			return btn;
		}));

		// ============================================================
		// 1. 活跃封禁 (bans)
		// ============================================================
		var bansState = {
			search: '',
			source: 'all',
			site: '',
			sort: 'expires',
			order: 'desc',
			page: 1,
			pageSize: 20,
			busyAction: false,
			lastFetchedAt: ''
		};
		var bansFilterTimer = null;

		var banIpInput = E('input', {
			type: 'text',
			'class': 'cbi-input-text',
			placeholder: '输入 IPv4 或 IPv6',
			style: 'min-width:190px;'
		});
		var banDurationSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { value: '600' }, '10 分钟'),
			E('option', { value: '3600', selected: 'selected' }, '1 小时'),
			E('option', { value: '21600' }, '6 小时'),
			E('option', { value: '86400' }, '24 小时'),
			E('option', { value: '604800' }, '7 天')
		]);
		var banBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-apply',
			click: handleManualBan
		}, '手动临时封禁');

		var searchInput = E('input', {
			type: 'text',
			'class': 'cbi-input-text',
			placeholder: '搜索 IP / CIDR',
			style: 'min-width:160px;'
		});
		var sourceSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { value: 'all', selected: 'selected' }, '全部来源'),
			E('option', { value: 'scan' }, '防扫描'),
			E('option', { value: 'nginx' }, 'Nginx 联动'),
			E('option', { value: 'manual' }, '手动封禁'),
			E('option', { value: 'unknown' }, '未知来源')
		]);
		var siteInput = E('input', {
			type: 'text',
			'class': 'cbi-input-text',
			placeholder: '过滤站点（如 app.example.test）',
			style: 'min-width:180px;'
		});
		var sortSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { value: 'expires', selected: 'selected' }, '按剩余时长'),
			E('option', { value: 'ip' }, '按 IP'),
			E('option', { value: 'source' }, '按来源')
		]);
		var orderSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { value: 'desc', selected: 'selected' }, '降序'),
			E('option', { value: 'asc' }, '升序')
		]);
		var bansRefreshBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() { fetchBans(); }
		}, '刷新');

		var bansErrorBox = E('div', { 'class': 'alert-message danger', style: 'display:none;margin-bottom:10px;' });
		var bansWarnBox = E('div', { 'class': 'alert-message warning', style: 'display:none;margin-bottom:10px;' });
		var bansMetaBox = E('div', { 'class': 'cbi-section-descr', style: api.MONO_STYLE + 'margin-bottom:8px;' }, '正在读取活跃封禁列表…');
		var bansTableBox = E('div');

		function scheduleFilterFetch(immediate) {
			if (bansFilterTimer) {
				clearTimeout(bansFilterTimer);
				bansFilterTimer = null;
			}
			bansState.search = searchInput.value.trim();
			bansState.source = sourceSelect.value || 'all';
			bansState.site = siteInput.value.trim();
			bansState.sort = sortSelect.value || 'expires';
			bansState.order = orderSelect.value || 'desc';
			bansState.page = 1;
			if (immediate) {
				fetchBans();
			} else {
				bansFilterTimer = setTimeout(function() {
					bansFilterTimer = null;
					fetchBans();
				}, 250);
			}
		}

		searchInput.addEventListener('input', function() { scheduleFilterFetch(false); });
		searchInput.addEventListener('keydown', function(ev) {
			if (ev.key === 'Enter') { ev.preventDefault(); scheduleFilterFetch(true); }
		});
		siteInput.addEventListener('input', function() { scheduleFilterFetch(false); });
		siteInput.addEventListener('keydown', function(ev) {
			if (ev.key === 'Enter') { ev.preventDefault(); scheduleFilterFetch(true); }
		});
		sourceSelect.addEventListener('change', function() { scheduleFilterFetch(true); });
		sortSelect.addEventListener('change', function() { scheduleFilterFetch(true); });
		orderSelect.addEventListener('change', function() { scheduleFilterFetch(true); });

		function handleManualBan() {
			var ip = banIpInput.value.trim();
			var timeout = Number(banDurationSelect.value || 3600);
			if (!api.isValidIP(ip)) {
				ui.addNotification(null, E('p', '请输入合法的 IPv4 或 IPv6 地址。'), 'danger');
				return;
			}
			banBtn.disabled = true;
			api.callBan(ip, timeout).then(function(res) {
				if (res && res.ok) {
					banIpInput.value = '';
					var warnMsg = res.warning ? ('（' + api.translateError(res.warning, res.warning) + '）') : '';
					ui.addNotification(null, E('p', '已临时封禁 ' + ip + warnMsg), res.warning ? 'warning' : 'info');
					fetchBans();
					onStatusRefresh();
					return;
				}
				ui.addNotification(null, E('p', '封禁失败：' + api.translateError(res, '未知错误')), 'danger');
			}).catch(function(err) {
				ui.addNotification(null, E('p', '封禁异常：' + api.translateError(err, String(err))), 'danger');
			}).finally(function() {
				banBtn.disabled = false;
			});
		}

		function openPermanentBanModal(ip) {
			var busyModal = false;
			var cancelBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-neutral',
				click: function() {
					if (!busyModal) ui.hideModal();
				}
			}, '取消');
			var confirmBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-remove',
				click: function() {
					if (busyModal) return;
					busyModal = true;
					cancelBtn.disabled = true;
					confirmBtn.disabled = true;
					confirmBtn.textContent = '提交中…';

					api.callBanPermanent(ip).then(function(res) {
						ui.hideModal();
						if (res && res.ok) {
							if (res.saved_not_applied) {
								ui.addNotification(null, E('p',
									'已将 ' + ip + ' 写入并提交 GuardLab 永久黑名单配置，但防火墙尚未完成应用（saved_not_applied）：' +
									(res.warning ? api.translateError(res.warning, res.warning) : '请前往“概览”或“入站防护”手动重新应用规则。')),
									'warning');
							} else if (res.warning) {
								ui.addNotification(null, E('p', '已将 ' + ip + ' 加入永久黑名单：' + api.translateError(res.warning, res.warning)), 'warning');
							} else {
								ui.addNotification(null, E('p', '已将 ' + ip + ' 加入永久黑名单并应用生效。'), 'info');
							}
							fetchBans();
							onStatusRefresh();
							return;
						}
						ui.addNotification(null, E('p', '永久拉黑失败：' + formatPermanentBanError(res)), 'danger');
					}).catch(function(err) {
						ui.hideModal();
						ui.addNotification(null, E('p', '永久拉黑异常：' + api.translateError(err, String(err))), 'danger');
					});
				}
			}, '确认永久拉黑');

			ui.showModal('确认永久拉黑', [
				E('p', {}, [
					'目标 IP：',
					E('strong', { style: api.MONO_STYLE + api.WRAP_STYLE }, ip)
				]),
				E('p', { style: api.WRAP_STYLE }, '将把 ' + ip + ' 加入永久黑名单，写入并提交 GuardLab 配置；若存在未提交草稿将拒绝操作。'),
				E('div', { 'class': 'right' }, [
					cancelBtn,
					document.createTextNode(' '),
					confirmBtn
				])
			]);
		}

		function renderBansResponse(res) {
			if (!res || typeof res !== 'object' || !res.ok || res.kernel_error) {
				var errMsg = (res && res.kernel_error)
					? ('内核封禁集合读取失败：' + api.translateError(res.kernel_error, String(res.kernel_error)))
					: ('活跃封禁列表读取失败：' + api.translateError(res, '未知错误'));
				renderAlert(bansErrorBox, 'danger', '无法读取活跃封禁列表', [ errMsg ]);
				renderAlert(bansWarnBox, 'warning', null, []);
				bansMetaBox.textContent = '读取失败（' + nowText() + '）';
				dom.content(bansTableBox, []);
				return;
			}

			renderAlert(bansErrorBox, 'danger', null, []);

			var warnings = [];
			if (res.mmdb_error)
				warnings.push('归属地数据库查询异常：' + api.translateError(res.mmdb_error, String(res.mmdb_error)));
			if (res.watch_error)
				warnings.push('联动记录元数据查询异常：' + api.translateError(res.watch_error, String(res.watch_error)));
			if (Array.isArray(res.warnings)) {
				res.warnings.forEach(function(w) {
					if (w) warnings.push(api.translateError(w, String(w)));
				});
			}
			renderAlert(bansWarnBox, 'warning', warnings.length ? '部分辅助数据读取异常' : null, warnings);

			var items = Array.isArray(res.items) ? res.items :
				(Array.isArray(res.bans) ? res.bans :
				(Array.isArray(res.entries) ? res.entries : []));
			var total = (typeof res.total === 'number' && isFinite(res.total)) ? res.total :
				((typeof res.total_count === 'number' && isFinite(res.total_count)) ? res.total_count : items.length);
			var pageSize = (typeof res.page_size === 'number' && res.page_size > 0) ? res.page_size : bansState.pageSize;
			var totalPages = (typeof res.total_pages === 'number' && res.total_pages > 0)
				? res.total_pages
				: Math.max(1, Math.ceil(total / pageSize));

			if (total > 0 && items.length === 0 && bansState.page > totalPages) {
				bansState.page = totalPages;
				fetchBans();
				return;
			}
			if (bansState.page > totalPages)
				bansState.page = totalPages;

			bansState.lastFetchedAt = nowText();
			bansMetaBox.textContent = '共 ' + api.fmtNum(total) + ' 条活跃封禁 · 第 ' + bansState.page + ' / ' + totalPages + ' 页 · 最近刷新：' + bansState.lastFetchedAt;

			if (!items.length) {
				var emptyText = (bansState.search || bansState.source !== 'all' || bansState.site)
					? '当前筛选条件下无活跃封禁记录（共 0 条）。'
					: '当前无活跃封禁记录（共 0 条）。';
				dom.content(bansTableBox, [ E('p', { 'class': 'cbi-section-descr' }, emptyText) ]);
				return;
			}

			var rows = items.map(function(item) {
				var ip = String(item.ip || '');
				var remSec = computeRemainingSec(item);
				var unbanBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-neutral',
					click: function() {
						if (bansState.busyAction) return;
						bansState.busyAction = true;
						unbanBtn.disabled = true;
						permBtn.disabled = true;
						api.callUnban(ip).then(function(r) {
							if (r && r.ok) {
								ui.addNotification(null, E('p', '已解封 ' + ip), 'info');
								fetchBans();
								onStatusRefresh();
							} else {
								ui.addNotification(null, E('p', '解封失败：' + api.translateError(r, '未知错误')), 'danger');
							}
						}).catch(function(err) {
							ui.addNotification(null, E('p', '解封异常：' + api.translateError(err, String(err))), 'danger');
						}).finally(function() {
							bansState.busyAction = false;
							unbanBtn.disabled = false;
							permBtn.disabled = false;
						});
					}
				}, '解封');

				var permBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-remove',
					click: function() {
						if (!bansState.busyAction)
							openPermanentBanModal(ip);
					}
				}, '永久拉黑');

				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', style: api.MONO_STYLE + api.WRAP_STYLE }, ip || '—'),
					E('td', { 'class': 'td' }, firstNonEmpty(item.country, item.region, '未知')),
					E('td', { 'class': 'td' }, renderSourceBadges(item)),
					E('td', { 'class': 'td', style: api.WRAP_STYLE }, formatBanReasonSite(item)),
					E('td', { 'class': 'td', style: api.MONO_STYLE }, remSec != null ? api.fmtDuration(remSec) : '—'),
					E('td', { 'class': 'td right' }, [
						E('div', { style: 'display:inline-flex;flex-wrap:wrap;gap:6px;justify-content:flex-end;' }, [
							unbanBtn,
							permBtn
						])
					])
				]);
			});

			var tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, 'IP'),
					E('th', { 'class': 'th' }, '国家/地区'),
					E('th', { 'class': 'th' }, '来源'),
					E('th', { 'class': 'th' }, '原因 / 站点'),
					E('th', { 'class': 'th' }, '剩余时长'),
					E('th', { 'class': 'th right' }, '操作')
				])
			].concat(rows));

			var children = [ tbl ];
			if (totalPages > 1) {
				children.push(E('div', { style: 'margin-top:10px;display:flex;flex-wrap:wrap;align-items:center;gap:10px;' }, [
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-neutral',
						disabled: bansState.page <= 1 ? 'disabled' : null,
						click: function() {
							if (bansState.page > 1) {
								bansState.page--;
								fetchBans();
							}
						}
					}, '上一页'),
					E('span', { style: api.MONO_STYLE }, '第 ' + bansState.page + ' / ' + totalPages + ' 页'),
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-neutral',
						disabled: bansState.page >= totalPages ? 'disabled' : null,
						click: function() {
							if (bansState.page < totalPages) {
								bansState.page++;
								fetchBans();
							}
						}
					}, '下一页')
				]));
			}
			dom.content(bansTableBox, children);
		}

		function fetchBans() {
			var seq = reqGuard.next('bans');
			return api.callBans(
				bansState.search,
				bansState.source,
				bansState.site,
				bansState.sort,
				bansState.order,
				bansState.page,
				bansState.pageSize
			).then(function(res) {
				if (!reqGuard.isLatest('bans', seq))
					return;
				renderBansResponse(res);
			}).catch(function(err) {
				if (!reqGuard.isLatest('bans', seq))
					return;
				renderAlert(bansErrorBox, 'danger', '无法读取活跃封禁列表', [
					api.translateError(err, 'RPC 请求失败，请稍后重试')
				]);
				renderAlert(bansWarnBox, 'warning', null, []);
				bansMetaBox.textContent = '读取失败（' + nowText() + '）';
				dom.content(bansTableBox, []);
			});
		}

		subTabPanes.bans = E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [
			E('h3', { style: 'margin-top:0;' }, '活跃封禁'),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;' }, [
				banIpInput,
				banDurationSelect,
				banBtn
			]),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;' }, [
				searchInput,
				sourceSelect,
				siteInput,
				sortSelect,
				orderSelect,
				bansRefreshBtn
			]),
			bansErrorBox,
			bansWarnBox,
			bansMetaBox,
			bansTableBox
		]);

		// ============================================================
		// 2. 联动记录 (linkage)
		// ============================================================
		var linkageLoaded = false;
		var linkageErrorBox = E('div', { 'class': 'alert-message danger', style: 'display:none;margin-bottom:10px;' });
		var linkageWarnBox = E('div', { 'class': 'alert-message warning', style: 'display:none;margin-bottom:10px;' });
		var linkageMetaBox = E('div', { 'class': 'cbi-section-descr', style: api.MONO_STYLE + 'margin-bottom:8px;' }, '正在读取联动记录…');
		var linkageTableBox = E('div');

		var linkagePauseBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() { togglePause('linkage'); }
		}, '暂停刷新');
		var linkageRefreshBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() { fetchLinkage(); }
		}, '立即刷新');

		function renderLinkageResponse(res) {
			linkageLoaded = true;
			var records = res && Array.isArray(res.records) ? res.records :
				(res && Array.isArray(res.items) ? res.items :
				(res && Array.isArray(res.linkage_bans) ? res.linkage_bans :
				(res && Array.isArray(res.events) ? res.events :
				(res && Array.isArray(res.bans) ? res.bans : []))));

			var errList = normalizeErrorList(res && res.errors);
			var fatalErr = '';
			if (!res || typeof res !== 'object' || res.ok === false)
				fatalErr = api.translateError(res, '联动记录读取失败');
			else if (res.ipc_error)
				fatalErr = 'watch IPC 读取失败：' + api.translateError(res.ipc_error, String(res.ipc_error));
			else if (res.watch_error)
				fatalErr = 'watch 状态读取失败：' + api.translateError(res.watch_error, String(res.watch_error));

			if (fatalErr || (errList.length && !records.length)) {
				var allMsgs = fatalErr ? [ fatalErr ].concat(errList) : errList;
				renderAlert(linkageErrorBox, 'danger', '无法读取联动记录', allMsgs);
				renderAlert(linkageWarnBox, 'warning', null, []);
				linkageMetaBox.textContent = '读取失败（' + nowText() + '）' + (isTabPaused('linkage') ? ' · 已暂停刷新' : '');
				dom.content(linkageTableBox, []);
				return;
			}

			renderAlert(linkageErrorBox, 'danger', null, []);
			renderAlert(linkageWarnBox, 'warning', errList.length ? '部分联动数据源异常' : null, errList);

			var bannedCount = 0;
			var monitorCount = 0;
			var otherCount = 0;
			records.forEach(function(rec) {
				var key = outcomeKey(rec);
				if (key === 'banned') bannedCount++;
				else if (key === 'monitor') monitorCount++;
				else otherCount++;
			});

			var pauseTag = isTabPaused('linkage') ? ' · 已暂停刷新' : '';
			linkageMetaBox.textContent = '共 ' + api.fmtNum(records.length) + ' 条联动记录（已封禁 ' +
				api.fmtNum(bannedCount) + '，仅观察 ' + api.fmtNum(monitorCount) + '，其他 ' +
				api.fmtNum(otherCount) + '；仅观察不计入实际封禁）· 最近刷新：' + nowText() + pauseTag;

			if (!records.length) {
				dom.content(linkageTableBox, [
					E('p', { 'class': 'cbi-section-descr' }, '当前无联动记录（共 0 条）。')
				]);
				return;
			}

			var rows = records.map(function(rec) {
				var key = outcomeKey(rec);
				var outcomeText = OUTCOME_LABELS[key] || (rec && rec.outcome ? String(rec.outcome) : '未知');
				var siteText = formatSitePort(rec && (rec.site || rec.host), rec && rec.port) || '未知';
				var reasonRaw = firstNonEmpty(rec && rec.reason);
				var reasonText = reasonRaw ? (REASON_LABELS[reasonRaw] || reasonRaw) : '未知';
				var deadlineText = (rec && typeof rec.expires_at === 'number' && rec.expires_at > 0)
					? api.fmtEpoch(rec.expires_at)
					: '—';

				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', style: api.MONO_STYLE }, api.fmtTime(rec && (rec.time || rec.ts || rec.created_at))),
					E('td', { 'class': 'td', style: api.MONO_STYLE + api.WRAP_STYLE }, firstNonEmpty(rec && rec.ip, '未知')),
					E('td', { 'class': 'td' }, firstNonEmpty(rec && rec.country, rec && rec.region, '未知')),
					E('td', { 'class': 'td', style: api.WRAP_STYLE }, siteText),
					E('td', { 'class': 'td', style: api.WRAP_STYLE }, reasonText),
					E('td', { 'class': 'td', style: api.MONO_STYLE }, deadlineText),
					E('td', { 'class': 'td' }, E('span', { 'class': 'label' }, outcomeText))
				]);
			});

			dom.content(linkageTableBox, [
				E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, '时间'),
						E('th', { 'class': 'th' }, 'IP'),
						E('th', { 'class': 'th' }, '地区'),
						E('th', { 'class': 'th' }, '站点'),
						E('th', { 'class': 'th' }, '原因'),
						E('th', { 'class': 'th' }, '截止时间'),
						E('th', { 'class': 'th' }, '结果')
					])
				].concat(rows))
			]);
		}

		function fetchLinkage() {
			var seq = reqGuard.next('linkage');
			return api.callEvents('linkage', 'watch', 200).then(function(res) {
				if (!reqGuard.isLatest('linkage', seq))
					return;
				renderLinkageResponse(res);
			}).catch(function(err) {
				if (!reqGuard.isLatest('linkage', seq))
					return;
				linkageLoaded = true;
				renderAlert(linkageErrorBox, 'danger', '无法读取联动记录', [
					api.translateError(err, 'RPC 请求失败，请稍后重试')
				]);
				renderAlert(linkageWarnBox, 'warning', null, []);
				linkageMetaBox.textContent = '读取失败（' + nowText() + '）' + (isTabPaused('linkage') ? ' · 已暂停刷新' : '');
				dom.content(linkageTableBox, []);
			});
		}

		subTabPanes.linkage = E('div', { 'class': 'cbi-section', style: 'display:none;margin-top:0;' }, [
			E('h3', { style: 'margin-top:0;' }, '联动记录'),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;' }, [
				linkagePauseBtn,
				linkageRefreshBtn
			]),
			linkageErrorBox,
			linkageWarnBox,
			linkageMetaBox,
			linkageTableBox
		]);

		// ============================================================
		// 3. 拦截日志 (logs)
		// ============================================================
		var logsLoaded = false;
		var logsSource = 'all';
		var allLogLines = [];
		var logsLastFetchedAt = '';
		var logsPendingOverwrite = false;

		var logsSummaryBox = E('div', { style: 'margin-bottom:10px;' });
		var logsErrorBox = E('div', { 'class': 'alert-message danger', style: 'display:none;margin-bottom:10px;' });
		var logsWarnBox = E('div', { 'class': 'alert-message warning', style: 'display:none;margin-bottom:10px;' });
		var logsMetaBox = E('div', { 'class': 'cbi-section-descr', style: api.MONO_STYLE + 'margin-bottom:8px;' }, '正在读取拦截日志…');

		var logsSourceSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { value: 'all', selected: 'selected' }, '全部来源'),
			E('option', { value: 'nft' }, 'nftables 内核计数'),
			E('option', { value: 'syslog' }, '系统日志采样'),
			E('option', { value: 'watch' }, 'watch 内存事件')
		]);
		var logsSearchInput = E('input', {
			type: 'text',
			'class': 'cbi-input-text',
			placeholder: '本地过滤当前日志…',
			style: 'min-width:190px;'
		});
		var logsPauseBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() { togglePause('logs'); }
		}, '暂停刷新');
		var logsRefreshBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() { fetchLogs(true); }
		}, '立即刷新');
		var logsCopyBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral',
			click: function() {
				var content = logsTextarea.value || '';
				copyTextToClipboard(content).then(function() {
					ui.addNotification(null, E('p', '已复制当前显示结果到剪贴板。'), 'info');
				}).catch(function(err) {
					ui.addNotification(null, E('p', '复制失败：' + String(err)), 'warning');
				});
			}
		}, '复制当前结果');

		var logsTextarea = E('textarea', {
			readonly: 'readonly',
			rows: '20',
			style: 'width:100%;font-family:monospace;font-size:12px;box-sizing:border-box;resize:vertical;' + api.WRAP_STYLE
		});

		function hasActiveTextSelection() {
			return typeof logsTextarea.selectionStart === 'number' &&
				typeof logsTextarea.selectionEnd === 'number' &&
				logsTextarea.selectionStart !== logsTextarea.selectionEnd;
		}

		function filterLogLines() {
			var q = logsSearchInput.value.trim().toLowerCase();
			if (!q)
				return allLogLines.slice();
			return allLogLines.filter(function(line) {
				return line.toLowerCase().indexOf(q) !== -1;
			});
		}

		function updateLogsMeta(displayedCount) {
			var pauseTag = isTabPaused('logs') ? ' · 已暂停刷新' : '';
			var pendingTag = logsPendingOverwrite ? ' · 检测到文本选择，暂缓覆写' : '';
			var fetchTag = logsLastFetchedAt || '未刷新';
			logsMetaBox.textContent = '当前显示 ' + api.fmtNum(displayedCount) + ' / ' +
				api.fmtNum(allLogLines.length) + ' 行 · 最近拉取：' + fetchTag + pauseTag + pendingTag;
		}

		function applyTextareaFilter(forceOverwrite) {
			var filtered = filterLogLines();
			var nextText = filtered.join('\n');
			if (!forceOverwrite && hasActiveTextSelection()) {
				logsPendingOverwrite = true;
				updateLogsMeta(filtered.length);
				return;
			}
			logsPendingOverwrite = false;
			if (logsTextarea.value !== nextText) {
				var prevScrollTop = logsTextarea.scrollTop;
				var wasFocused = (document.activeElement === logsTextarea);
				var prevStart = logsTextarea.selectionStart;
				var prevEnd = logsTextarea.selectionEnd;

				logsTextarea.value = nextText;
				logsTextarea.scrollTop = prevScrollTop;

				if (wasFocused && typeof prevStart === 'number' && typeof prevEnd === 'number') {
					var maxLen = nextText.length;
					try {
						logsTextarea.setSelectionRange(Math.min(prevStart, maxLen), Math.min(prevEnd, maxLen));
					} catch (e) {}
				}
			}
			updateLogsMeta(filtered.length);
		}

		function renderLogsSummary(res, counts) {
			res = res || {};
			var ret = (res.retention && typeof res.retention === 'object') ? res.retention : {};
			var nftData = res.counters_summary || res.nft_counters || res.counters || null;
			var sysData = res.syslog_events || res.firewall_logs || res.syslog || null;
			var watchEvents = Array.isArray(res.watch_events) ? res.watch_events :
				(Array.isArray(res.nginx_events) ? res.nginx_events : []);

			var nftText = '未查询 / 无数据';
			if (Array.isArray(nftData)) {
				nftText = nftData.length + ' 项规则计数';
			} else if (nftData && typeof nftData === 'object') {
				var pkts = nftData.total_dropped_packets != null ? api.fmtNum(nftData.total_dropped_packets) + ' 包' : '—';
				var bytes = nftData.total_dropped_bytes != null ? api.fmtBytes(nftData.total_dropped_bytes) : '—';
				var since = nftData.counters_since ? api.fmtTime(nftData.counters_since) : '未知';
				nftText = '累计丢弃 ' + pkts + '（' + bytes + '）· 统计起点：' + since;
			}
			nftText += ' · 保留范围：' + firstNonEmpty(ret.nft, '自上次防火墙规则应用起的内核累计');

			var sysText = '未查询 / 无数据';
			if (Array.isArray(sysData)) {
				sysText = api.fmtNum(sysData.length) + ' 条采样日志（限速采样，非内核全量丢包计数）';
			} else if (sysData && typeof sysData === 'object') {
				var evTotal = sysData.total_events != null ? api.fmtNum(sysData.total_events) : api.fmtNum(counts.syslogCount);
				var uniqIPs = sysData.unique_ips != null ? api.fmtNum(sysData.unique_ips) : '0';
				sysText = '采样 ' + evTotal + ' 次 / 独立 IP ' + uniqIPs + ' 个（限速采样，非内核全量丢包计数）';
			}
			sysText += ' · 保留范围：' + firstNonEmpty(ret.syslog, '系统日志环缓冲区最近记录');

			var watchText = api.fmtNum(watchEvents.length) + ' 条内存事件（仅记录脱敏 uri_cat，零查询参数与凭据）' +
				' · 保留范围：' + firstNonEmpty(ret.watch, 'watch 进程内存环缓冲区最近 500 条');

			dom.content(logsSummaryBox, [
				E('table', { 'class': 'table' }, [
					api.kvRow('nftables 内核计数', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, nftText)),
					api.kvRow('系统日志采样（限速采样）', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, sysText)),
					api.kvRow('watch 内存事件', E('span', { style: api.MONO_STYLE + api.WRAP_STYLE }, watchText))
				])
			]);
		}

		function renderLogsResponse(res, forceOverwrite) {
			logsLoaded = true;
			logsLastFetchedAt = res && res.collected_at ? api.fmtTime(res.collected_at) : nowText();

			if (!res || typeof res !== 'object' || !res.ok) {
				var errMsg = api.translateError(res, '拦截日志读取失败');
				var failList = [ errMsg ].concat(normalizeErrorList(res && res.errors));
				renderAlert(logsErrorBox, 'danger', '无法读取拦截日志', failList);
				renderAlert(logsWarnBox, 'warning', null, []);
				renderLogsSummary({}, { nftCount: 0, syslogCount: 0, watchCount: 0 });
				allLogLines = [];
				applyTextareaFilter(false);
				return;
			}

			renderAlert(logsErrorBox, 'danger', null, []);
			var errList = normalizeErrorList(res.errors);
			renderAlert(logsWarnBox, 'warning', errList.length ? '部分日志来源读取异常' : null, errList);

			var formatted = formatLogsOutput(res, logsSource);
			renderLogsSummary(res, formatted);
			allLogLines = formatted.lines;
			applyTextareaFilter(!!forceOverwrite);
		}

		function fetchLogs(forceOverwrite) {
			var seq = reqGuard.next('logs');
			return api.callEvents('logs', logsSource, 200).then(function(res) {
				if (!reqGuard.isLatest('logs', seq))
					return;
				renderLogsResponse(res, forceOverwrite);
			}).catch(function(err) {
				if (!reqGuard.isLatest('logs', seq))
					return;
				logsLoaded = true;
				logsLastFetchedAt = nowText();
				renderAlert(logsErrorBox, 'danger', '无法读取拦截日志', [
					api.translateError(err, 'RPC 请求失败，请稍后重试')
				]);
				renderAlert(logsWarnBox, 'warning', null, []);
				updateLogsMeta(filterLogLines().length);
			});
		}

		logsSourceSelect.addEventListener('change', function() {
			logsSource = logsSourceSelect.value || 'all';
			fetchLogs(true);
		});

		logsSearchInput.addEventListener('input', function() {
			applyTextareaFilter(true);
		});

		subTabPanes.logs = E('div', { 'class': 'cbi-section', style: 'display:none;margin-top:0;' }, [
			E('h3', { style: 'margin-top:0;' }, '拦截日志'),
			logsSummaryBox,
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;' }, [
				logsSourceSelect,
				logsSearchInput,
				logsPauseBtn,
				logsRefreshBtn,
				logsCopyBtn
			]),
			logsErrorBox,
			logsWarnBox,
			logsMetaBox,
			logsTextarea
		]);

		// ============================================================
		// Pause & sub-tab lifecycle coordination
		// ============================================================
		function isTabPaused(tabId) {
			if (externalPaused) return true;
			if (tabId === 'linkage' || tabId === 'logs')
				return !!manualPaused[tabId];
			return false;
		}

		function updatePauseButtons() {
			var linkPaused = isTabPaused('linkage');
			linkagePauseBtn.textContent = linkPaused ? '恢复刷新' : '暂停刷新';
			linkagePauseBtn.className = linkPaused ? 'cbi-button cbi-button-apply' : 'cbi-button cbi-button-neutral';

			var logPaused = isTabPaused('logs');
			logsPauseBtn.textContent = logPaused ? '恢复刷新' : '暂停刷新';
			logsPauseBtn.className = logPaused ? 'cbi-button cbi-button-apply' : 'cbi-button cbi-button-neutral';
		}

		function togglePause(tabId) {
			if (isTabPaused(tabId)) {
				externalPaused = false;
				manualPaused[tabId] = false;
				updatePauseButtons();
				if (tabId === 'linkage')
					fetchLinkage();
				else if (tabId === 'logs')
					fetchLogs(true);
			} else {
				manualPaused[tabId] = true;
				updatePauseButtons();
				if (tabId === 'logs')
					updateLogsMeta(filterLogLines().length);
			}
		}

		function switchSubTab(nextId) {
			if (!subTabPanes[nextId] || nextId === activeSubTab)
				return;
			activeSubTab = nextId;
			subTabSpecs.forEach(function(spec) {
				var isCurrent = spec.id === activeSubTab;
				subTabBtns[spec.id].className = isCurrent ? 'cbi-button cbi-button-action' : 'cbi-button cbi-button-neutral';
				subTabBtns[spec.id].setAttribute('aria-selected', isCurrent ? 'true' : 'false');
				subTabPanes[spec.id].style.display = isCurrent ? '' : 'none';
			});
			if (activeSubTab === 'bans') {
				fetchBans();
			} else if (activeSubTab === 'linkage') {
				if (!isTabPaused('linkage') || !linkageLoaded)
					fetchLinkage();
			} else if (activeSubTab === 'logs') {
				if (!isTabPaused('logs') || !logsLoaded)
					fetchLogs(false);
			}
		}

		function refreshActive() {
			if (externalPaused)
				return Promise.resolve();
			if (activeSubTab === 'bans')
				return fetchBans();
			if (activeSubTab === 'linkage') {
				if (isTabPaused('linkage') && linkageLoaded)
					return Promise.resolve();
				return fetchLinkage();
			}
			if (activeSubTab === 'logs') {
				if (isTabPaused('logs') && logsLoaded)
					return Promise.resolve();
				return fetchLogs(false);
			}
			return Promise.resolve();
		}

		function setPaused(paused) {
			externalPaused = !!paused;
			updatePauseButtons();
			if (activeSubTab === 'logs' && logsLoaded)
				updateLogsMeta(filterLogLines().length);
		}

		function getActiveSubTab() {
			return activeSubTab;
		}

		var rootNode = E('div', {}, [
			subTabBar,
			subTabPanes.bans,
			subTabPanes.linkage,
			subTabPanes.logs
		]);

		updatePauseButtons();

		return {
			node: rootNode,
			refreshActive: refreshActive,
			setPaused: setPaused,
			getActiveSubTab: getActiveSubTab
		};
	}
});

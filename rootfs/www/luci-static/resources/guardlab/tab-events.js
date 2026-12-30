'use strict';
'require baseclass';
'require ui';
'require dom';
'require guardlab.api as api';

var SOURCE_LABELS = {
	scan: '防扫描',
	nginx: '反代联动',
	manual: '手动封禁',
	unknown: '未知'
};

var REASON_LABELS = {
	probe: '敏感路径探测',
	burst: '高频异常请求',
	manual: '手动封禁',
	scan: '端口扫描',
	nginx: '反代联动',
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
	failed: '失败',
	ban_failed: '失败',
	error: '失败',
	unbanned: '已解除',
	unban: '已解除'
};

var LOG_SOURCE_NAMES = {
	nft: '防火墙统计',
	syslog: '防火墙拦截',
	watch: '反代联动',
	firewall: '防火墙拦截',
	nginx: '反代联动',
	linkage: '反代联动'
};

var SUBTABS = { bans: 1, linkage: 1, logs: 1 };

function firstNonEmpty() {
	for (var i = 0; i < arguments.length; i++) {
		var v = arguments[i];
		if (v != null && String(v).trim() !== '')
			return String(v).trim();
	}
	return '';
}

function getSavedSubTab() {
	try {
		var t = window.sessionStorage.getItem('guardlab.events_subtab');
		return (t && SUBTABS[t]) ? t : 'bans';
	} catch (e) {
		return 'bans';
	}
}

function setSavedSubTab(tab) {
	if (!tab || !SUBTABS[tab]) return;
	try {
		window.sessionStorage.setItem('guardlab.events_subtab', tab);
	} catch (e) {}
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

function renderSourceText(item) {
	return normalizeBanSources(item).map(function(src) {
		return SOURCE_LABELS[src] || src || '未知';
	}).join(' / ');
}

function formatSitePort(site, port) {
	var s = firstNonEmpty(site);
	if (!s || s === '__fallback__')
		return port ? ('端口 ' + port) : '';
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

function formatPermanentBanError(res) {
	var code = firstNonEmpty(res && res.error_code, res && res.code, res && res.error).toUpperCase();
	var base = api.translateError(res, '永久拉黑失败');
	if (code === 'UNCOMMITTED_UCI_CHANGES')
		return base + '（请先保存或重置未提交的配置修改）';
	if (code === 'CONFLICT_ALLOWLIST')
		return base + '（该 IP 在永久白名单中，请先在“入站防护 → 黑白名单”移除）';
	if (code === 'PROTECTED_ADDRESS')
		return base + '（内网或保留地址不可加入永久黑名单）';
	return base;
}

function buildTopSection(title, colLabel, rows, formatKey, monoKey) {
	if (!Array.isArray(rows) || !rows.length)
		return null;
	var trs = rows.map(function(row) {
		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', style: monoKey ? (api.MONO_STYLE + api.WRAP_STYLE) : api.WRAP_STYLE }, formatKey(row)),
			E('td', { 'class': 'td', style: api.MONO_STYLE }, api.fmtNum(row.count)),
			E('td', { 'class': 'td', style: api.MONO_STYLE }, api.fmtNum(row.unique_ips)),
			E('td', { 'class': 'td', style: api.MONO_STYLE + 'white-space:nowrap;' }, row.last_time ? (/^\d{2}-\d{2}\s/.test(String(row.last_time)) ? String(row.last_time) : api.fmtTime(row.last_time)) : '—')
		]);
	});
	return E('div', { style: 'margin-bottom:14px;' }, [
		E('h4', { style: 'margin:0 0 6px 0;' }, title),
		E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, colLabel),
				E('th', { 'class': 'th' }, '拦截次数'),
				E('th', { 'class': 'th' }, '独立 IP'),
				E('th', { 'class': 'th' }, '最近时间')
			])
		].concat(trs))
	]);
}

return baseclass.extend({
	createPanel: function(opts) {
		opts = opts || {};
		var onStatusRefresh = typeof opts.onStatusRefresh === 'function' ? opts.onStatusRefresh : function() {};

		var reqGuard = api.createReqGuard();
		var activeSubTab = getSavedSubTab();
		var externalPaused = false;

		// ============================================================
		// Native LuCI secondary tab bar (matches 入站防护)
		// ============================================================
		var subTabSpecs = [
			{ id: 'bans', title: '当前封禁' },
			{ id: 'linkage', title: '反代联动' },
			{ id: 'logs', title: '拦截日志' }
		];
		var subTabItems = {};
		var subTabPanes = {};

		var subTabMenu = E('ul', { 'class': 'cbi-tabmenu' }, subTabSpecs.map(function(spec) {
			var li = E('li', {
				'class': spec.id === activeSubTab ? 'cbi-tab' : 'cbi-tab-disabled',
				'data-tab': spec.id
			}, [
				E('a', {
					href: '#',
					click: function(ev) {
						ev.preventDefault();
						switchSubTab(spec.id);
					}
				}, spec.title)
			]);
			subTabItems[spec.id] = li;
			return li;
		}));

		// ============================================================
		// 1. 当前封禁 (bans)
		// ============================================================
		var bansState = {
			search: '',
			source: 'all',
			page: 1,
			pageSize: 20,
			busyAction: false
		};
		var bansFilterTimer = null;

		var searchInput = E('input', {
			type: 'text',
			'class': 'cbi-input-text',
			placeholder: '搜索 IP',
			style: 'width:180px;'
		});
		var sourceSelect = E('select', { 'class': 'cbi-input-select', style: 'width:auto;' }, [
			E('option', { value: 'all', selected: 'selected' }, '全部来源'),
			E('option', { value: 'scan' }, '防扫描'),
			E('option', { value: 'nginx' }, '反代联动')
		]);

		var bansErrorBox = E('div', { 'class': 'alert-message danger', style: 'display:none;margin-bottom:10px;' });
		var bansWarnBox = E('div', { 'class': 'alert-message warning', style: 'display:none;margin-bottom:10px;' });
		var bansTableBox = E('div', {}, [ E('p', { 'class': 'cbi-section-descr' }, '正在加载…') ]);

		function scheduleFilterFetch(immediate) {
			if (bansFilterTimer) {
				clearTimeout(bansFilterTimer);
				bansFilterTimer = null;
			}
			bansState.search = searchInput.value.trim();
			bansState.source = sourceSelect.value || 'all';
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
		sourceSelect.addEventListener('change', function() { scheduleFilterFetch(true); });

		function openPermanentBanModal(ip) {
			var busyModal = false;
			var cancelBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-neutral',
				click: function() { if (!busyModal) ui.hideModal(); }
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
									'已将 ' + ip + ' 加入永久黑名单，但规则暂未应用：' +
									(res.warning ? api.translateError(res.warning, res.warning) : '请到“概览”重新应用规则。')),
									'warning');
							} else if (res.warning) {
								ui.addNotification(null, E('p', '已将 ' + ip + ' 加入永久黑名单：' + api.translateError(res.warning, res.warning)), 'warning');
							} else {
								ui.addNotification(null, E('p', '已将 ' + ip + ' 加入永久黑名单并生效。'), 'info');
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
					'将把 ',
					E('strong', { style: api.MONO_STYLE + api.WRAP_STYLE }, ip),
					' 加入永久黑名单并立即生效。'
				]),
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
					? ('防火墙封禁列表读取失败：' + api.translateError(res.kernel_error, String(res.kernel_error)))
					: ('读取失败：' + api.translateError(res, '未知错误'));
				renderAlert(bansErrorBox, 'danger', null, [ errMsg ]);
				renderAlert(bansWarnBox, 'warning', null, []);
				dom.content(bansTableBox, []);
				return;
			}

			renderAlert(bansErrorBox, 'danger', null, []);

			var warnings = [];
			if (res.mmdb_error)
				warnings.push('归属地查询异常：' + api.translateError(res.mmdb_error, String(res.mmdb_error)));
			if (res.watch_error)
				warnings.push('联动信息查询异常：' + api.translateError(res.watch_error, String(res.watch_error)));
			if (Array.isArray(res.warnings)) {
				res.warnings.forEach(function(w) {
					if (w) warnings.push(api.translateError(w, String(w)));
				});
			}
			renderAlert(bansWarnBox, 'warning', null, warnings);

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

			if (!items.length) {
				var emptyText = (bansState.search || bansState.source !== 'all')
					? '当前筛选条件下没有封禁记录。'
					: '当前没有生效中的临时封禁。';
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
					E('td', { 'class': 'td' }, renderSourceText(item)),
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
					E('th', { 'class': 'th' }, '归属地'),
					E('th', { 'class': 'th' }, '来源'),
					E('th', { 'class': 'th' }, '原因'),
					E('th', { 'class': 'th' }, '剩余时间'),
					E('th', { 'class': 'th right' }, '操作')
				])
			].concat(rows));

			var footerNodes = [
				E('span', { 'class': 'cbi-section-descr', style: 'margin:0;' }, '共 ' + api.fmtNum(total) + ' 条')
			];
			if (totalPages > 1) {
				footerNodes.push(E('div', { style: 'display:inline-flex;align-items:center;gap:8px;' }, [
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
					E('span', { style: api.MONO_STYLE }, bansState.page + ' / ' + totalPages),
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

			dom.content(bansTableBox, [
				tbl,
				E('div', { style: 'margin-top:8px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;' }, footerNodes)
			]);
		}

		function fetchBans() {
			var seq = reqGuard.next('bans');
			return api.callBans(
				bansState.search,
				bansState.source,
				'',
				'expires',
				'desc',
				bansState.page,
				bansState.pageSize
			).then(function(res) {
				if (!reqGuard.isLatest('bans', seq))
					return;
				renderBansResponse(res);
			}).catch(function(err) {
				if (!reqGuard.isLatest('bans', seq))
					return;
				renderAlert(bansErrorBox, 'danger', null, [
					api.translateError(err, '请求失败，请稍后重试')
				]);
				renderAlert(bansWarnBox, 'warning', null, []);
				dom.content(bansTableBox, []);
			});
		}

		subTabPanes.bans = E('div', {
			'class': 'cbi-section',
			style: (activeSubTab === 'bans' ? '' : 'display:none;') + 'margin-top:0;'
		}, [
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;' }, [
				searchInput,
				sourceSelect
			]),
			bansErrorBox,
			bansWarnBox,
			bansTableBox
		]);

		// ============================================================
		// 2. 反代联动 (linkage)
		// ============================================================
		var linkageErrorBox = E('div', { 'class': 'alert-message danger', style: 'display:none;margin-bottom:10px;' });
		var linkageWarnBox = E('div', { 'class': 'alert-message warning', style: 'display:none;margin-bottom:10px;' });
		var linkageTableBox = E('div', {}, [ E('p', { 'class': 'cbi-section-descr' }, '正在加载…') ]);

		function renderLinkageResponse(res) {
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
				fatalErr = '反代联动服务读取失败：' + api.translateError(res.ipc_error, String(res.ipc_error));
			else if (res.watch_error)
				fatalErr = '反代联动状态读取失败：' + api.translateError(res.watch_error, String(res.watch_error));

			if (fatalErr || (errList.length && !records.length)) {
				var allMsgs = fatalErr ? [ fatalErr ].concat(errList) : errList;
				renderAlert(linkageErrorBox, 'danger', null, allMsgs);
				renderAlert(linkageWarnBox, 'warning', null, []);
				dom.content(linkageTableBox, []);
				return;
			}

			renderAlert(linkageErrorBox, 'danger', null, []);
			renderAlert(linkageWarnBox, 'warning', null, errList);

			if (!records.length) {
				dom.content(linkageTableBox, [
					E('p', { 'class': 'cbi-section-descr' }, '暂无联动记录。')
				]);
				return;
			}

			var bannedCount = 0;
			var monitorCount = 0;
			records.forEach(function(rec) {
				var key = outcomeKey(rec);
				if (key === 'banned') bannedCount++;
				else if (key === 'monitor') monitorCount++;
			});

			var parts = [];
			if (bannedCount > 0) parts.push('已封禁 ' + api.fmtNum(bannedCount));
			if (monitorCount > 0) parts.push('仅观察 ' + api.fmtNum(monitorCount));
			var summaryText = '共 ' + api.fmtNum(records.length) + ' 条' + (parts.length ? (' · ' + parts.join('，')) : '');

			var rows = records.map(function(rec) {
				var key = outcomeKey(rec);
				var outcomeText = OUTCOME_LABELS[key] || (rec && rec.outcome ? String(rec.outcome) : '未知');
				var siteText = formatSitePort(rec && (rec.site || rec.host), rec && rec.port) || '—';
				var reasonRaw = firstNonEmpty(rec && rec.reason);
				var reasonText = reasonRaw ? (REASON_LABELS[reasonRaw] || reasonRaw) : '—';

				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', style: api.MONO_STYLE }, api.fmtTime(rec && (rec.time || rec.ts || rec.created_at))),
					E('td', { 'class': 'td', style: api.MONO_STYLE + api.WRAP_STYLE }, firstNonEmpty(rec && rec.ip, '—')),
					E('td', { 'class': 'td' }, firstNonEmpty(rec && rec.country, rec && rec.region, '未知')),
					E('td', { 'class': 'td', style: api.WRAP_STYLE }, siteText),
					E('td', { 'class': 'td', style: api.WRAP_STYLE }, reasonText),
					E('td', { 'class': 'td' }, outcomeText)
				]);
			});

			dom.content(linkageTableBox, [
				E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, '时间'),
						E('th', { 'class': 'th' }, 'IP'),
						E('th', { 'class': 'th' }, '归属地'),
						E('th', { 'class': 'th' }, '站点'),
						E('th', { 'class': 'th' }, '原因'),
						E('th', { 'class': 'th' }, '结果')
					])
				].concat(rows)),
				E('div', { style: 'margin-top:8px;' }, [
					E('span', { 'class': 'cbi-section-descr', style: 'margin:0;' }, summaryText)
				])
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
				renderAlert(linkageErrorBox, 'danger', null, [
					api.translateError(err, '请求失败，请稍后重试')
				]);
				renderAlert(linkageWarnBox, 'warning', null, []);
				dom.content(linkageTableBox, []);
			});
		}

		subTabPanes.linkage = E('div', {
			'class': 'cbi-section',
			style: (activeSubTab === 'linkage' ? '' : 'display:none;') + 'margin-top:0;'
		}, [
			linkageErrorBox,
			linkageWarnBox,
			linkageTableBox
		]);

		// ============================================================
		// 3. 拦截日志 (logs) — Top rankings (ports / countries / rules)
		// ============================================================
		var logsErrorBox = E('div', { 'class': 'alert-message danger', style: 'display:none;margin-bottom:10px;' });
		var logsWarnBox = E('div', { 'class': 'alert-message warning', style: 'display:none;margin-bottom:10px;' });
		var logsBodyBox = E('div', {}, [ E('p', { 'class': 'cbi-section-descr' }, '正在加载…') ]);

		function renderLogsResponse(res) {
			if (!res || typeof res !== 'object' || !res.ok) {
				var errMsg = api.translateError(res, '拦截统计读取失败');
				var failList = [ errMsg ].concat(normalizeErrorList(res && res.errors));
				renderAlert(logsErrorBox, 'danger', null, failList);
				renderAlert(logsWarnBox, 'warning', null, []);
				dom.content(logsBodyBox, []);
				return;
			}

			renderAlert(logsErrorBox, 'danger', null, []);
			renderAlert(logsWarnBox, 'warning', null, normalizeErrorList(res.errors));

			var sys = (res.syslog_events && typeof res.syslog_events === 'object') ? res.syslog_events : {};
			var byPort = Array.isArray(sys.by_port) ? sys.by_port : [];
			var byCountry = Array.isArray(sys.by_country) ? sys.by_country : [];
			var byReason = Array.isArray(sys.by_reason) ? sys.by_reason : [];

			if (!byPort.length && !byCountry.length && !byReason.length) {
				dom.content(logsBodyBox, [
					E('p', { 'class': 'cbi-section-descr' }, '暂无拦截记录。')
				]);
				return;
			}

			var nodes = [];

			var portSec = buildTopSection('被扫端口 Top', '协议 / 端口', byPort, function(p) {
				return firstNonEmpty(p.proto, '-').toUpperCase() + '/' + firstNonEmpty(p.port, '-');
			}, true);
			if (portSec) nodes.push(portSec);

			var countrySec = buildTopSection('来源地区 Top', '国家 / 地区', byCountry, function(c) {
				return firstNonEmpty(c.country, '未知');
			}, false);
			if (countrySec) nodes.push(countrySec);

			var reasonSec = buildTopSection('拦截规则分布', '规则', byReason, function(r) {
				var k = String(r.reason || '').trim().toLowerCase();
				return REASON_LABELS[k] || r.reason || '未知';
			}, false);
			if (reasonSec) nodes.push(reasonSec);

			dom.content(logsBodyBox, nodes);
		}

		function fetchLogs() {
			var seq = reqGuard.next('logs');
			return api.callEvents('logs', 'syslog', 200).then(function(res) {
				if (!reqGuard.isLatest('logs', seq))
					return;
				renderLogsResponse(res);
			}).catch(function(err) {
				if (!reqGuard.isLatest('logs', seq))
					return;
				renderAlert(logsErrorBox, 'danger', null, [
					api.translateError(err, '请求失败，请稍后重试')
				]);
				renderAlert(logsWarnBox, 'warning', null, []);
				dom.content(logsBodyBox, []);
			});
		}

		subTabPanes.logs = E('div', {
			'class': 'cbi-section',
			style: (activeSubTab === 'logs' ? '' : 'display:none;') + 'margin-top:0;'
		}, [
			logsErrorBox,
			logsWarnBox,
			logsBodyBox
		]);

		// ============================================================
		// Sub-tab lifecycle coordination (follows LuCI native polling)
		// ============================================================
		function switchSubTab(nextId) {
			if (!subTabPanes[nextId] || nextId === activeSubTab)
				return;
			activeSubTab = nextId;
			setSavedSubTab(nextId);
			subTabSpecs.forEach(function(spec) {
				var isCurrent = spec.id === activeSubTab;
				subTabItems[spec.id].className = isCurrent ? 'cbi-tab' : 'cbi-tab-disabled';
				subTabPanes[spec.id].style.display = isCurrent ? '' : 'none';
			});
			if (activeSubTab === 'bans') {
				fetchBans();
			} else if (activeSubTab === 'linkage') {
				fetchLinkage();
			} else if (activeSubTab === 'logs') {
				fetchLogs();
			}
		}

		function refreshActive() {
			if (externalPaused)
				return Promise.resolve();
			if (activeSubTab === 'bans')
				return fetchBans();
			if (activeSubTab === 'linkage')
				return fetchLinkage();
			if (activeSubTab === 'logs')
				return fetchLogs();
			return Promise.resolve();
		}

		function setPaused(paused) {
			externalPaused = !!paused;
		}

		function getActiveSubTab() {
			return activeSubTab;
		}

		function isPaused() {
			return !!externalPaused;
		}

		var rootNode = E('div', {}, [
			subTabMenu,
			subTabPanes.bans,
			subTabPanes.linkage,
			subTabPanes.logs
		]);

		return {
			node: rootNode,
			refreshActive: refreshActive,
			setPaused: setPaused,
			isPaused: isPaused,
			getActiveSubTab: getActiveSubTab
		};
	}
});

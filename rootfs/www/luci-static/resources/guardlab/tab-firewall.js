'use strict';
'require baseclass';
'require form';
'require uci';
'require ui';
'require dom';
'require guardlab.api as api';

var PROBE_PATH_RE = /^\/[A-Za-z0-9._\/-]+$/;
var COUNTRY_CODE_RE = /^[A-Z]{2}$/;
var LOG_RATE_RE = /^(\d+)\/(second|minute|hour)$/i;
var EXEMPT_PORT_RE = /^(tcp|udp|both)\/(\d+)(?:-(\d+))?$/;

var GEOIP_MODE_LABELS = {
	off: '关闭',
	allow: '仅允许指定地区',
	block: '拒绝指定地区'
};

var LINKAGE_MODE_LABELS = {
	off: '关闭 (off)',
	monitor: '仅观察 (monitor)',
	active: '主动封禁 (active)'
};

var DEGRADED_REASON_LABELS = {
	firewall_disabled: '防火墙未启用',
	wan_unverified: 'WAN 保护信息未确认',
	wan_not_verified: 'WAN 保护信息未确认',
	watch_not_running: '联动守护进程未运行',
	linkage_off: '联动模式已关闭'
};

function firstDefined() {
	for (var i = 0; i < arguments.length; i++) {
		if (arguments[i] !== undefined && arguments[i] !== null)
			return arguments[i];
	}
	return undefined;
}

function getWanIfacesFromStatus(st) {
	if (!st || typeof st !== 'object') return [];
	if (st.firewall && Array.isArray(st.firewall.wan_ifaces))
		return st.firewall.wan_ifaces;
	if (Array.isArray(st.wan_ifaces))
		return st.wan_ifaces;
	return [];
}

function getAutoExemptPortsFromStatus(st) {
	if (!st || typeof st !== 'object') return [];
	if (st.firewall && Array.isArray(st.firewall.auto_exempt_ports))
		return st.firewall.auto_exempt_ports;
	if (st.firewall && Array.isArray(st.firewall.applied_auto_exempt_ports))
		return st.firewall.applied_auto_exempt_ports;
	if (Array.isArray(st.auto_exempt_ports))
		return st.auto_exempt_ports;
	if (st.nginx && Array.isArray(st.nginx.auto_exempt_ports))
		return st.nginx.auto_exempt_ports;
	return [];
}

function extractFeedsReport(feedsResp, statusObj) {
	if (feedsResp && typeof feedsResp === 'object') {
		if (Array.isArray(feedsResp.sources))
			return feedsResp;
		if (feedsResp.report && Array.isArray(feedsResp.report.sources))
			return feedsResp.report;
		if (feedsResp.last_sync && Array.isArray(feedsResp.last_sync.sources))
			return feedsResp.last_sync;
	}
	if (statusObj && statusObj.last_sync && Array.isArray(statusObj.last_sync.sources))
		return statusObj.last_sync;
	return feedsResp && typeof feedsResp === 'object' ? feedsResp : {};
}

function isValidHTTPURL(raw) {
	var s = String(raw == null ? '' : raw).trim();
	if (!s) return true;
	if (/[\s\x00-\x1f\x7f]/.test(s)) return false;
	if (!/^https?:\/\//i.test(s)) return false;
	try {
		var u = new URL(s);
		return (u.protocol === 'http:' || u.protocol === 'https:') && !!u.hostname;
	} catch (e) {
		return false;
	}
}

function parseIPv4Int(ipStr) {
	var parts = ipStr.split('.');
	if (parts.length !== 4) return null;
	var acc = 0;
	for (var i = 0; i < 4; i++) {
		var p = parts[i];
		if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p.charAt(0) === '0'))
			return null;
		var n = Number(p);
		if (n < 0 || n > 255) return null;
		acc = ((acc << 8) | n) >>> 0;
	}
	return acc;
}

function parseIPv6Hextets(ipStr) {
	if (!ipStr || ipStr.indexOf(':') === -1 || ipStr.indexOf('%') !== -1 || /\s/.test(ipStr))
		return null;
	var dblParts = ipStr.split('::');
	if (dblParts.length > 2) return null;

	var parseSide = function(segment, allowV4) {
		if (!segment) return [];
		var items = segment.split(':');
		var out = [];
		for (var i = 0; i < items.length; i++) {
			var g = items[i];
			if (!g) return null;
			if (i === items.length - 1 && allowV4 && g.indexOf('.') !== -1) {
				var v4 = parseIPv4Int(g);
				if (v4 === null) return null;
				out.push((v4 >>> 16) & 0xffff);
				out.push(v4 & 0xffff);
			} else {
				if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
				out.push(parseInt(g, 16));
			}
		}
		return out;
	};

	if (dblParts.length === 1) {
		var single = parseSide(dblParts[0], true);
		return (single && single.length === 8) ? single : null;
	}

	var left = parseSide(dblParts[0], false);
	var right = parseSide(dblParts[1], true);
	if (!left || !right || (left.length + right.length) >= 8)
		return null;

	var zeros = 8 - left.length - right.length;
	var out = left.slice();
	for (var z = 0; z < zeros; z++)
		out.push(0);
	return out.concat(right);
}

function parseCIDRItem(raw) {
	var s = String(raw == null ? '' : raw).trim();
	if (!s || !api.isValidCIDROrIP(s))
		return null;
	var slashIdx = s.indexOf('/');
	var ip = slashIdx === -1 ? s : s.slice(0, slashIdx);
	var hasSlash = slashIdx !== -1;

	if (ip.indexOf(':') === -1) {
		var v4 = parseIPv4Int(ip);
		if (v4 === null) return null;
		var p4 = hasSlash ? Number(s.slice(slashIdx + 1)) : 32;
		var m4 = p4 === 0 ? 0 : ((0xffffffff << (32 - p4)) >>> 0);
		var n4 = (v4 & m4) >>> 0;
		var canon4 = ((n4 >>> 24) & 255) + '.' + ((n4 >>> 16) & 255) + '.' +
			((n4 >>> 8) & 255) + '.' + (n4 & 255) + (p4 === 32 ? '' : ('/' + p4));
		return {
			raw: s,
			canon: canon4,
			family: 4,
			prefix: p4,
			mask: m4,
			net: n4
		};
	}

	var h = parseIPv6Hextets(ip);
	if (!h) return null;
	var p6 = hasSlash ? Number(s.slice(slashIdx + 1)) : 128;
	var mask6 = [ 0, 0, 0, 0 ];
	var net6 = [ 0, 0, 0, 0 ];
	for (var i = 0; i < 4; i++) {
		var word = (((h[i * 2] << 16) | h[i * 2 + 1]) >>> 0);
		var bits = Math.max(0, Math.min(32, p6 - i * 32));
		mask6[i] = bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0);
		net6[i] = (word & mask6[i]) >>> 0;
	}
	var hextets = [];
	for (var j = 0; j < 4; j++) {
		hextets.push(((net6[j] >>> 16) & 0xffff).toString(16));
		hextets.push((net6[j] & 0xffff).toString(16));
	}
	return {
		raw: s,
		canon: hextets.join(':') + (p6 === 128 ? '' : ('/' + p6)),
		family: 6,
		prefix: p6,
		mask: mask6,
		net: net6
	};
}

function cidrEquals(a, b) {
	if (a.family !== b.family || a.prefix !== b.prefix) return false;
	if (a.family === 4) return a.net === b.net;
	return a.net[0] === b.net[0] && a.net[1] === b.net[1] &&
		a.net[2] === b.net[2] && a.net[3] === b.net[3];
}

function cidrCovers(outer, inner) {
	if (outer.family !== inner.family || outer.prefix >= inner.prefix)
		return false;
	if (outer.family === 4)
		return ((inner.net & outer.mask) >>> 0) === outer.net;
	for (var i = 0; i < 4; i++) {
		if (((inner.net[i] & outer.mask[i]) >>> 0) !== outer.net[i])
			return false;
	}
	return true;
}

function analyzeListConflicts(allowRaw, blockRaw) {
	var warnings = [];
	var parseList = function(items, label) {
		var parsed = [];
		var seenExact = {};
		var arr = api.toArray(items);
		for (var i = 0; i < arr.length; i++) {
			var p = parseCIDRItem(arr[i]);
			if (!p) continue;
			var key = p.family + '|' + p.canon;
			if (seenExact[key]) {
				warnings.push(label + '存在重复条目：' + p.raw +
					(seenExact[key].raw !== p.raw ? ('（与 ' + seenExact[key].raw + ' 等价）') : '') + '。');
				continue;
			}
			seenExact[key] = p;
			parsed.push(p);
		}
		for (var a = 0; a < parsed.length; a++) {
			for (var b = 0; b < parsed.length; b++) {
				if (a === b) continue;
				if (cidrCovers(parsed[a], parsed[b])) {
					warnings.push(label + '中的 ' + parsed[b].raw + ' 已被更宽泛的网段 ' + parsed[a].raw + ' 覆盖。');
				}
			}
		}
		return parsed;
	};

	var allows = parseList(allowRaw, '永久白名单');
	var blocks = parseList(blockRaw, '永久黑名单');

	for (var i = 0; i < allows.length; i++) {
		for (var j = 0; j < blocks.length; j++) {
			var al = allows[i];
			var bl = blocks[j];
			if (cidrEquals(al, bl)) {
				warnings.push('永久白名单 ' + al.raw + ' 与永久黑名单 ' + bl.raw + ' 完全重叠（永久白名单优先级最高，将优先放行）。');
			} else if (cidrCovers(al, bl)) {
				warnings.push('永久白名单 ' + al.raw + ' 覆盖了永久黑名单 ' + bl.raw + '（永久白名单优先级最高，对应黑名单条目将不生效）。');
			} else if (cidrCovers(bl, al)) {
				warnings.push('永久白名单 ' + al.raw + ' 位于永久黑名单 ' + bl.raw + ' 网段内（永久白名单优先级最高，该例外地址将优先放行）。');
			}
		}
	}

	return warnings;
}

return baseclass.extend({
	createPanel: function(opts) {
		opts = opts || {};
		var lastStatus = opts.initialStatus || {};
		var lastFeeds = opts.initialFeeds || null;
		var onSync = typeof opts.onSync === 'function' ? opts.onSync : null;
		var busy = false;

		var feedsTableBox = E('div');
		var feedsMetaBox = E('div', { 'class': 'cbi-section-descr', style: 'margin-bottom:8px;' });
		var syncBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-action',
			click: function() {
				if (busy || !onSync) return;
				var ret = onSync();
				if (ret && typeof ret.then === 'function') {
					setBusy(true);
					ret.then(function() { setBusy(false); }, function() { setBusy(false); });
				}
			}
		}, '立即同步情报');

		var feedsStatusNode = E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [
			E('div', { style: 'display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;' }, [
				E('h3', { style: 'margin:0;' }, '威胁情报与 GeoIP 数据源状态'),
				syncBtn
			]),
			feedsMetaBox,
			feedsTableBox
		]);

		var geoipStatusNode = E('div', { 'class': 'cbi-section', style: 'margin-top:0;' });
		var autoExemptPortsNode = E('div', { 'class': 'cbi-section', style: 'margin-top:0;' });
		var listConflictNode = E('div', { 'class': 'alert-message warning', style: 'display:none;' });
		var linkageBannerNode = E('div', { 'class': 'alert-message info', style: 'display:none;' });

		function setBusy(nextBusy) {
			busy = !!nextBusy;
			syncBtn.disabled = busy;
			syncBtn.textContent = busy ? '同步中…' : '立即同步情报';
		}

		function formatWanDesc(st) {
			var wanList = getWanIfacesFromStatus(st);
			var liveText = wanList.length ? wanList.join(', ') : '未检测到活跃 WAN 接口';
			return [
				document.createTextNode('留空自动识别默认 WAN 出口（如 pppoe-wan）。当前识别/生效接口：'),
				E('span', { 'data-gl-wan-live': '1', style: api.MONO_STYLE }, liveText)
			];
		}

		function renderFeedsTable(feedsResp) {
			var rep = extractFeedsReport(feedsResp, lastStatus);
			var sources = Array.isArray(rep.sources) ? rep.sources : [];
			var rowsSources = sources.filter(function(s) {
				return s && s.id !== 'sync_report';
			});

			var metaParts = [];
			if (rep.time)
				metaParts.push('最近同步：' + api.fmtTime(rep.time));
			else
				metaParts.push('暂无同步记录');
			if (rep.proxy_used)
				metaParts.push('已通过本地代理拉取');
			dom.content(feedsMetaBox, [ E('span', { style: api.MONO_STYLE }, metaParts.join(' · ')) ]);

			if (!rowsSources.length) {
				dom.content(feedsTableBox, [
					E('p', { 'class': 'cbi-section-descr', style: 'margin:0;' },
						'尚无数据源状态记录，可点击右上角“立即同步情报”进行首次拉取。')
				]);
				return;
			}

			var trs = [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, '源名称'),
					E('th', { 'class': 'th' }, 'IPv4 / IPv6 数量'),
					E('th', { 'class': 'th' }, '最近尝试'),
					E('th', { 'class': 'th' }, '最近成功'),
					E('th', { 'class': 'th' }, '状态')
				])
			];

			rowsSources.forEach(function(src) {
				var name = src.display_name || src.name || (src.id === 'mmdb' ? 'GeoLite2 归属地数据库 (MMDB)' : src.id) || '未知数据源';
				var isMMDB = src.id === 'mmdb' || src.kind === 'mmdb';
				var countsText = (isMMDB && !src.v4_count && !src.v6_count)
					? '—'
					: (api.fmtNum(src.v4_count || 0) + ' / ' + api.fmtNum(src.v6_count || 0));

				var attemptText = api.fmtTime(src.last_attempt_at || rep.time || '');
				var successText = api.fmtTime(src.last_success_at || (src.ok ? (src.last_attempt_at || rep.time || '') : ''));

				var stCode = String(src.status || '').toLowerCase();
				var statusText = '无可用数据';
				if (stCode === 'ok' || (!stCode && src.ok))
					statusText = '正常';
				else if (stCode === 'cached' || (!stCode && src.cached))
					statusText = '旧缓存';

				var statusCell = [ E('span', { 'class': 'label' }, statusText) ];
				if (src.error) {
					statusCell.push(E('div', {
						'class': 'cbi-value-description',
						style: api.WRAP_STYLE
					}, String(src.error)));
				}

				trs.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', style: api.WRAP_STYLE }, name),
					E('td', { 'class': 'td', style: api.MONO_STYLE }, countsText),
					E('td', { 'class': 'td', style: api.MONO_STYLE }, attemptText),
					E('td', { 'class': 'td', style: api.MONO_STYLE }, successText),
					E('td', { 'class': 'td' }, statusCell)
				]));
			});

			dom.content(feedsTableBox, [ E('table', { 'class': 'table' }, trs) ]);
		}

		function renderGeoipStatus(st, feedsResp) {
			st = st || {};
			var fw = st.firewall || {};
			var geo = st.geoip || {};
			var mode = firstDefined(geo.mode, st.geoip_mode, uci.get('guardlab', 'main', 'geoip_mode'), 'off');
			mode = String(mode || 'off').toLowerCase();
			var fwActive = !!firstDefined(fw.active, st.active, false);

			var v4Count = firstDefined(geo.v4_count, st.geo_v4, fw.applied_counts && fw.applied_counts.geo_v4, 0);
			var v6Count = firstDefined(geo.v6_count, st.geo_v6, fw.applied_counts && fw.applied_counts.geo_v6, 0);

			var missingV4 = Array.isArray(geo.missing_v4_countries) ? geo.missing_v4_countries.slice() : [];
			var missingV6 = Array.isArray(geo.missing_v6_countries) ? geo.missing_v6_countries.slice() : [];

			var rep = extractFeedsReport(feedsResp, st);
			var sources = Array.isArray(rep.sources) ? rep.sources : [];
			if (!missingV4.length || !missingV6.length) {
				sources.forEach(function(src) {
					if (!src || (src.status !== 'unavailable' && (src.ok || src.cached))) return;
					if (src.kind === 'geo_v4' || String(src.id || '').indexOf('geo_v4_') === 0) {
						var cc4 = String(src.id || '').replace(/^geo_v4_/, '').toUpperCase();
						if (cc4 && missingV4.indexOf(cc4) === -1) missingV4.push(cc4);
					}
					if (src.kind === 'geo_v6' || String(src.id || '').indexOf('geo_v6_') === 0) {
						var cc6 = String(src.id || '').replace(/^geo_v6_/, '').toUpperCase();
						if (cc6 && missingV6.indexOf(cc6) === -1) missingV6.push(cc6);
					}
				});
			}

			var v4Complete = firstDefined(geo.v4_complete, missingV4.length === 0 && (mode === 'off' || Number(v4Count) > 0));
			var v6Complete = firstDefined(geo.v6_complete, missingV6.length === 0 && (mode === 'off' || Number(v6Count) > 0));

			var v4Active = firstDefined(geo.v4_active, fw.geo_v4_active, fwActive && mode !== 'off' && Number(v4Count) > 0);
			var v6Active = firstDefined(geo.v6_active, fw.geo_v6_active, fwActive && mode !== 'off' && Number(v6Count) > 0);

			var modeLabel = GEOIP_MODE_LABELS[mode] || mode;
			var rows = [
				api.kvRow('地区过滤策略', E('strong', {}, modeLabel))
			];

			if (mode !== 'off') {
				rows.push(api.kvRow('IPv4 数据与规则', [
					E('strong', {}, v4Active ? '已生效' : '未生效'),
					E('span', { style: api.MONO_STYLE }, ' · ' + api.fmtNum(v4Count) + ' 条网段'),
					document.createTextNode(' · 完整性：' + (v4Complete ? '完整' : ('缺失 ' + (missingV4.length ? missingV4.join(', ') : '部分地区数据'))))
				]));
				rows.push(api.kvRow('IPv6 数据与规则', [
					E('strong', {}, v6Active ? '已生效' : '未生效'),
					E('span', { style: api.MONO_STYLE }, ' · ' + api.fmtNum(v6Count) + ' 条网段'),
					document.createTextNode(' · 完整性：' + (v6Complete ? '完整' : ('缺失 ' + (missingV6.length ? missingV6.join(', ') : '部分地区数据'))))
				]));
			}

			var children = [
				E('h3', { style: 'margin-top:0;' }, '地区过滤完整性与生效状态'),
				E('table', { 'class': 'table' }, rows)
			];

			var warningText = firstDefined(geo.warning, fw.geo_warning, '');
			if (!warningText && mode === 'allow') {
				var incompleteFamilies = [];
				if (!v4Complete || !v4Active) incompleteFamilies.push('IPv4');
				if (!v6Complete || !v6Active) incompleteFamilies.push('IPv6');
				if (incompleteFamilies.length) {
					warningText = '仅允许模式检测到 ' + incompleteFamilies.join(' / ') +
						' 地区数据不完整或为空，为防止误封锁断网，' + incompleteFamilies.join(' / ') +
						' 仅允许限制当前未激活；请先同步情报并确认所选国家/地区缓存完整。';
				}
			}

			if (warningText) {
				children.push(E('div', { 'class': 'alert-message warning', style: 'margin-top:8px;margin-bottom:0;' }, [
					E('p', { style: 'margin:0;' }, warningText)
				]));
			}

			dom.content(geoipStatusNode, children);
		}

		function renderAutoExemptPorts(st) {
			st = st || {};
			var ports = getAutoExemptPortsFromStatus(st);
			var autoOn = uci.get('guardlab', 'main', 'auto_exempt_nginx') !== '0';
			var portText = ports.length ? ('TCP ' + ports.join(', ')) : '无';

			dom.content(autoExemptPortsNode, [
				E('h3', { style: 'margin-top:0;' }, '自动豁免端口（只读）'),
				E('div', { 'class': 'cbi-section-descr' },
					'以下端口由已启用且访问范围不是“仅限局域网”的 Nginx 反代站点自动派生，与下方“手动防扫描豁免端口”相互独立；仅跳过内核防扫描与动态封禁，绝不跳过威胁情报/黑名单/联动封禁。'),
				E('table', { 'class': 'table' }, [
					api.kvRow('自动豁免开关', autoOn ? '已开启' : '已关闭'),
					api.kvRow('已确认自动豁免 TCP 端口', E('span', { style: api.MONO_STYLE }, portText))
				])
			]);
		}

		function renderLinkageBanner(st) {
			st = st || {};
			var link = st.linkage || {};
			var watch = st.watch || {};
			var uciMode = uci.get('guardlab', 'linkage', 'mode');
			var configuredMode = firstDefined(link.configured_mode, watch.configured_mode, uciMode,
				link.enabled === false ? 'off' : 'active');
			configuredMode = String(configuredMode || 'active').toLowerCase();

			var effectiveMode = firstDefined(link.effective_mode, watch.effective_mode);
			if (!effectiveMode) {
				if (configuredMode === 'off' || link.enabled === false)
					effectiveMode = 'off';
				else if (link.monitor_only)
					effectiveMode = 'monitor';
				else if (link.running)
					effectiveMode = configuredMode;
				else
					effectiveMode = 'off';
			}
			effectiveMode = String(effectiveMode).toLowerCase();

			var reason = firstDefined(link.degraded_reason, watch.degraded_reason, '');
			if (!reason && configuredMode === 'active' && effectiveMode === 'monitor') {
				var fwActive = firstDefined(st.firewall && st.firewall.active, st.active);
				reason = fwActive === false ? 'firewall_disabled' : 'wan_unverified';
			}
			var reasonText = DEGRADED_REASON_LABELS[reason] || reason;
			var isDegraded = (configuredMode !== effectiveMode) || !!reasonText;

			linkageBannerNode.className = isDegraded ? 'alert-message warning' : 'alert-message info';
			linkageBannerNode.style.display = '';

			var lines = [
				E('p', { style: 'margin:0 0 4px 0;' }, [
					E('strong', {}, '联动运行状态：'),
					document.createTextNode('当前设定模式 '),
					E('strong', {}, LINKAGE_MODE_LABELS[configuredMode] || configuredMode),
					document.createTextNode(' · 实际运行模式 '),
					E('strong', {}, LINKAGE_MODE_LABELS[effectiveMode] || effectiveMode),
					reasonText ? document.createTextNode('（降级原因：' + reasonText + '）') : document.createTextNode('')
				])
			];

			if (link.received != null || link.triggered != null || link.monitor_bans != null) {
				var statLine = '收包 ' + api.fmtNum(link.received || 0) +
					' · 豁免 ' + api.fmtNum(link.exempted || 0) +
					' · 封禁 ' + api.fmtNum(link.triggered || 0) +
					' · 观察 ' + api.fmtNum(link.monitor_bans || 0) +
					' · 追踪 ' + api.fmtNum(link.tracked_ips || 0) + ' IP';
				lines.push(E('p', { style: 'margin:0;' + api.MONO_STYLE }, statLine));
			}

			dom.content(linkageBannerNode, lines);
		}

		// --- Main Firewall Form Map (5 native sub-tabs) ---
		var map = new form.Map('guardlab');
		var s = map.section(form.NamedSection, 'main', 'guardlab', '入站防火墙',
			'配置 WAN 入站防护、威胁情报订阅、地区过滤、防扫描与永久黑白名单；修改后点击底部“保存并应用”生效。');
		s.addremove = false;
		s.anonymous = false;

		s.tab('basic', '基础设置');
		s.tab('feeds', '威胁情报');
		s.tab('geoip', '地区过滤');
		s.tab('antiscan', '防扫描');
		s.tab('lists', '黑白名单');

		var o;

		// 1) basic
		o = s.taboption('basic', form.Flag, 'enabled', '启用入站防护',
			'关闭防火墙不会停止反代站点；已开启的联动封禁将自动降级为仅观察。');
		o.default = '0';
		o.rmempty = false;

		var wanOpt = s.taboption('basic', form.DynamicList, 'wan_ifaces', 'WAN 接口',
			formatWanDesc(lastStatus));
		wanOpt.placeholder = 'pppoe-wan';
		wanOpt.validate = function(section_id, value) {
			var list = api.toArray(value);
			for (var i = 0; i < list.length; i++) {
				var v = String(list[i] == null ? '' : list[i]).trim();
				if (!v) continue;
				if (/[\s\x00-\x1f\x7f]/.test(v))
					return '接口名称不能包含空白或控制字符：' + v;
			}
			return true;
		};

		o = s.taboption('basic', form.Flag, 'auto_exempt_nginx', '自动豁免已生效反代端口',
			'开启后，已启用且访问范围不是“仅限局域网”的反代站点 TCP 端口将自动跳过动态防扫描与动态封禁，绝不跳过威胁情报、永久黑名单或联动封禁。');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('basic', form.Flag, 'log_enabled', '记录拦截日志（限速采样）');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('basic', form.Value, 'log_rate', '日志采样速率',
			'格式为 <1..1000>/<second|minute|hour>，例如 5/minute、10/minute。');
		o.depends('log_enabled', '1');
		o.retain = true;
		o.default = '5/minute';
		o.placeholder = '5/minute';
		o.validate = function(section_id, value) {
			var raw = String(value == null ? '' : value).trim();
			var logOn = this.section.formvalue(section_id, 'log_enabled');
			if (!raw)
				return logOn === '1' ? '启用拦截日志时必须填写采样速率，例如 5/minute。' : true;
			var m = LOG_RATE_RE.exec(raw);
			if (!m)
				return '采样速率格式无效，须为 <1..1000>/<second|minute|hour>。';
			var n = Number(m[1]);
			if (!Number.isInteger(n) || n < 1 || n > 1000)
				return '采样速率数值须在 1 到 1000 之间。';
			return true;
		};
		o.write = function(section_id, formvalue) {
			var v = String(formvalue == null ? '' : formvalue).trim().toLowerCase();
			if (v) uci.set('guardlab', section_id, 'log_rate', v);
		};

		// 2) feeds
		function addFeedFlag(id, title, desc) {
			var f = s.taboption('feeds', form.Flag, '_feed_' + id, title, desc);
			f.rmempty = false;
			f.cfgvalue = function(section_id) {
				var cur = api.toArray(uci.get('guardlab', section_id, 'feeds'));
				return cur.indexOf(id) !== -1 ? '1' : '0';
			};
			f.write = function(section_id, value) {
				var cur = api.toArray(uci.get('guardlab', section_id, 'feeds'));
				var next = [];
				var seen = {};
				cur.forEach(function(x) {
					if (x && x !== id && !seen[x]) {
						seen[x] = true;
						next.push(x);
					}
				});
				if (value === '1' && !seen[id])
					next.push(id);
				uci.set('guardlab', section_id, 'feeds', next);
			};
			f.remove = function(section_id) { f.write(section_id, '0'); };
			return f;
		}

		addFeedFlag('littlejake_all', '订阅 LittleJake 全量聚合', '国内 USTC + 主流国际威胁源聚合（IPv4 + IPv6）。');
		addFeedFlag('spamhaus_dropv6', '订阅 Spamhaus DROPv6', '权威恶意 IPv6 网段列表。');

		o = s.taboption('feeds', form.DynamicList, 'custom_feeds', '自定义订阅 URL',
			'仅支持 http:// 或 https:// 纯文本 IP/CIDR 列表 URL，不能包含空格或控制字符。');
		o.placeholder = 'https://example.test/blocklist.txt';
		o.validate = function(section_id, value) {
			var list = api.toArray(value);
			for (var i = 0; i < list.length; i++) {
				var u = String(list[i] == null ? '' : list[i]).trim();
				if (!u) continue;
				if (!isValidHTTPURL(u))
					return '自定义订阅 URL 格式无效（须为 http:// 或 https:// 且无空白字符）：' + u;
			}
			return true;
		};

		o = s.taboption('feeds', form.Flag, 'auto_update', '每日自动更新订阅',
			'开启后每日定时同步威胁情报、GeoIP 地区列表与归属地数据库，并按需重载规则。');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('feeds', form.Value, 'update_hour', '更新小时（0–23）',
			'在该小时 15 分自动同步。');
		o.depends('auto_update', '1');
		o.retain = true;
		o.datatype = 'range(0,23)';
		o.default = '4';

		// 3) geoip
		o = s.taboption('geoip', form.ListValue, 'geoip_mode', '地区过滤策略',
			'按国家/地区过滤 WAN 新建入站连接（IPv4 + IPv6 各自独立校验完整性）。');
		o.value('off', '关闭');
		o.value('allow', '仅允许指定地区');
		o.value('block', '拒绝指定地区');
		o.default = 'off';

		o = s.taboption('geoip', form.DynamicList, 'geoip_countries', '国家/地区代码（ISO-2）',
			'两位大写 ISO-2 国家/地区代码，例如 CN、HK、US。');
		o.depends('geoip_mode', 'allow');
		o.depends('geoip_mode', 'block');
		o.retain = true;
		o.placeholder = 'CN';
		o.cfgvalue = function(section_id) {
			return api.toArray(uci.get('guardlab', section_id, 'geoip_countries'))
				.map(function(c) { return String(c || '').trim().toUpperCase(); })
				.filter(Boolean);
		};
		o.write = function(section_id, formvalue) {
			var seen = {};
			var clean = [];
			api.toArray(formvalue).forEach(function(c) {
				var cc = String(c == null ? '' : c).trim().toUpperCase();
				if (cc && !seen[cc]) {
					seen[cc] = true;
					clean.push(cc);
				}
			});
			uci.set('guardlab', section_id, 'geoip_countries', clean);
		};
		o.validate = function(section_id, value) {
			var list = api.toArray(value);
			for (var i = 0; i < list.length; i++) {
				var cc = String(list[i] == null ? '' : list[i]).trim();
				if (!cc) continue;
				if (!COUNTRY_CODE_RE.test(cc))
					return '国家代码须为两位大写 ISO-2 英文字母（例如 CN、HK、US）：' + cc;
			}
			return true;
		};

		// 4) antiscan
		o = s.taboption('antiscan', form.Flag, 'antiscan_enabled', '启用内核防扫描',
			'同一来源对非豁免 WAN 端口的新建连接超过内核平均速率与允许突发量时，自动临时封禁该来源。');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('antiscan', form.Value, 'antiscan_threshold', '触发速率阈值（新建连接数）',
			'内核按平均速率（阈值 / 周期）与允许突发量限速（非严格滑动窗口）。');
		o.depends('antiscan_enabled', '1');
		o.retain = true;
		o.datatype = 'range(3,1000)';
		o.default = '15';

		o = s.taboption('antiscan', form.Value, 'antiscan_window', '统计周期（秒）',
			'与上方阈值共同决定内核平均速率与突发上限（非严格滑动窗口）。');
		o.depends('antiscan_enabled', '1');
		o.retain = true;
		o.datatype = 'range(1,300)';
		o.default = '10';

		o = s.taboption('antiscan', form.Value, 'antiscan_ban_timeout', '动态封禁时长（秒）');
		o.depends('antiscan_enabled', '1');
		o.retain = true;
		o.datatype = 'range(60,604800)';
		o.default = '3600';

		o = s.taboption('antiscan', form.DynamicList, 'exempt_ports', '手动防扫描豁免端口',
			'格式为 <tcp|udp|both>/<端口或范围>（支持如 IKEv2 的 udp/500、udp/4500 或 both/51798）。仅跳过防扫描与动态封禁，不跳过威胁情报、黑名单或联动封禁；默认不预填任何端口。');
		o.placeholder = 'udp/500';
		o.validate = function(section_id, value) {
			var list = api.toArray(value);
			for (var i = 0; i < list.length; i++) {
				var s = String(list[i] == null ? '' : list[i]).trim().toLowerCase();
				if (!s) continue;
				var m = EXEMPT_PORT_RE.exec(s);
				if (!m)
					return '端口格式无效：' + list[i] + '（应为 tcp|udp|both/<端口或范围>，如 udp/500）';
				var p1 = Number(m[2]);
				var p2 = m[3] != null ? Number(m[3]) : p1;
				if (p1 < 1 || p1 > 65535 || p2 < 1 || p2 > 65535 || p1 > p2)
					return '端口范围无效（须在 1–65535 且起始不大于结束）：' + list[i];
			}
			return true;
		};
		o.write = function(section_id, formvalue) {
			var clean = api.toArray(formvalue)
				.map(function(v) { return String(v == null ? '' : v).trim().toLowerCase(); })
				.filter(Boolean);
			uci.set('guardlab', section_id, 'exempt_ports', clean);
		};

		// 5) lists
		var allowOpt = s.taboption('lists', form.DynamicList, 'allowlist', '永久白名单',
			'最高优先级：支持 IPv4 / IPv6 单 IP 或 CIDR 网段，命中后无条件放行，优先于威胁情报、地区过滤、防扫描、永久黑名单及联动封禁。');
		allowOpt.placeholder = '198.51.100.10 或 2001:db8::/48';
		allowOpt.validate = function(section_id, value) {
			var list = api.toArray(value);
			for (var i = 0; i < list.length; i++) {
				var item = String(list[i] == null ? '' : list[i]).trim();
				if (!item) continue;
				if (!api.isValidCIDROrIP(item))
					return 'IP 或 CIDR 网段格式无效：' + item;
			}
			return true;
		};

		var blockOpt = s.taboption('lists', form.DynamicList, 'blocklist', '永久黑名单',
			'支持 IPv4 / IPv6 单 IP 或 CIDR 网段，无条件丢弃来自该地址的 WAN 入站连接（若与永久白名单重叠，永久白名单优先）。');
		blockOpt.placeholder = '203.0.113.0/24';
		blockOpt.validate = function(section_id, value) {
			var list = api.toArray(value);
			for (var i = 0; i < list.length; i++) {
				var item = String(list[i] == null ? '' : list[i]).trim();
				if (!item) continue;
				if (!api.isValidCIDROrIP(item))
					return 'IP 或 CIDR 网段格式无效：' + item;
			}
			return true;
		};

		function readCurrentLists() {
			var aVal = allowOpt.formvalue('main');
			var bVal = blockOpt.formvalue('main');
			if (aVal === undefined)
				aVal = uci.get('guardlab', 'main', 'allowlist');
			if (bVal === undefined)
				bVal = uci.get('guardlab', 'main', 'blocklist');
			return { allow: aVal, block: bVal };
		}

		function refreshListConflicts() {
			var lists = readCurrentLists();
			var warnings = analyzeListConflicts(lists.allow, lists.block);
			if (!warnings.length) {
				listConflictNode.style.display = 'none';
				dom.content(listConflictNode, []);
				return;
			}
			var maxShow = 12;
			var shown = warnings.slice(0, maxShow);
			var listItems = shown.map(function(w) {
				return E('li', {}, w);
			});
			if (warnings.length > maxShow) {
				listItems.push(E('li', {}, '其余 ' + (warnings.length - maxShow) + ' 条重叠或重复提示已省略。'));
			}
			listConflictNode.style.display = '';
			dom.content(listConflictNode, [
				E('p', { style: 'margin:0 0 6px 0;' }, [
					E('strong', {}, '黑白名单规则检查提示（共 ' + warnings.length + ' 项）：'),
					document.createTextNode('永久白名单具有最高优先级，命中白名单的流量将优先放行。')
				]),
				E('ul', { style: 'margin:0 0 0 18px;padding:0;' }, listItems)
			]);
		}

		var conflictTimer = null;
		function scheduleListConflictCheck() {
			if (conflictTimer) window.clearTimeout(conflictTimer);
			conflictTimer = window.setTimeout(function() {
				conflictTimer = null;
				refreshListConflicts();
			}, 30);
		}

		function bindMapListeners(rootNode) {
			if (!rootNode || rootNode.__glFirewallBound) return;
			rootNode.__glFirewallBound = true;
			rootNode.addEventListener('input', scheduleListConflictCheck);
			rootNode.addEventListener('change', scheduleListConflictCheck);
			rootNode.addEventListener('click', scheduleListConflictCheck);
		}

		var origRender = map.render.bind(map);
		map.render = function() {
			wanOpt.description = formatWanDesc(lastStatus);
			return origRender().then(function(node) {
				bindMapListeners(node);
				refreshListConflicts();
				return node;
			});
		};

		var origRenderContents = map.renderContents.bind(map);
		map.renderContents = function() {
			wanOpt.description = formatWanDesc(lastStatus);
			return origRenderContents().then(function(node) {
				bindMapListeners(node);
				refreshListConflicts();
				return node;
			});
		};

		// --- Linkage NamedSection (guarded by existence check) ---
		var hasLinkage = uci.sections('guardlab', 'linkage').some(function(sec) {
			return sec['.name'] === 'linkage';
		});

		var linkMap = null;
		var missingLinkNotice = null;
		if (hasLinkage) {
			linkMap = new form.Map('guardlab');
			var ls = linkMap.section(form.NamedSection, 'linkage', 'linkage', '联动封禁',
				'接收 Nginx 安全事件，对命中敏感探测路径或异常状态码突发的来源执行封禁；修改后点击底部“保存并应用”生效。');
			ls.addremove = false;
			ls.anonymous = false;

			o = ls.option(form.ListValue, 'mode', '联动模式',
				'关闭：不处理联动事件；仅观察：仅记录命中不执行封禁；主动封禁：命中后写入联动封禁集合（防火墙停用或 WAN 未确认时自动降级为仅观察）。');
			o.value('off', '关闭');
			o.value('monitor', '仅观察');
			o.value('active', '主动封禁');
			o.default = 'active';

			o = ls.option(form.Flag, 'probe_enabled', '启用敏感探测封禁',
				'命中 /.env、/.git、/wp-login.php 或下方额外探测路径时计入统计。');
			o.depends('mode', 'monitor');
			o.depends('mode', 'active');
			o.retain = true;
			o.default = '1';
			o.rmempty = false;

			o = ls.option(form.Value, 'probe_threshold', '探测触发阈值（次）');
			o.depends({ mode: 'monitor', probe_enabled: '1' });
			o.depends({ mode: 'active', probe_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(1,20)';
			o.default = '2';

			o = ls.option(form.Value, 'probe_window', '探测统计窗口（秒）');
			o.depends({ mode: 'monitor', probe_enabled: '1' });
			o.depends({ mode: 'active', probe_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(10,600)';
			o.default = '60';

			o = ls.option(form.Value, 'probe_ban_timeout', '探测封禁时长（秒）');
			o.depends({ mode: 'monitor', probe_enabled: '1' });
			o.depends({ mode: 'active', probe_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(60,604800)';
			o.default = '3600';

			o = ls.option(form.DynamicList, 'extra_probe_paths', '额外敏感探测路径',
				'必须以 / 开头，不可包含 ..、//、空格或查询参数（例如 /backup.zip、/secret/）。');
			o.depends({ mode: 'monitor', probe_enabled: '1' });
			o.depends({ mode: 'active', probe_enabled: '1' });
			o.retain = true;
			o.placeholder = '/backup.zip';
			o.validate = function(section_id, value) {
				var list = api.toArray(value);
				for (var i = 0; i < list.length; i++) {
					var p = String(list[i] == null ? '' : list[i]).trim();
					if (!p) continue;
					if (p.length > 128 || p.indexOf('..') !== -1 || p.indexOf('//') !== -1 ||
						/[\s?#\x00-\x1f\x7f]/.test(p) || !PROBE_PATH_RE.test(p))
						return '探测路径格式无效（须以 / 开头，不含 ..、//、空格或查询参数）：' + p;
				}
				return true;
			};

			o = ls.option(form.Flag, 'burst_enabled', '启用异常状态突发封禁',
				'同一来源在窗口内累计命中指定 HTTP 状态码超过阈值时触发联动处理。');
			o.depends('mode', 'monitor');
			o.depends('mode', 'active');
			o.retain = true;
			o.default = '1';
			o.rmempty = false;

			o = ls.option(form.MultiValue, 'burst_statuses', '触发状态码');
			o.depends({ mode: 'monitor', burst_enabled: '1' });
			o.depends({ mode: 'active', burst_enabled: '1' });
			o.retain = true;
			o.rmempty = false;
			o.widget = 'checkbox';
			o.value('400', '400');
			o.value('401', '401');
			o.value('403', '403');
			o.value('404', '404');
			o.value('429', '429');
			o.value('444', '444');
			o.default = [ '401', '403', '429', '444' ];
			o.cfgvalue = function(section_id) {
				var cur = uci.get('guardlab', section_id, 'burst_statuses');
				if (Array.isArray(cur)) return cur.map(String);
				if (typeof cur === 'string' && cur.trim() !== '')
					return cur.trim().split(/\s+/);
				return this.default.slice();
			};
			o.write = function(section_id, formvalue) {
				var list = Array.isArray(formvalue)
					? formvalue
					: (typeof formvalue === 'string' && formvalue.trim() !== '' ? formvalue.trim().split(/\s+/) : []);
				var clean = list.map(function(v) { return String(v || '').trim(); }).filter(Boolean);
				uci.set('guardlab', section_id, 'burst_statuses', clean);
			};
			o.validate = function(section_id, value) {
				var curMode = this.section.formvalue(section_id, 'mode');
				var burstOn = this.section.formvalue(section_id, 'burst_enabled');
				if ((curMode !== 'monitor' && curMode !== 'active') || burstOn !== '1')
					return true;
				var list = Array.isArray(value)
					? value
					: (typeof value === 'string' && value.trim() !== '' ? value.trim().split(/\s+/) : []);
				if (!list.length)
					return '启用异常状态突发封禁时至少需选择一个状态码。';
				return true;
			};

			o = ls.option(form.Value, 'burst_threshold', '突发触发阈值（次）');
			o.depends({ mode: 'monitor', burst_enabled: '1' });
			o.depends({ mode: 'active', burst_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(5,1000)';
			o.default = '20';

			o = ls.option(form.Value, 'burst_window', '突发统计窗口（秒）');
			o.depends({ mode: 'monitor', burst_enabled: '1' });
			o.depends({ mode: 'active', burst_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(10,600)';
			o.default = '60';

			o = ls.option(form.Value, 'burst_ban_timeout', '突发封禁时长（秒）');
			o.depends({ mode: 'monitor', burst_enabled: '1' });
			o.depends({ mode: 'active', burst_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(60,604800)';
			o.default = '3600';
		} else {
			missingLinkNotice = E('div', { 'class': 'alert-message warning' }, [
				E('p', {}, '当前配置缺少 linkage 联动配置段（可能来自未迁移的旧版配置）。请重新初始化 GuardLab V2 配置后再调整联动封禁策略。')
			]);
		}

		function updateStatus(st) {
			lastStatus = st || {};
			if (map.root) {
				var wanSpan = map.root.querySelector('[data-gl-wan-live]');
				if (wanSpan) {
					var wanList = getWanIfacesFromStatus(lastStatus);
					wanSpan.textContent = wanList.length ? wanList.join(', ') : '未检测到活跃 WAN 接口';
				}
			}
			renderGeoipStatus(lastStatus, lastFeeds);
			renderAutoExemptPorts(lastStatus);
			renderLinkageBanner(lastStatus);
			if (!lastFeeds)
				renderFeedsTable(null);
		}

		function updateFeeds(feedsResp) {
			lastFeeds = feedsResp || null;
			renderFeedsTable(lastFeeds);
			renderGeoipStatus(lastStatus, lastFeeds);
		}

		updateStatus(lastStatus);
		if (lastFeeds)
			updateFeeds(lastFeeds);
		refreshListConflicts();

		return {
			map: map,
			linkMap: linkMap,
			missingLinkNotice: missingLinkNotice,
			feedsStatusNode: feedsStatusNode,
			geoipStatusNode: geoipStatusNode,
			autoExemptPortsNode: autoExemptPortsNode,
			listConflictNode: listConflictNode,
			linkageBannerNode: linkageBannerNode,
			updateStatus: updateStatus,
			updateFeeds: updateFeeds,
			setBusy: setBusy
		};
	}
});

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
	off: '关闭',
	monitor: '仅观察',
	active: '主动封禁'
};

var DEGRADED_REASON_LABELS = {
	firewall_disabled: '入站防护未启用',
	wan_unverified: '未确认外网接口',
	wan_not_verified: '未确认外网接口',
	watch_not_running: '联动服务未运行',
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
		var geoipStatusNode = E('div', { 'class': 'cbi-section', style: 'margin-top:8px;display:none;' });
		var geoRulePaneHost = E('div', { style: 'margin-top:12px;' });
		var listConflictNode = E('div', { 'class': 'alert-message warning', style: 'display:none;' });
		var linkageBannerNode = E('div', { 'class': 'alert-message warning', style: 'display:none;margin-bottom:10px;' });
		var linkagePaneHost = E('div');

		function setBusy() {}

		function formatWanDesc(st) {
			var wanList = getWanIfacesFromStatus(st);
			var liveText = wanList.length ? wanList.join(', ') : '未检测到活跃外网接口';
			return [
				document.createTextNode('留空自动识别默认外网接口（如 pppoe-wan）。当前生效：'),
				E('span', { 'data-gl-wan-live': '1', style: api.MONO_STYLE }, liveText)
			];
		}

		function renderGeoipStatus(st, feedsResp) {
			st = st || {};
			var fw = st.firewall || {};
			var geo = extractFeedsReport(feedsResp, st).geoip || st.geoip || {};
			var mode = firstDefined(fw.geoip_mode, st.geoip_mode, geo.mode, uci.get('guardlab', 'main', 'geoip_mode'), 'off');
			mode = String(mode || 'off').toLowerCase();
			var fwActive = !!firstDefined(fw.active, st.active, false);

			var v4Count = firstDefined(fw.geo_v4, st.geo_v4, fw.applied_counts && fw.applied_counts.geo_v4, geo.v4_count, 0);
			var v6Count = firstDefined(fw.geo_v6, st.geo_v6, fw.applied_counts && fw.applied_counts.geo_v6, geo.v6_count, 0);

			var missingV4 = Array.isArray(geo.missing_v4_countries) ? geo.missing_v4_countries.slice() : [];
			var missingV6 = Array.isArray(geo.missing_v6_countries) ? geo.missing_v6_countries.slice() : [];

			var v4Complete = firstDefined(geo.v4_complete, missingV4.length === 0 && (mode === 'off' || Number(v4Count) > 0));
			var v6Complete = firstDefined(geo.v6_complete, missingV6.length === 0 && (mode === 'off' || Number(v6Count) > 0));

			var v4Active = firstDefined(fw.geo_v4_active, geo.v4_active, fwActive && mode !== 'off' && Number(v4Count) > 0);
			var v6Active = firstDefined(fw.geo_v6_active, geo.v6_active, fwActive && mode !== 'off' && Number(v6Count) > 0);

			// This warning covers all rules. Keep it separate from global family counts.
			var warningText = fw.geo_warning || geo.warning || '';
			if (!warningText && mode === 'allow' && fwActive) {
				var incompleteFamilies = [];
				if (!v4Complete || !v4Active) incompleteFamilies.push('IPv4');
				if (!v6Complete || !v6Active) incompleteFamilies.push('IPv6');
				if (incompleteFamilies.length) {
					warningText = '当前 ' + incompleteFamilies.join(' / ') +
						' 地区数据不完整，为防误封断网已暂缓生效，请先到“概览”点击同步情报。';
				}
			}

			if (mode === 'off' && !warningText) {
				geoipStatusNode.style.display = 'none';
				dom.content(geoipStatusNode, []);
				return;
			}

			var rows = [];
			if (mode !== 'off') {
				rows.push(api.kvRow('IPv4 规则', [
					E('strong', {}, v4Active ? '已生效' : '未生效'),
					E('span', { style: api.MONO_STYLE }, ' · ' + api.fmtNum(v4Count) + ' 条网段'),
					v4Complete ? document.createTextNode('') : document.createTextNode(' · 缺失 ' + (missingV4.length ? missingV4.join(', ') : '部分地区'))
				]));
				rows.push(api.kvRow('IPv6 规则', [
					E('strong', {}, v6Active ? '已生效' : '未生效'),
					E('span', { style: api.MONO_STYLE }, ' · ' + api.fmtNum(v6Count) + ' 条网段'),
					v6Complete ? document.createTextNode('') : document.createTextNode(' · 缺失 ' + (missingV6.length ? missingV6.join(', ') : '部分地区'))
				]));
			}

			var children = [];
			if (rows.length) {
				children.push(E('h3', { style: 'margin-top:0;' }, '全局过滤生效状态'));
				children.push(E('table', { 'class': 'table' }, rows));
			}
			if (warningText) {
				children.push(E('div', { 'class': 'alert-message warning', style: (rows.length ? 'margin-top:8px;' : '') + 'margin-bottom:0;' }, [
					E('p', { style: 'margin:0;' }, warningText)
				]));
			}

			geoipStatusNode.style.display = '';
			dom.content(geoipStatusNode, children);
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

			if (!isDegraded) {
				linkageBannerNode.style.display = 'none';
				dom.content(linkageBannerNode, []);
				return;
			}

			linkageBannerNode.className = 'alert-message warning';
			linkageBannerNode.style.display = '';
			dom.content(linkageBannerNode, [
				E('p', { style: 'margin:0;' }, [
					E('strong', {}, '联动封禁已降级：'),
					document.createTextNode('设定为' + (LINKAGE_MODE_LABELS[configuredMode] || configuredMode) +
						'，当前实际为' + (LINKAGE_MODE_LABELS[effectiveMode] || effectiveMode) +
						(reasonText ? ('（' + reasonText + '）') : '') + '。')
				])
			]);
		}

		function stripNestedLinkageStyle(node) {
			if (!node) return node;
			node.style.margin = '0';
			node.style.padding = '0';
			var sec = node.querySelector('.cbi-section');
			if (sec) {
				sec.style.margin = '0';
				sec.style.padding = '0';
				sec.style.border = '0';
				sec.style.boxShadow = 'none';
				sec.style.background = 'transparent';
			}
			return node;
		}

		// --- Main Firewall Form Map (6 native sub-tabs) ---
		var map = new form.Map('guardlab');
		var s = map.section(form.NamedSection, 'main', 'guardlab', null);
		s.addremove = false;
		s.anonymous = false;

		s.tab('basic', '基础设置');
		s.tab('feeds', '威胁情报');
		s.tab('geoip', '地区过滤');
		s.tab('antiscan', '防扫描');
		s.tab('linkage', '联动封禁');
		s.tab('lists', '黑白名单');

		var o;

		// 1) basic
		o = s.taboption('basic', form.Flag, 'enabled', '启用入站防护',
			'关闭后不会停止反代站点；已开启的联动封禁会自动降级为仅观察。');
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


		o = s.taboption('basic', form.Flag, 'log_enabled', '记录拦截日志',
			'按下方速率抽样记录被拦截的入站连接。');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('basic', form.Value, 'log_rate', '日志记录速率',
			'例如 5/minute、10/minute，支持 second / minute / hour。');
		o.depends('log_enabled', '1');
		o.retain = true;
		o.default = '5/minute';
		o.placeholder = '5/minute';
		o.validate = function(section_id, value) {
			var raw = String(value == null ? '' : value).trim();
			var logOn = this.section.formvalue(section_id, 'log_enabled');
			if (!raw)
				return logOn === '1' ? '启用拦截日志时必须填写记录速率，例如 5/minute。' : true;
			var m = LOG_RATE_RE.exec(raw);
			if (!m)
				return '格式无效，请填写如 5/minute、10/second。';
			var n = Number(m[1]);
			if (!Number.isInteger(n) || n < 1 || n > 1000)
				return '数值须在 1 到 1000 之间。';
			return true;
		};
		o.write = function(section_id, formvalue) {
			var v = String(formvalue == null ? '' : formvalue).trim().toLowerCase();
			if (v) uci.set('guardlab', section_id, 'log_rate', v);
		};

		// 2) feeds
		o = s.taboption('feeds', form.ListValue, '_builtin_feeds', '内置情报源',
			'包含 LittleJake（IPv4/IPv6 聚合）与 Spamhaus DROPv6（恶意 IPv6）。');
		o.value('all', '全部开启（推荐）');
		o.value('littlejake_all', '仅 LittleJake');
		o.value('spamhaus_dropv6', '仅 Spamhaus DROPv6');
		o.value('none', '关闭');
		o.default = 'all';
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			var cur = api.toArray(uci.get('guardlab', section_id, 'feeds'))
				.map(function(v) { return String(v || '').trim(); });
			var hasLJ = cur.indexOf('littlejake_all') !== -1;
			var hasSH = cur.indexOf('spamhaus_dropv6') !== -1;
			if (hasLJ && hasSH) return 'all';
			if (hasLJ) return 'littlejake_all';
			if (hasSH) return 'spamhaus_dropv6';
			return 'none';
		};
		o.write = function(section_id, formvalue) {
			var next = [];
			if (formvalue === 'all')
				next = [ 'littlejake_all', 'spamhaus_dropv6' ];
			else if (formvalue === 'littlejake_all' || formvalue === 'spamhaus_dropv6')
				next = [ formvalue ];
			uci.set('guardlab', section_id, 'feeds', next);
		};
		o.remove = function(section_id) {
			uci.set('guardlab', section_id, 'feeds', []);
		};

		o = s.taboption('feeds', form.DynamicList, 'custom_feeds', '自定义订阅地址',
			'支持 http:// 或 https:// 纯文本 IP/网段列表。');
		o.placeholder = 'https://example.test/blocklist.txt';
		o.validate = function(section_id, value) {
			var list = api.toArray(value);
			for (var i = 0; i < list.length; i++) {
				var u = String(list[i] == null ? '' : list[i]).trim();
				if (!u) continue;
				if (!isValidHTTPURL(u))
					return '订阅地址格式无效（须为 http:// 或 https://）';
			}
			return true;
		};

		o = s.taboption('feeds', form.Flag, 'auto_update', '每日自动更新',
			'每天定时同步威胁情报与地区 IP 库。');
		o.default = '1';
		o.rmempty = false;

		// GridSection suppresses save errors in the modal. Show the message beside
		// the affected widget without replacing its input or discarding the draft.
		function showGeoError(option, sid, result) {
			var field = option.map.findElement('data-field', option.cbid(sid));
			if (!field) return;
			var host = field.querySelector('.cbi-value-field') || field;
			var error = host.querySelector('[data-gl-geo-error]');
			if (result === true) {
				if (error) error.remove();
				return;
			}
			if (!error) {
				error = E('div', { 'class': 'alert-message error', 'role': 'alert', 'data-gl-geo-error': '1' });
				host.appendChild(error);
			}
			error.textContent = result;
		}

		// DynamicList validates individual items, including the empty input after
		// adding an item. Check the whole list on parse (even if unchanged) and write.
		function guardGeoList(option, required, message) {
			var parse = option.parse;
			var write = option.write;
			option.rmempty = true;
			option.checkList = function(section_id, value, enabled) {
				var list = api.toArray(value).filter(function(v) { return String(v == null ? '' : v).trim() !== ''; });
				if (enabled && !list.length) return message;
				return this.validate(section_id, list);
			};
			option.parse = function(section_id) {
				var result = this.isActive(section_id)
					? this.checkList(section_id, this.formvalue(section_id), required(this.section, section_id))
					: true;
				showGeoError(this, section_id, result);
				if (result !== true) return Promise.reject(new Error(result));
				return parse.call(this, section_id);
			};
			option.write = function(section_id, value) {
				var result = this.checkList(section_id, value, required(this.section, section_id));
				showGeoError(this, section_id, result);
				if (result !== true) return Promise.reject(new Error(result));
				return write.call(this, section_id, value);
			};
		}

		// 3) geoip
		o = s.taboption('geoip', form.ListValue, 'geoip_mode', '全局过滤策略',
			'兜底策略，作用于所有未单独配置按端口规则的外网入站连接。');
		o.value('off', '关闭');
		o.value('allow', '仅允许指定地区');
		o.value('block', '拒绝指定地区');
		o.default = 'off';

		o = s.taboption('geoip', form.DynamicList, 'geoip_countries', '国家/地区代码',
			'填写两位大写代码，例如 CN、HK、US。');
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
					return '代码须为两位大写英文字母（例如 CN、HK、US）：' + cc;
			}
			return true;
		};

		guardGeoList(o, function(section, sid) {
			var mode = section.formvalue(sid, 'geoip_mode');
			return mode === 'allow' || mode === 'block';
		}, '请至少填写一个全局过滤国家/地区代码');

		// 4) antiscan
		o = s.taboption('antiscan', form.Flag, 'antiscan_enabled', '启用防扫描',
			'仅统计外网入站新连接中未豁免的 TCP 初始 SYN 和 UDP 包，ESP 不计入。超限后临时封禁来源 IP。');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('antiscan', form.Value, 'antiscan_threshold', '触发次数',
			'同一来源 IP 的 TCP 和 UDP 共享突发上限。额度随时间恢复，周期内的累计次数可超过此值。');
		o.depends('antiscan_enabled', '1');
		o.retain = true;
		o.datatype = 'range(3,1000)';
		o.default = '15';

		o = s.taboption('antiscan', form.Value, 'antiscan_window', '统计周期（秒）',
			'同一来源 IP 在此期间重复访问同一协议的同一目的端口只计一次。TCP 和 UDP 端口号相同也分开计数。');
		o.depends('antiscan_enabled', '1');
		o.retain = true;
		o.datatype = 'range(1,300)';
		o.default = '10';

		o = s.taboption('antiscan', form.Value, 'antiscan_ban_timeout', '封禁时长（秒）',
			'触发后的临时封禁时间，默认 3600 秒（1 小时）。');
		o.depends('antiscan_enabled', '1');
		o.retain = true;
		o.datatype = 'range(60,604800)';
		o.default = '3600';

		o = s.taboption('antiscan', form.Flag, 'auto_exempt_nginx', '自动豁免反代端口',
			'已生效的对外反代 TCP 端口自动跳过防扫描。已有封禁不会因此解除，威胁情报、黑名单与联动封禁仍生效。');
		o.depends('antiscan_enabled', '1');
		o.retain = true;
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('antiscan', form.DynamicList, 'exempt_ports', '手动豁免端口',
			'格式为 tcp|udp|both/<端口或范围>（如 udp/500、both/51798）。仅跳过防扫描，不会自动解除已有封禁，也不影响威胁情报、黑名单与联动封禁。');
		o.depends('antiscan_enabled', '1');
		o.retain = true;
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

		// 5) linkage (host for linkage NamedSection)
		var linkHostOpt = s.taboption('linkage', form.DummyValue, '_linkage_host');
		linkHostOpt.render = function() {
			return linkagePaneHost;
		};
		linkHostOpt.write = function() {};
		linkHostOpt.remove = function() {};

		// 6) lists
		var allowOpt = s.taboption('lists', form.DynamicList, 'allowlist', '永久白名单',
			'优先级最高：支持单个 IP 或 CIDR 网段，命中后直接放行，不受任何封禁规则影响。');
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
			'支持单个 IP 或 CIDR 网段，直接拒绝该来源的外网连接（与白名单重叠时以白名单为准）。');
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
					document.createTextNode('永久白名单优先级最高，命中白名单的流量会优先放行。')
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

		var FW_SUBTABS = { basic: 1, feeds: 1, geoip: 1, antiscan: 1, linkage: 1, lists: 1 };
		var restoringSubTab = false;
		function getSavedFwSubTab() {
			try {
				var t = window.sessionStorage.getItem('guardlab.fw_subtab');
				return (t && FW_SUBTABS[t]) ? t : '';
			} catch (e) {
				return '';
			}
		}
		function setSavedFwSubTab(tab) {
			if (!tab || !FW_SUBTABS[tab]) return;
			try {
				window.sessionStorage.setItem('guardlab.fw_subtab', tab);
			} catch (e) {}
		}
		function restoreFwSubTab(rootNode) {
			var saved = getSavedFwSubTab();
			if (!saved || !rootNode) return;
			var li = rootNode.querySelector('.cbi-tabmenu > li[data-tab="' + saved + '"]');
			if (!li || !li.classList.contains('cbi-tab-disabled')) return;
			restoringSubTab = true;
			try {
				var link = li.querySelector('a') || li;
				link.click();
			} finally {
				restoringSubTab = false;
			}
		}

		function bindMapListeners(rootNode) {
			if (!rootNode || rootNode.__glFirewallBound) return;
			rootNode.__glFirewallBound = true;
			rootNode.addEventListener('input', scheduleListConflictCheck);
			rootNode.addEventListener('change', scheduleListConflictCheck);
			rootNode.addEventListener('click', function(ev) {
				if (!restoringSubTab && ev && ev.target && ev.target.closest) {
					var li = ev.target.closest('ul.cbi-tabmenu > li[data-tab]');
					if (li && rootNode.contains(li)) {
						var t = li.getAttribute('data-tab') || '';
						if (t && FW_SUBTABS[t])
							setSavedFwSubTab(t);
					}
				}
				scheduleListConflictCheck();
			});
		}

		var origRender = map.render.bind(map);
		map.render = function() {
			wanOpt.description = formatWanDesc(lastStatus);
			return origRender().then(function(node) {
				bindMapListeners(node);
				restoreFwSubTab(node);
				refreshListConflicts();
				return node;
			});
		};

		var origRenderContents = map.renderContents.bind(map);
		map.renderContents = function() {
			wanOpt.description = formatWanDesc(lastStatus);
			return origRenderContents().then(function(node) {
				// form.Map replaces its tab bodies after save and reset.
				[['geoip', geoipStatusNode], ['geoip', geoRulePaneHost]].forEach(function(pair) {
					var pane = node.querySelector('div[data-tab="' + pair[0] + '"]');
					if (pane) pane.appendChild(pair[1]);
				});
				bindMapListeners(node);
				restoreFwSubTab(node);
				refreshListConflicts();
				return node;
			});
		};

		// --- Linkage NamedSection (mounted inside the linkage sub-tab) ---
		var hasLinkage = uci.sections('guardlab', 'linkage').some(function(sec) {
			return sec['.name'] === 'linkage';
		});

		var linkMap = null;
		var missingLinkNotice = null;
		if (hasLinkage) {
			linkMap = new form.Map('guardlab');
			var ls = linkMap.section(form.NamedSection, 'linkage', 'linkage', null);
			ls.addremove = false;
			ls.anonymous = false;

			o = ls.option(form.ListValue, 'mode', '联动模式',
				'结合反代访问日志自动识别恶意请求。仅观察只记录不封禁；主动封禁会在命中后自动拉黑。');
			o.value('off', '关闭');
			o.value('monitor', '仅观察');
			o.value('active', '主动封禁');
			o.default = 'active';

			o = ls.option(form.Flag, 'probe_enabled', '敏感路径探测封禁',
				'访问 /.env、/.git、/wp-login.php 等敏感路径达到次数后触发封禁。');
			o.depends('mode', 'monitor');
			o.depends('mode', 'active');
			o.retain = true;
			o.default = '1';
			o.rmempty = false;

			o = ls.option(form.Flag, 'burst_enabled', '高频异常请求封禁',
				'同一 IP 短时间内频繁触发下方 HTTP 错误状态码时自动封禁。');
			o.depends('mode', 'monitor');
			o.depends('mode', 'active');
			o.retain = true;
			o.default = '1';
			o.rmempty = false;

			o = ls.option(form.Flag, '_show_advanced', '显示高级参数',
				'展开调整触发次数、统计窗口、封禁时长、额外敏感路径与状态码。');
			o.depends('mode', 'monitor');
			o.depends('mode', 'active');
			o.cfgvalue = function() { return '0'; };
			o.write = function() {};
			o.remove = function() {};

			o = ls.option(form.Value, 'probe_threshold', '探测触发次数');
			o.depends({ mode: 'monitor', probe_enabled: '1', _show_advanced: '1' });
			o.depends({ mode: 'active', probe_enabled: '1', _show_advanced: '1' });
			o.retain = true;
			o.datatype = 'range(1,20)';
			o.default = '2';

			o = ls.option(form.Value, 'probe_window', '探测统计窗口（秒）');
			o.depends({ mode: 'monitor', probe_enabled: '1', _show_advanced: '1' });
			o.depends({ mode: 'active', probe_enabled: '1', _show_advanced: '1' });
			o.retain = true;
			o.datatype = 'range(10,600)';
			o.default = '60';

			o = ls.option(form.Value, 'probe_ban_timeout', '探测封禁时长（秒）');
			o.depends({ mode: 'monitor', probe_enabled: '1', _show_advanced: '1' });
			o.depends({ mode: 'active', probe_enabled: '1', _show_advanced: '1' });
			o.retain = true;
			o.datatype = 'range(60,604800)';
			o.default = '3600';

			o = ls.option(form.DynamicList, 'extra_probe_paths', '额外敏感路径',
				'以 / 开头，例如 /backup.zip、/secret/。');
			o.depends({ mode: 'monitor', probe_enabled: '1', _show_advanced: '1' });
			o.depends({ mode: 'active', probe_enabled: '1', _show_advanced: '1' });
			o.retain = true;
			o.placeholder = '/backup.zip';
			o.validate = function(section_id, value) {
				var list = api.toArray(value);
				for (var i = 0; i < list.length; i++) {
					var p = String(list[i] == null ? '' : list[i]).trim();
					if (!p) continue;
					if (p.length > 128 || p.indexOf('..') !== -1 || p.indexOf('//') !== -1 ||
						/[\s?#\x00-\x1f\x7f]/.test(p) || !PROBE_PATH_RE.test(p))
						return '路径格式无效（须以 / 开头，不含 ..、//、空格或查询参数）：' + p;
				}
				return true;
			};

			o = ls.option(form.MultiValue, 'burst_statuses', '异常统计状态码');
			o.depends({ mode: 'monitor', burst_enabled: '1', _show_advanced: '1' });
			o.depends({ mode: 'active', burst_enabled: '1', _show_advanced: '1' });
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
					return '启用高频异常请求封禁时至少需选择一个状态码。';
				return true;
			};

			o = ls.option(form.Value, 'burst_threshold', '异常触发次数');
			o.depends({ mode: 'monitor', burst_enabled: '1', _show_advanced: '1' });
			o.depends({ mode: 'active', burst_enabled: '1', _show_advanced: '1' });
			o.retain = true;
			o.datatype = 'range(5,1000)';
			o.default = '20';

			o = ls.option(form.Value, 'burst_window', '异常统计窗口（秒）');
			o.depends({ mode: 'monitor', burst_enabled: '1', _show_advanced: '1' });
			o.depends({ mode: 'active', burst_enabled: '1', _show_advanced: '1' });
			o.retain = true;
			o.datatype = 'range(10,600)';
			o.default = '60';

			o = ls.option(form.Value, 'burst_ban_timeout', '异常封禁时长（秒）');
			o.depends({ mode: 'monitor', burst_enabled: '1', _show_advanced: '1' });
			o.depends({ mode: 'active', burst_enabled: '1', _show_advanced: '1' });
			o.retain = true;
			o.datatype = 'range(60,604800)';
			o.default = '3600';

			var origLinkRenderContents = linkMap.renderContents.bind(linkMap);
			linkMap.renderContents = function() {
				return origLinkRenderContents().then(function(node) {
					return stripNestedLinkageStyle(node);
				});
			};
		} else {
			missingLinkNotice = E('div', { 'class': 'alert-message warning' }, [
				E('p', { style: 'margin:0;' }, '当前配置缺少 linkage 联动配置段，请重新初始化配置后再调整联动封禁。')
			]);
		}

		// --- Per-Port GeoIP Rules GridSection (mounted inside the geoip sub-tab) ---
		function randomGeoRuleId() {
			var existing = {};
			uci.sections('guardlab', 'geo_rule').forEach(function(sec) {
				existing[sec['.name']] = true;
			});
			for (var attempt = 0; attempt < 32; attempt++) {
				var hex = Math.floor(Math.random() * 0x100000000).toString(16);
				while (hex.length < 8) hex = '0' + hex;
				var id = 'geo_' + hex;
				if (!existing[id]) return id;
			}
			return 'geo_' + Date.now().toString(16).slice(-8);
		}

		var geoRuleMap = new form.Map('guardlab');
		var gr = geoRuleMap.section(form.GridSection, 'geo_rule', '按端口地区规则',
			'命中以下端口时优先按对应地区规则放行或拒绝，不再受上方全局策略影响；新增国家代码后请在“概览”点一次同步情报。');
		gr.addremove = true;
		gr.anonymous = true;
		gr.sortable = true;
		gr.addbtntitle = '新增规则';
		gr.modaltitle = function(sid) {
			var n = String(uci.get('guardlab', sid, 'name') || '').trim();
			return n ? ('编辑地区规则：' + n) : '新增地区规则';
		};
		gr.handleAdd = function() {
			var sid = randomGeoRuleId();
			uci.add('guardlab', 'geo_rule', sid);
			this.map.addedSection = sid;
			uci.set('guardlab', sid, 'enabled', '1');
			uci.set('guardlab', sid, 'mode', 'allow');
			return this.renderMoreOptionsModal(sid);
		};

		function geoRuleEnabled(section, sid) {
			// The inline switch is not cloned into the edit modal.
			return uci.get('guardlab', sid, 'enabled') !== '0';
		}

		o = gr.option(form.Flag, 'enabled', '启用');
		o.modalonly = false;
		o.editable = true;
		o.default = '1';
		o.rmempty = false;
		// The inline enable switch bypasses the modal's DynamicList validation.
		var writeEnabled = o.write;
		o.write = function(section_id, value) {
			var result = true;
			if (value === '1') {
				var ports = rulePorts.checkList(section_id, uci.get('guardlab', section_id, 'ports'), true);
				var countries = ruleCountries.checkList(section_id, uci.get('guardlab', section_id, 'countries'), true);
				result = ports !== true ? ports : countries;
			}
			showGeoError(this, section_id, result);
			if (result !== true) return Promise.reject(new Error(result));
			return writeEnabled.call(this, section_id, value);
		};

		o = gr.option(form.Value, 'name', '业务名称');
		o.placeholder = '例如 IKEv2、RustFs';
		o.rmempty = true;

		o = gr.option(form.DynamicList, 'ports', '端口');
		var rulePorts = o;
		o.placeholder = 'udp/500（tcp|udp|both/端口）';
		o.textvalue = function(section_id) {
			var list = api.toArray(uci.get('guardlab', section_id, 'ports'));
			return list.length ? list.join(', ') : '—';
		};
		o.validate = function(section_id, value) {
			var list = api.toArray(value);
			for (var i = 0; i < list.length; i++) {
				var item = String(list[i] == null ? '' : list[i]).trim().toLowerCase();
				if (!item) continue;
				var m = EXEMPT_PORT_RE.exec(item);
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
			uci.set('guardlab', section_id, 'ports', clean);
		};
		guardGeoList(o, geoRuleEnabled, '请至少填写一个端口');

		o = gr.option(form.ListValue, 'mode', '策略');
		o.value('allow', '仅允许');
		o.value('block', '拒绝');
		o.default = 'allow';
		o.textvalue = function(section_id) {
			return uci.get('guardlab', section_id, 'mode') === 'block' ? '拒绝' : '仅允许';
		};

		o = gr.option(form.DynamicList, 'countries', '国家/地区代码');
		var ruleCountries = o;
		o.placeholder = 'CN（两位大写代码，如 CN、HK）';
		o.textvalue = function(section_id) {
			var list = api.toArray(uci.get('guardlab', section_id, 'countries'))
				.map(function(c) { return String(c || '').trim().toUpperCase(); })
				.filter(Boolean);
			return list.length ? list.join(', ') : '—';
		};
		o.cfgvalue = function(section_id) {
			return api.toArray(uci.get('guardlab', section_id, 'countries'))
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
			uci.set('guardlab', section_id, 'countries', clean);
		};
		o.validate = function(section_id, value) {
			var list = api.toArray(value);
			for (var i = 0; i < list.length; i++) {
				var cc = String(list[i] == null ? '' : list[i]).trim().toUpperCase();
				if (!cc) continue;
				if (!COUNTRY_CODE_RE.test(cc))
					return '代码须为两位大写英文字母（例如 CN、HK、US）：' + list[i];
			}
			return true;
		};

		guardGeoList(o, geoRuleEnabled, '请至少填写一个国家/地区代码');

		var origGeoRuleRenderContents = geoRuleMap.renderContents.bind(geoRuleMap);
		geoRuleMap.renderContents = function() {
			return origGeoRuleRenderContents().then(function(node) {
				return stripNestedLinkageStyle(node);
			});
		};

		function mountGeoRules(renderedGeoRuleMap) {
			if (renderedGeoRuleMap) {
				dom.content(geoRulePaneHost, [ stripNestedLinkageStyle(renderedGeoRuleMap) ]);
			}
		}

		function mountLinkage(renderedLinkMap) {
			if (renderedLinkMap) {
				dom.content(linkagePaneHost, [
					linkageBannerNode,
					stripNestedLinkageStyle(renderedLinkMap)
				]);
			} else if (missingLinkNotice) {
				dom.content(linkagePaneHost, [ missingLinkNotice ]);
			}
		}

		function updateStatus(st) {
			lastStatus = st || {};
			if (map.root) {
				var wanSpan = map.root.querySelector('[data-gl-wan-live]');
				if (wanSpan) {
					var wanList = getWanIfacesFromStatus(lastStatus);
					wanSpan.textContent = wanList.length ? wanList.join(', ') : '未检测到活跃外网接口';
				}
			}
			renderGeoipStatus(lastStatus, lastFeeds);
			renderLinkageBanner(lastStatus);
		}

		function updateFeeds(feedsResp) {
			lastFeeds = feedsResp || null;
			renderGeoipStatus(lastStatus, lastFeeds);
		}

		updateStatus(lastStatus);
		if (lastFeeds)
			updateFeeds(lastFeeds);

		return {
			map: map,
			geoRuleMap: geoRuleMap,
			linkMap: linkMap,
			missingLinkNotice: missingLinkNotice,
			geoipStatusNode: geoipStatusNode,
			listConflictNode: listConflictNode,
			linkageBannerNode: linkageBannerNode,
			mountGeoRules: mountGeoRules,
			mountLinkage: mountLinkage,
			updateStatus: updateStatus,
			updateFeeds: updateFeeds,
			setBusy: setBusy
		};
	}
});

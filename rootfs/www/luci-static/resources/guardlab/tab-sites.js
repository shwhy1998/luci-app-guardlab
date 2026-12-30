'use strict';
'require baseclass';
'require form';
'require uci';
'require ui';
'require dom';
'require guardlab.api as api';

var DOMAIN_RE = /^(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
var HOST_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
var UPSTREAM_RE = /^https?:\/\/(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._\/-]*)?$/;
var MAX_BODY_RE = /^(?:0|[1-9][0-9]{0,9}[kKmMgG]?)$/;
var SAFE_PATH_RE = /^\/[A-Za-z0-9._\/@+-]+$/;

var SCOPE_LABELS = {
	lan_only: '仅局域网',
	allowlist_only: '仅白名单',
	public: '公网开放'
};

var APPLIED_STATE_LABELS = {
	applied: { text: '已生效', cls: 'label success' },
	disabled: { text: '已停用', cls: 'label' },
	pending: { text: '待应用', cls: 'label notice' },
	failed: { text: '应用失败', cls: 'label important' }
};

var INHERITED_SCOPE_FIELDS = [ 'sni_fallback', 'probe_block', 'limit_mode', 'linkage_mode' ];

var FALLBACK_DEFAULTS = {
	enabled: false,
	access_scope: 'lan_only',
	listen_port: 0,
	tls: true,
	force_https: true,
	websocket: true,
	hsts: false,
	max_body_size: '64m',
	read_timeout: 120,
	security_headers: true,
	x_frame_options: 'SAMEORIGIN',
	upstream_insecure: false,
	limit_rate: 20,
	limit_burst: 60,
	limit_conn: 30,
	scopes: {
		lan_only: {
			sni_fallback: false,
			probe_block: false,
			limit_mode: 'off',
			linkage_mode: 'off'
		},
		allowlist_only: {
			sni_fallback: true,
			probe_block: true,
			limit_mode: 'relaxed',
			linkage_mode: 'inherit'
		},
		public: {
			sni_fallback: true,
			probe_block: true,
			limit_mode: 'relaxed',
			linkage_mode: 'inherit'
		}
	}
};

function boolToUci(val) {
	return (val === true || val === '1' || val === 1 || val === 'true') ? '1' : '0';
}

function makeCertKey(certPath, keyPath) {
	var cp = String(certPath || '').trim();
	var kp = String(keyPath || '').trim();
	return cp && kp ? (cp + '|' + kp) : '';
}

function normalizeDomain(d) {
	return String(d || '').trim().replace(/\.+$/, '').toLowerCase();
}

function matchDomainPattern(pattern, target) {
	var pat = normalizeDomain(pattern);
	var tgt = normalizeDomain(target);
	if (!pat || !tgt)
		return false;
	if (pat.indexOf('*.') === 0) {
		var suffix = pat.slice(2);
		if (!suffix || tgt.length <= suffix.length + 1)
			return false;
		if (tgt.slice(-(suffix.length + 1)) !== ('.' + suffix))
			return false;
		var head = tgt.slice(0, tgt.length - suffix.length - 1);
		return head.indexOf('.') === -1;
	}
	return pat === tgt;
}

function getUncoveredDomains(cert, domains) {
	if (!cert || !Array.isArray(domains) || !domains.length)
		return [];
	var patterns = Array.isArray(cert.dns_names) && cert.dns_names.length ? cert.dns_names :
		(cert.common_name ? [ cert.common_name ] : []);
	if (!patterns.length)
		return domains.slice();
	return domains.filter(function(d) {
		for (var i = 0; i < patterns.length; i++) {
			if (matchDomainPattern(patterns[i], d))
				return false;
		}
		return true;
	});
}

function validateSafePath(raw, label) {
	var p = String(raw || '').trim();
	if (!p || p.length > 512 || p === '/' || !SAFE_PATH_RE.test(p) || p.indexOf('..') !== -1 || p.indexOf('//') !== -1)
		return '请填写合法的' + label + '绝对路径。';
	return true;
}

function validateUpstreamUrl(raw) {
	var u = String(raw || '').trim();
	if (!u || u.length > 512 || !UPSTREAM_RE.test(u) || u.indexOf('..') !== -1 ||
		u.indexOf('?') !== -1 || u.indexOf('#') !== -1 || u.indexOf('@') !== -1)
		return '上游地址须为合法的 http:// 或 https:// URL（不含查询参数、凭据或 ..）。';

	var rest = u.replace(/^https?:\/\//i, '');
	var slashIdx = rest.indexOf('/');
	var authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
	var host = authority;
	var portStr = '';

	if (authority.charAt(0) === '[') {
		var closeIdx = authority.indexOf(']');
		if (closeIdx === -1)
			return '上游地址中的 IPv6 主机格式无效。';
		host = authority.slice(1, closeIdx);
		if (!api.isValidIP(host))
			return '上游地址中的 IPv6 主机格式无效。';
		var afterBracket = authority.slice(closeIdx + 1);
		if (afterBracket) {
			if (afterBracket.charAt(0) !== ':')
				return '上游地址主机端口格式无效。';
			portStr = afterBracket.slice(1);
		}
	} else {
		var colonIdx = authority.lastIndexOf(':');
		if (colonIdx !== -1) {
			host = authority.slice(0, colonIdx);
			portStr = authority.slice(colonIdx + 1);
		}
		if (!host)
			return '上游地址缺少主机名。';
		if (!api.isValidIP(host)) {
			var labels = host.split('.');
			for (var i = 0; i < labels.length; i++) {
				if (!HOST_LABEL_RE.test(labels[i]))
					return '上游地址主机名格式无效：' + host;
			}
		}
	}

	if (portStr !== '' && isNaN(api.parsePort(portStr)))
		return '上游地址端口必须在 1–65535 之间。';

	return true;
}

function randomHex8() {
	if (typeof crypto !== 'undefined' && crypto && typeof crypto.getRandomValues === 'function') {
		var bytes = new Uint8Array(4);
		crypto.getRandomValues(bytes);
		var out = '';
		for (var i = 0; i < bytes.length; i++) {
			var h = bytes[i].toString(16);
			out += (h.length < 2 ? '0' + h : h);
		}
		return out;
	}
	var n = Math.floor(Math.random() * 0x100000000);
	var s = n.toString(16);
	while (s.length < 8)
		s = '0' + s;
	return s.slice(0, 8);
}

function generateUniqueSiteId() {
	var existing = {};
	uci.sections('guardlab', 'site', function(sec) {
		if (sec && sec['.name'])
			existing[sec['.name']] = true;
	});
	for (var attempt = 0; attempt < 32; attempt++) {
		var candidate = 'site_' + randomHex8();
		if (!existing[candidate])
			return candidate;
	}
	return 'site_' + Date.now().toString(16).slice(-8);
}



function findCbiValueRow(node) {
	var cur = node;
	while (cur && cur.nodeType === 1) {
		if (cur.classList && cur.classList.contains('cbi-value'))
			return cur;
		cur = cur.parentNode;
	}
	return null;
}

function normalizeCerts(raw) {
	if (Array.isArray(raw))
		return raw;
	if (raw && Array.isArray(raw.certs))
		return raw.certs;
	return [];
}

function extractAppliedSites(state) {
	if (!state || typeof state !== 'object')
		return {};
	if (state.applied_sites && typeof state.applied_sites === 'object')
		return state.applied_sites;
	if (state.nginx && state.nginx.applied_sites && typeof state.nginx.applied_sites === 'object')
		return state.nginx.applied_sites;
	return {};
}

return baseclass.extend({
	createPanel: function(opts) {
		opts = opts || {};
		var certs = normalizeCerts(opts.initialCerts);
		var luciEntry = opts.initialLuciEntry || {};
		var sitesState = opts.initialSitesState || {};
		if (!sitesState.last_error && opts.initialLastError)
			sitesState = Object.assign({}, sitesState, { last_error: opts.initialLastError });
		var onRetryApply = typeof opts.onRetryApply === 'function' ? opts.onRetryApply : null;

		var statusNodes = {};
		var freshAddedFields = {};
		var modalEditState = {};
		var activeModalSectionId = null;
		var isApplyingScopeDefaults = false;

		function getDefaultsSpec() {
			var d = sitesState && sitesState.defaults;
			return (d && typeof d === 'object') ? d : FALLBACK_DEFAULTS;
		}

		function getScopeSpec(scope) {
			var key = String(scope || 'lan_only').toLowerCase();
			var d = getDefaultsSpec();
			var scopes = (d.scopes && typeof d.scopes === 'object') ? d.scopes : FALLBACK_DEFAULTS.scopes;
			return (scopes && scopes[key]) || FALLBACK_DEFAULTS.scopes[key] || FALLBACK_DEFAULTS.scopes.lan_only;
		}

		function scopeDefaultUciValue(scope, field) {
			var spec = getScopeSpec(scope);
			if (field === 'sni_fallback' || field === 'probe_block')
				return boolToUci(spec[field]);
			return String(spec[field] != null ? spec[field] : FALLBACK_DEFAULTS.scopes.lan_only[field]);
		}

		function getInitialSiteUciValues() {
			var d = getDefaultsSpec();
			var scope = String(d.access_scope || FALLBACK_DEFAULTS.access_scope);
			var sniVal = d.sni_fallback != null ? boolToUci(d.sni_fallback) : scopeDefaultUciValue(scope, 'sni_fallback');
			var probeVal = d.probe_block != null ? boolToUci(d.probe_block) : scopeDefaultUciValue(scope, 'probe_block');
			var limitModeVal = d.limit_mode != null ? String(d.limit_mode) : scopeDefaultUciValue(scope, 'limit_mode');
			var linkageModeVal = d.linkage_mode != null ? String(d.linkage_mode) : scopeDefaultUciValue(scope, 'linkage_mode');

			return {
				enabled: boolToUci(d.enabled != null ? d.enabled : FALLBACK_DEFAULTS.enabled),
				access_scope: scope,
				listen_port: '',
				tls: boolToUci(d.tls != null ? d.tls : FALLBACK_DEFAULTS.tls),
				force_https: boolToUci(d.force_https != null ? d.force_https : FALLBACK_DEFAULTS.force_https),
				websocket: boolToUci(d.websocket != null ? d.websocket : FALLBACK_DEFAULTS.websocket),
				hsts: boolToUci(d.hsts != null ? d.hsts : FALLBACK_DEFAULTS.hsts),
				max_body_size: String(d.max_body_size || FALLBACK_DEFAULTS.max_body_size),
				read_timeout: String(d.read_timeout != null ? d.read_timeout : FALLBACK_DEFAULTS.read_timeout),
				security_headers: boolToUci(d.security_headers != null ? d.security_headers : FALLBACK_DEFAULTS.security_headers),
				x_frame_options: String(d.x_frame_options || FALLBACK_DEFAULTS.x_frame_options),
				upstream_insecure: boolToUci(d.upstream_insecure != null ? d.upstream_insecure : FALLBACK_DEFAULTS.upstream_insecure),
				sni_fallback: sniVal,
				probe_block: probeVal,
				limit_mode: limitModeVal,
				linkage_mode: linkageModeVal,
				limit_rate: String(d.limit_rate != null ? d.limit_rate : FALLBACK_DEFAULTS.limit_rate),
				limit_burst: String(d.limit_burst != null ? d.limit_burst : FALLBACK_DEFAULTS.limit_burst),
				limit_conn: String(d.limit_conn != null ? d.limit_conn : FALLBACK_DEFAULTS.limit_conn)
			};
		}

		function getSiteDisplayLabel(sec) {
			if (!sec) return '';
			var name = String(sec.name || '').trim();
			var doms = api.toArray(sec.domains).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
			var base = name || doms[0] || sec['.name'] || '';
			return sec.enabled === '1' ? base : (base + '（已停用）');
		}



		var bannerBox = E('div', { style: 'display:none;' });

		function renderBanner() {
			var alerts = [];
			var lastErr = sitesState ? (sitesState.last_error || (sitesState.nginx && sitesState.nginx.last_error)) : null;

			if (lastErr && (typeof lastErr === 'string' ? lastErr.trim() !== '' : (lastErr.message || lastErr.error || lastErr.error_code || lastErr.code))) {
				var errMsg = typeof lastErr === 'string'
					? api.translateError(lastErr, lastErr)
					: api.translateError(lastErr.error_code || lastErr.code || lastErr.error, lastErr.message || lastErr.error);
				var errChildren = [
					E('p', {}, [
						E('strong', {}, '最近一次反代应用失败：'),
						document.createTextNode(errMsg)
					])
				];
				if (typeof lastErr === 'object') {
					var meta = [];
					if (lastErr.stage) meta.push('阶段: ' + lastErr.stage);
					if (lastErr.time) meta.push('时间: ' + api.fmtTime(lastErr.time));
					if (meta.length)
						errChildren.push(E('p', { style: 'margin-bottom:4px;' + api.MONO_STYLE }, meta.join(' · ')));
				}
				var actionRow = [ E('span', {}, '当前配置草稿已保留；修复后请点击“保存并应用”或重试。') ];
				if (onRetryApply) {
					actionRow.push(E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-neutral',
						style: 'margin-left:8px;',
						click: function() { onRetryApply(); }
					}, '重试应用反代'));
				}
				errChildren.push(E('p', { style: 'margin-bottom:0;' }, actionRow));
				alerts.push(E('div', { 'class': 'alert-message danger', style: 'margin-bottom:10px;' }, errChildren));
			}

			var directIpWarn = !!(sitesState && (sitesState.direct_ip_warning || (sitesState.nginx && sitesState.nginx.direct_ip_warning)));
			if (directIpWarn) {
				alerts.push(E('div', { 'class': 'alert-message warning', style: 'margin-bottom:10px;' }, [
					E('p', { style: 'margin-bottom:4px;' }, [
						E('strong', {}, '直连警告：'),
						document.createTextNode('检测到外部 Nginx 配置改写了连接来源地址，直连前提不成立。')
					]),
					E('p', { style: 'margin-bottom:0;' }, '请检查系统 Nginx 配置中是否存在 set_real_ip_from 或 real_ip_header 指令，避免真实源 IP 被改写。')
				]));
			}



			if (!alerts.length) {
				bannerBox.style.display = 'none';
				dom.content(bannerBox, []);
				return;
			}
			bannerBox.style.display = '';
			dom.content(bannerBox, alerts);
		}

		function findCertByPaths(certPath, keyPath) {
			var cp = String(certPath || '').trim();
			var kp = String(keyPath || '').trim();
			if (!cp || !kp)
				return null;
			for (var i = 0; i < certs.length; i++) {
				if (certs[i].cert_path === cp && certs[i].key_path === kp)
					return certs[i];
			}
			return null;
		}

		function renderStatusCell(node, section_id) {
			var appliedMap = extractAppliedSites(sitesState);
			var entry = appliedMap && Object.prototype.hasOwnProperty.call(appliedMap, section_id)
				? appliedMap[section_id]
				: null;
			var stateKey = entry && entry.state ? String(entry.state).toLowerCase() : '';
			var meta = APPLIED_STATE_LABELS[stateKey] || APPLIED_STATE_LABELS.pending;
			var badge = E('span', {
				'class': meta.cls,
				title: (entry && entry.error) ? String(entry.error) : ''
			}, meta.text);
			var children = [ badge ];
			if (stateKey === 'failed' && entry && entry.error) {
				children.push(E('div', {
					style: 'font-size:90%;margin-top:2px;' + api.WRAP_STYLE
				}, api.translateError(entry.error, entry.error)));
			}
			dom.content(node, children);
		}

		var map = new form.Map('guardlab');
		var s = map.section(form.GridSection, 'site', '反代站点',
			'站点与管理入口需使用不同端口。保存并应用后生效。');
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;
		s.nodescriptions = true;
		s.addbtntitle = '新增站点';
		s.modaltitle = function(section_id) {
			var name = uci.get('guardlab', section_id, 'name');
			var doms = api.toArray(uci.get('guardlab', section_id, 'domains')).filter(Boolean);
			var label = name || doms[0] || '';
			return label ? ('编辑站点：' + label) : '新增站点';
		};

		s.renderSectionAdd = function(extra_class) {
			var btn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-add',
				'click': ui.createHandlerFn(this, 'handleAdd')
			}, [ this.addbtntitle || _('Add') ]);
			return E('div', {
				'class': 'cbi-section-create' + (extra_class ? ' ' + extra_class : '')
			}, btn);
		};

		s.handleAdd = function() {
			var id = generateUniqueSiteId();
			uci.add('guardlab', 'site', id);
			var initVals = getInitialSiteUciValues();
			initVals.enabled = '1';
			Object.keys(initVals).forEach(function(k) {
				uci.set('guardlab', id, k, initVals[k]);
			});
			freshAddedFields[id] = {
				sni_fallback: true,
				probe_block: true,
				limit_mode: true,
				linkage_mode: true
			};
			this.map.addedSection = id;
			return this.renderMoreOptionsModal(id);
		};

		s.renderRowActions = function(section_id) {
			var td = form.GridSection.prototype.renderRowActions.call(this, section_id);
			var container = (td && td.firstElementChild) ? td.firstElementChild : td;
			var self = this;

			var cloneBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-neutral',
				title: '复制为停用副本',
				click: ui.createHandlerFn(self, function() {
					var src = uci.get('guardlab', section_id) || {};
					var newId = generateUniqueSiteId();
					uci.add('guardlab', 'site', newId);
					Object.keys(src).forEach(function(k) {
						if (!k || k.charAt(0) === '.')
							return;
						var val = src[k];
						if (k === 'enabled') {
							uci.set('guardlab', newId, 'enabled', '0');
							return;
						}
						if (k === 'name') {
							var nameStr = String(val || '').trim();
							if (nameStr)
								uci.set('guardlab', newId, 'name', nameStr + '-副本');
							return;
						}
						if (Array.isArray(val))
							uci.set('guardlab', newId, k, val.slice());
						else if (val != null)
							uci.set('guardlab', newId, k, val);
					});
					uci.set('guardlab', newId, 'enabled', '0');
					self.map.addedSection = null;
					return map.render().then(function() {
						renderBanner();
						ui.addNotification(null, E('p', {},
							'已复制站点（默认停用），启用前请检查端口或域名冲突。'), 'info');
						return self.renderMoreOptionsModal(newId);
					});
				})
			}, '复制');

			if (container) {
				container.appendChild(document.createTextNode(' '));
				container.appendChild(cloneBtn);
			}
			return td;
		};

		s.tab('basic', '基础设置');
		s.tab('https', 'HTTPS');
		s.tab('access', '访问与防护');
		s.tab('advanced', '高级设置');

		var o;

		// === Grid columns & Basic tab ===
		o = s.option(form.Flag, 'enabled', '启用');
		o.modalonly = false;
		o.default = '1';
		o.rmempty = false;
		o.editable = true;

		var colSite = s.option(form.DummyValue, '_col_site', '站点');
		colSite.write = function() {};
		colSite.remove = function() {};
		colSite.textvalue = function(section_id) {
			var name = String(uci.get('guardlab', section_id, 'name') || '').trim();
			var doms = api.toArray(uci.get('guardlab', section_id, 'domains'))
				.map(function(d) { return String(d || '').trim(); })
				.filter(Boolean);
			var firstDomain = doms[0] || '';
			var primary = name || firstDomain || section_id;
			var head = [ document.createTextNode(primary) ];
			if (doms.length > 1) {
				head.push(document.createTextNode(' '));
				head.push(E('span', { 'class': 'label', style: api.MONO_STYLE }, '+' + (doms.length - 1)));
			}
			var children = [ E('div', { style: api.WRAP_STYLE }, head) ];
			if (name && firstDomain) {
				children.push(E('div', {
					style: 'font-size:90%;opacity:0.8;' + api.WRAP_STYLE
				}, firstDomain));
			}
			return E('div', {}, children);
		};

		o = s.taboption('basic', form.Value, 'name', '站点名称');
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = '留空时显示首域名';

		var domainsOpt = s.taboption('basic', form.DynamicList, 'domains', '域名');
		domainsOpt.modalonly = true;
		domainsOpt.rmempty = false;
		domainsOpt.placeholder = '如 app.example.com 或 *.example.com';
		domainsOpt.validate = function(section_id, value) {
			var cur = String(value || '').trim();
			var all = api.toArray(this.formvalue(section_id))
				.map(function(v) { return String(v || '').trim(); })
				.filter(Boolean);
			if (!cur)
				return all.length ? true : '至少需填写一个域名。';
			if (cur.length > 253 || !DOMAIN_RE.test(cur))
				return '域名格式无效：' + cur;
			var seen = {};
			for (var i = 0; i < all.length; i++) {
				var d = all[i];
				if (d.length > 253 || !DOMAIN_RE.test(d))
					return '域名格式无效：' + d;
				var low = d.toLowerCase();
				if (seen[low])
					return '站点内存在重复域名：' + d;
				seen[low] = true;
			}
			return true;
		};

		var colProtoPort = s.option(form.DummyValue, '_col_proto_port', '监听');
		colProtoPort.write = function() {};
		colProtoPort.remove = function() {};
		colProtoPort.textvalue = function(section_id) {
			var tlsOn = uci.get('guardlab', section_id, 'tls') !== '0';
			var port = String(uci.get('guardlab', section_id, 'listen_port') || '').trim();
			return E('span', { style: api.MONO_STYLE }, (tlsOn ? 'HTTPS' : 'HTTP') + ':' + (port || '未设'));
		};

		function getActiveModalSection() {
			var mapNode = typeof s.getActiveModalMap === 'function' ? s.getActiveModalMap() : null;
			var modalMap = mapNode ? dom.findClassInstance(mapNode) : null;
			if (modalMap && Array.isArray(modalMap.children) && modalMap.children.length)
				return modalMap.children[0];
			return null;
		}

		var portWarnNodes = {};
		function syncSharedPortWarning(section_id, sec) {
			var warnEl = portWarnNodes[section_id];
			if (!warnEl || !document.body.contains(warnEl))
				return;
			var activeSec = sec || getActiveModalSection() || s;
			var p = api.parsePort(activeSec.formvalue(section_id, 'listen_port'));
			if (isNaN(p)) {
				warnEl.style.display = 'none';
				dom.content(warnEl, []);
				return;
			}
			var currentTls = activeSec.formvalue(section_id, 'tls') === '1';
			var others = [];
			var tlsMismatch = false;
			uci.sections('guardlab', 'site', function(item) {
				if (!item || item['.name'] === section_id)
					return;
				if (api.parsePort(item.listen_port) !== p)
					return;
				others.push(getSiteDisplayLabel(item));
				if (item.enabled === '1' && (item.tls !== '0') !== currentTls)
					tlsMismatch = true;
			});
			if (!others.length) {
				warnEl.style.display = 'none';
				dom.content(warnEl, []);
				return;
			}
			var msg = '提示：端口 ' + p + ' 已被以下站点使用：' + others.join('、') + '。共享端口需保持 HTTPS 开关一致。';
			if (tlsMismatch)
				msg += ' 当前与同端口已启用站点的 HTTPS 设置不一致，保存应用时会拒绝！';
			warnEl.style.display = '';
			dom.content(warnEl, msg);
		}

		var listenPortOpt = s.taboption('basic', form.Value, 'listen_port', '监听端口',
			'不可与管理入口端口冲突。');
		listenPortOpt.modalonly = true;
		listenPortOpt.datatype = 'range(1,65535)';
		listenPortOpt.placeholder = '如 8443';
		listenPortOpt.rmempty = false;
		listenPortOpt.default = '';
		listenPortOpt.renderWidget = function(section_id, option_index, cfgvalue) {
			var widget = form.Value.prototype.renderWidget.apply(this, arguments);
			var warnEl = E('div', {
				'class': 'alert-message warning',
				style: 'display:none;margin-top:6px;' + api.WRAP_STYLE
			});
			portWarnNodes[section_id] = warnEl;
			return E('div', {}, [ widget, warnEl ]);
		};
		listenPortOpt.validate = function(section_id, value) {
			var p = api.parsePort(value);
			if (isNaN(p))
				return '请输入 1–65535 之间的有效监听端口。';
			if (luciEntry.http_enabled && p === Number(luciEntry.http_port))
				return '监听端口与管理入口 HTTP 端口 (' + luciEntry.http_port + ') 冲突。';
			if (luciEntry.https_enabled && p === Number(luciEntry.https_port))
				return '监听端口与管理入口 HTTPS 端口 (' + luciEntry.https_port + ') 冲突。';
			return true;
		};

		var tlsOpt = s.taboption('basic', form.Flag, 'tls', '启用 HTTPS');
		tlsOpt.modalonly = true;
		tlsOpt.default = '1';
		tlsOpt.rmempty = false;
		tlsOpt.onchange = function(ev, section_id) {
			syncSharedPortWarning(section_id, this.section);
		};

		var upstreamOpt = s.taboption('basic', form.Value, 'upstream', '上游地址');
		upstreamOpt.rmempty = false;
		upstreamOpt.placeholder = 'http://127.0.0.1:8123';
		upstreamOpt.textvalue = function(section_id) {
			var u = String(uci.get('guardlab', section_id, 'upstream') || '').trim();
			return E('span', { style: api.WRAP_STYLE }, u || '—');
		};
		upstreamOpt.validate = function(section_id, value) {
			return validateUpstreamUrl(value);
		};

		o = s.taboption('basic', form.Flag, 'websocket', '支持 WebSocket');
		o.modalonly = true;
		o.default = '1';
		o.rmempty = false;

		var scopeOpt = s.taboption('basic', form.ListValue, 'access_scope', '访问范围',
			'控制谁能访问此站点；选“公网开放”仍需在防火墙开放对应端口。');
		scopeOpt.value('lan_only', '仅局域网');
		scopeOpt.value('allowlist_only', '仅白名单');
		scopeOpt.value('public', '公网开放');
		scopeOpt.default = 'lan_only';
		scopeOpt.rmempty = false;
		scopeOpt.textvalue = function(section_id) {
			var v = uci.get('guardlab', section_id, 'access_scope') || 'lan_only';
			return SCOPE_LABELS[v] || v;
		};

		var colStatus = s.option(form.DummyValue, '_col_status', '状态');
		colStatus.write = function() {};
		colStatus.remove = function() {};
		colStatus.textvalue = function(section_id) {
			var wrap = E('div', {});
			renderStatusCell(wrap, section_id);
			statusNodes[section_id] = wrap;
			return wrap;
		};

		// === HTTPS tab ===
		var certPreset = s.taboption('https', form.ListValue, '_cert_preset', '证书');
		certPreset.modalonly = true;
		certPreset.depends('tls', '1');
		certPreset.retain = true;

		function populateCertPresetValues() {
			certPreset.keylist = [];
			certPreset.vallist = [];
			certPreset.value('', '-- 自定义路径 --');
			certs.forEach(function(c) {
				var k = makeCertKey(c.cert_path, c.key_path);
				if (k)
					certPreset.value(k, api.certLabel(c));
			});
		}
		populateCertPresetValues();

		certPreset.cfgvalue = function(section_id) {
			var cp = uci.get('guardlab', section_id, 'cert_path') || '';
			var kp = uci.get('guardlab', section_id, 'key_path') || '';
			var matched = findCertByPaths(cp, kp);
			return matched ? makeCertKey(matched.cert_path, matched.key_path) : '';
		};
		certPreset.validate = function(section_id, value) {
			if (this.section.formvalue(section_id, 'tls') !== '1')
				return true;
			return true;
		};
		certPreset.write = function(section_id, value) {
			if (this.section.formvalue(section_id, 'tls') !== '1')
				return;
			if (value && value.indexOf('|') !== -1) {
				var sep = value.indexOf('|');
				uci.set('guardlab', section_id, 'cert_path', value.slice(0, sep));
				uci.set('guardlab', section_id, 'key_path', value.slice(sep + 1));
			}
		};
		certPreset.remove = function() {};

		var certSummaryNodes = {};

		function getCurrentSiteDomains(section_id, sec) {
			var activeSec = sec || getActiveModalSection() || s;
			var raw = activeSec.formvalue(section_id, 'domains');
			var list = api.toArray(raw).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
			if (!list.length && raw == null) {
				list = api.toArray(uci.get('guardlab', section_id, 'domains'))
					.map(function(v) { return String(v || '').trim(); })
					.filter(Boolean);
			}
			return list;
		}

		function getCurrentCertSelection(section_id, sec, overridePresetVal) {
			var activeSec = sec || getActiveModalSection() || s;
			var presetVal = '';
			if (overridePresetVal != null) {
				presetVal = String(overridePresetVal);
			} else {
				var presetEl = activeSec.getUIElement(section_id, '_cert_preset');
				if (presetEl && typeof presetEl.getValue === 'function')
					presetVal = String(presetEl.getValue() || '');
				else
					presetVal = String(activeSec.formvalue(section_id, '_cert_preset') || '');
			}

			if (presetVal && presetVal.indexOf('|') !== -1) {
				var sep = presetVal.indexOf('|');
				return {
					isCustom: false,
					certPath: presetVal.slice(0, sep),
					keyPath: presetVal.slice(sep + 1)
				};
			}
			var cpRaw = activeSec.formvalue(section_id, 'cert_path');
			var kpRaw = activeSec.formvalue(section_id, 'key_path');
			return {
				isCustom: true,
				certPath: String(cpRaw != null ? cpRaw : (uci.get('guardlab', section_id, 'cert_path') || '')).trim(),
				keyPath: String(kpRaw != null ? kpRaw : (uci.get('guardlab', section_id, 'key_path') || '')).trim()
			};
		}

		function renderCertSummaryContent(node, section_id, sec, overridePresetVal) {
			var activeSec = sec || getActiveModalSection() || s;
			var sel = getCurrentCertSelection(section_id, activeSec, overridePresetVal);
			if (!sel.certPath && !sel.keyPath) {
				dom.content(node, E('span', {}, sel.isCustom ? '请在下方填写证书和私钥路径。' : '尚未选择证书。'));
				return;
			}
			var matched = findCertByPaths(sel.certPath, sel.keyPath);
			if (!matched) {
				dom.content(node, E('span', { style: api.WRAP_STYLE },
					'自定义证书：' + (sel.certPath || '未填写证书路径')));
				return;
			}

			var status = matched.status || (matched.expired ? 'expired' : (matched.not_yet_valid ? 'not_yet_valid' : (matched.key_match === false ? 'key_mismatch' : (matched.expiring_soon ? 'expiring_soon' : 'valid'))));
			var statusText = api.certStatusText(status);
			var cls = 'label success';
			if (status === 'expiring_soon') cls = 'label warning';
			else if (status !== 'valid') cls = 'label important';

			var summaryParts = [];
			if (typeof matched.days_left === 'number')
				summaryParts.push('剩余 ' + matched.days_left + ' 天');
			if (matched.not_after)
				summaryParts.push('到期 ' + api.fmtTime(matched.not_after));

			var children = [
				E('div', {}, [
					E('span', { 'class': cls }, statusText),
					summaryParts.length ? E('span', { style: 'margin-left:8px;' + api.MONO_STYLE }, summaryParts.join(' · ')) : ''
				])
			];

			var sans = Array.isArray(matched.dns_names) && matched.dns_names.length
				? matched.dns_names
				: (matched.common_name ? [ matched.common_name ] : []);
			if (sans.length) {
				children.push(E('div', { style: 'margin-top:4px;font-size:90%;opacity:0.85;' + api.WRAP_STYLE },
					'覆盖域名：' + sans.join(', ')));
			}

			if (status === 'expired' || status === 'not_yet_valid' || status === 'key_mismatch' || status === 'unreadable') {
				children.push(E('div', { 'class': 'alert-message danger', style: 'margin-top:6px;' },
					'当前证书状态为“' + statusText + '”，无法通过服务端 TLS 校验。'));
			}

			var uncovered = getUncoveredDomains(matched, getCurrentSiteDomains(section_id, activeSec));
			if (uncovered.length) {
				children.push(E('div', { 'class': 'alert-message warning', style: 'margin-top:6px;' + api.WRAP_STYLE },
					'域名覆盖警告：所选证书未覆盖以下站点域名：' + uncovered.join('、')));
			}

			dom.content(node, children);
		}

		function refreshCertSummary(section_id, sec, overridePresetVal) {
			if (certSummaryNodes[section_id] && document.body.contains(certSummaryNodes[section_id]))
				renderCertSummaryContent(certSummaryNodes[section_id], section_id, sec, overridePresetVal);
		}

		var certSummaryOpt = s.taboption('https', form.DummyValue, '_cert_summary', '证书状态');
		certSummaryOpt.modalonly = true;
		certSummaryOpt.depends('tls', '1');
		certSummaryOpt.retain = true;
		certSummaryOpt.write = function() {};
		certSummaryOpt.remove = function() {};
		certSummaryOpt.renderWidget = function(section_id) {
			var box = E('div', {});
			certSummaryNodes[section_id] = box;
			renderCertSummaryContent(box, section_id, this.section);
			return box;
		};

		var certPathOpt = s.taboption('https', form.Value, 'cert_path', '证书路径');
		certPathOpt.modalonly = true;
		certPathOpt.depends({ tls: '1', _cert_preset: '' });
		certPathOpt.retain = true;
		certPathOpt.rmempty = false;
		certPathOpt.placeholder = '/etc/ssl/acme/example.com.fullchain.crt';
		certPathOpt.validate = function(section_id, value) {
			if (this.section.formvalue(section_id, 'tls') !== '1')
				return true;
			var presetVal = String(this.section.formvalue(section_id, '_cert_preset') || '');
			if (presetVal && presetVal.indexOf('|') !== -1)
				return true;
			return validateSafePath(value, '证书');
		};

		var keyPathOpt = s.taboption('https', form.Value, 'key_path', '私钥路径');
		keyPathOpt.modalonly = true;
		keyPathOpt.depends({ tls: '1', _cert_preset: '' });
		keyPathOpt.retain = true;
		keyPathOpt.rmempty = false;
		keyPathOpt.placeholder = '/etc/ssl/acme/example.com.key';
		keyPathOpt.validate = function(section_id, value) {
			if (this.section.formvalue(section_id, 'tls') !== '1')
				return true;
			var presetVal = String(this.section.formvalue(section_id, '_cert_preset') || '');
			if (presetVal && presetVal.indexOf('|') !== -1)
				return true;
			return validateSafePath(value, '私钥');
		};

		certPreset.onchange = function(ev, section_id, value) {
			var sec = this.section;
			var certEl = sec.getUIElement(section_id, 'cert_path');
			var keyEl = sec.getUIElement(section_id, 'key_path');
			if (value && value.indexOf('|') !== -1) {
				var sep = value.indexOf('|');
				var cp = value.slice(0, sep);
				var kp = value.slice(sep + 1);
				if (certEl) {
					certEl.setValue(cp);
					if (typeof certEl.triggerValidation === 'function')
						certEl.triggerValidation();
				}
				if (keyEl) {
					keyEl.setValue(kp);
					if (typeof keyEl.triggerValidation === 'function')
						keyEl.triggerValidation();
				}
			} else {
				var curCp = certEl && typeof certEl.getValue === 'function' ? String(certEl.getValue() || '').trim() : '';
				var curKp = keyEl && typeof keyEl.getValue === 'function' ? String(keyEl.getValue() || '').trim() : '';
				if (findCertByPaths(curCp, curKp)) {
					if (certEl) {
						certEl.setValue('');
						if (typeof certEl.triggerValidation === 'function')
							certEl.triggerValidation();
					}
					if (keyEl) {
						keyEl.setValue('');
						if (typeof keyEl.triggerValidation === 'function')
							keyEl.triggerValidation();
					}
				}
			}
			if (sec.map && typeof sec.map.checkDepends === 'function')
				sec.map.checkDepends();
			refreshCertSummary(section_id, sec, value);
		};

		o = s.taboption('https', form.Flag, 'force_https', '自动跳转 HTTPS',
			'用 HTTP 访问此端口时自动跳转到 HTTPS。');
		o.modalonly = true;
		o.depends('tls', '1');
		o.retain = true;
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('https', form.Flag, 'hsts', '启用 HSTS',
			'通知浏览器后续自动使用 HTTPS 访问。');
		o.modalonly = true;
		o.depends('tls', '1');
		o.retain = true;
		o.default = '0';
		o.rmempty = false;

		// === Access & Protection tab ===
		o = s.taboption('access', form.DynamicList, 'allow_cidrs', '允许访问的 IP / 网段',
			'“仅白名单”模式必填；“公网开放”模式下优先放行。');
		o.modalonly = true;
		o.depends('access_scope', 'allowlist_only');
		o.depends('access_scope', 'public');
		o.retain = true;
		o.rmempty = true;
		o.placeholder = '如 198.51.100.0/24';
		o.validate = function(section_id, value) {
			var cur = String(value || '').trim();
			var all = api.toArray(this.formvalue(section_id))
				.map(function(v) { return String(v || '').trim(); })
				.filter(Boolean);
			var scope = this.section.formvalue(section_id, 'access_scope');
			if (!cur) {
				if (scope === 'allowlist_only' && !all.length)
					return '“仅白名单”模式至少需填写一条允许网段。';
				return true;
			}
			if (!api.isValidCIDROrIP(cur))
				return 'IP/CIDR 格式无效：' + cur;
			return true;
		};

		o = s.taboption('access', form.DynamicList, 'deny_cidrs', '禁止访问的 IP / 网段',
			'可选，填写需要拉黑的 IP 或网段。');
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = '如 203.0.113.0/24';
		o.validate = function(section_id, value) {
			var cur = String(value || '').trim();
			if (!cur)
				return true;
			if (!api.isValidCIDROrIP(cur))
				return 'IP/CIDR 格式无效：' + cur;
			return true;
		};

		function registerInheritedField(field, opt) {
			opt.cfgvalue = function(section_id) {
				var v = uci.get('guardlab', section_id, field);
				if (v != null && v !== '')
					return String(v);
				var scope = uci.get('guardlab', section_id, 'access_scope') || 'lan_only';
				return scopeDefaultUciValue(scope, field);
			};
			opt.onchange = function(ev, section_id) {
				if (isApplyingScopeDefaults)
					return;
				if (!modalEditState[section_id])
					modalEditState[section_id] = { userChanged: {} };
				modalEditState[section_id].userChanged[field] = true;
				if (freshAddedFields[section_id])
					freshAddedFields[section_id][field] = false;
			};
			return opt;
		}

		var sniOpt = s.taboption('access', form.Flag, 'sni_fallback', '拒绝未知域名',
			'拦截直接用 IP 或未配置域名发起的访问。');
		sniOpt.modalonly = true;
		sniOpt.default = '0';
		sniOpt.rmempty = false;
		registerInheritedField('sni_fallback', sniOpt);

		var probeOpt = s.taboption('access', form.Flag, 'probe_block', '拦截恶意路径扫描',
			'自动拦截 /.env、/.git、/wp-login.php 等常见扫描路径。');
		probeOpt.modalonly = true;
		probeOpt.default = '0';
		probeOpt.rmempty = false;
		registerInheritedField('probe_block', probeOpt);

		var limitModeOpt = s.taboption('access', form.ListValue, 'limit_mode', '访问限流',
			'防止单个 IP 高频刷接口或暴力请求。');
		limitModeOpt.modalonly = true;
		limitModeOpt.value('off', '关闭');
		limitModeOpt.value('relaxed', '宽松（日常推荐）');
		limitModeOpt.value('strict', '严格（高频防护）');
		limitModeOpt.value('custom', '自定义');
		limitModeOpt.default = 'off';
		registerInheritedField('limit_mode', limitModeOpt);

		o = s.taboption('access', form.Value, 'limit_rate', '每秒请求数');
		o.modalonly = true;
		o.depends('limit_mode', 'custom');
		o.retain = true;
		o.datatype = 'range(1,1000)';
		o.default = '20';
		o.rmempty = false;

		o = s.taboption('access', form.Value, 'limit_burst', '突发允许数');
		o.modalonly = true;
		o.depends('limit_mode', 'custom');
		o.retain = true;
		o.datatype = 'range(1,5000)';
		o.default = '60';
		o.rmempty = false;

		o = s.taboption('access', form.Value, 'limit_conn', '单 IP 最大并发');
		o.modalonly = true;
		o.depends('limit_mode', 'custom');
		o.retain = true;
		o.datatype = 'range(1,1000)';
		o.default = '30';
		o.rmempty = false;

		var linkageModeOpt = s.taboption('access', form.ListValue, 'linkage_mode', '触发防火墙自动封禁',
			'站点遭攻击时是否联动防火墙封禁来源 IP。');
		linkageModeOpt.modalonly = true;
		linkageModeOpt.value('inherit', '跟随全局设置');
		linkageModeOpt.value('monitor', '仅记录不封禁');
		linkageModeOpt.value('off', '关闭');
		linkageModeOpt.default = 'off';
		registerInheritedField('linkage_mode', linkageModeOpt);

		scopeOpt.onchange = function(ev, section_id, newScope) {
			var sec = this.section;
			var editInfo = modalEditState[section_id];
			isApplyingScopeDefaults = true;
			try {
				INHERITED_SCOPE_FIELDS.forEach(function(field) {
					if (editInfo && editInfo.userChanged && editInfo.userChanged[field])
						return;
					var uciVal = uci.get('guardlab', section_id, field);
					var isFreshAdded = !!(freshAddedFields[section_id] && freshAddedFields[section_id][field]);
					if (uciVal != null && uciVal !== '' && !isFreshAdded)
						return;
					var nextVal = scopeDefaultUciValue(newScope, field);
					var uiEl = sec.getUIElement(section_id, field);
					if (uiEl && typeof uiEl.setValue === 'function') {
						uiEl.setValue(nextVal);
						if (uiEl.node)
							uiEl.node.dispatchEvent(new Event('change', { bubbles: true }));
					}
				});
				if (sec.map && typeof sec.map.checkDepends === 'function')
					sec.map.checkDepends();
			} finally {
				isApplyingScopeDefaults = false;
			}
		};

		// === Advanced tab ===
		o = s.taboption('advanced', form.Value, 'listen_ip', '监听 IP',
			'通常留空；仅需绑定特定网卡地址时填写。');
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = '留空表示监听全部 IPv4';
		o.validate = function(section_id, value) {
			var v = String(value || '').trim();
			return !v || api.isValidIP(v) || '监听 IP 格式无效。';
		};

		o = s.taboption('advanced', form.Flag, 'ipv6', '监听 IPv6');
		o.modalonly = true;
		o.depends('listen_ip', '');
		o.retain = true;
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'max_body_size', '单次上传限制',
			'允许上传的最大文件大小，如 64m、1g，填 0 不限制。');
		o.modalonly = true;
		o.default = '64m';
		o.placeholder = '64m';
		o.validate = function(section_id, value) {
			var v = String(value || '').trim();
			if (!v) return true;
			return MAX_BODY_RE.test(v) || '格式无效，例如 64m、1g 或 0。';
		};

		o = s.taboption('advanced', form.Value, 'read_timeout', '后端等待超时（秒）',
			'后端服务响应慢或下载大文件时可适当调大。');
		o.modalonly = true;
		o.datatype = 'range(10,3600)';
		o.default = '120';

		var upstreamInsecureOpt = s.taboption('advanced', form.Flag, 'upstream_insecure', '忽略后端自签证书',
			'上游地址使用自签 HTTPS 证书时开启。');
		upstreamInsecureOpt.modalonly = true;
		upstreamInsecureOpt.retain = true;
		upstreamInsecureOpt.default = '0';
		upstreamInsecureOpt.rmempty = false;

		function syncUpstreamInsecureVisibility(section_id, sec) {
			var activeSec = sec || getActiveModalSection() || s;
			var insEl = activeSec.getUIElement(section_id, 'upstream_insecure');
			if (!insEl || !insEl.node)
				return;
			var row = findCbiValueRow(insEl.node);
			if (!row)
				return;
			var uVal = activeSec.formvalue(section_id, 'upstream');
			if (uVal == null)
				uVal = uci.get('guardlab', section_id, 'upstream') || '';
			var isHttps = /^https:\/\//i.test(String(uVal).trim());
			row.hidden = !isHttps;
			row.style.display = isHttps ? '' : 'none';
		}

		function bindModalLiveListeners(section_id) {
			var sec = getActiveModalSection();
			if (!sec)
				return;
			var portEl = sec.getUIElement(section_id, 'listen_port');
			if (portEl && portEl.node) {
				portEl.node.addEventListener('input', function() { syncSharedPortWarning(section_id, sec); });
				portEl.node.addEventListener('change', function() { syncSharedPortWarning(section_id, sec); });
			}
			var upEl = sec.getUIElement(section_id, 'upstream');
			if (upEl && upEl.node) {
				upEl.node.addEventListener('input', function() { syncUpstreamInsecureVisibility(section_id, sec); });
				upEl.node.addEventListener('change', function() { syncUpstreamInsecureVisibility(section_id, sec); });
				upEl.node.addEventListener('blur', function() { syncUpstreamInsecureVisibility(section_id, sec); });
			}
			var cpEl = sec.getUIElement(section_id, 'cert_path');
			var kpEl = sec.getUIElement(section_id, 'key_path');
			var syncManualCert = function() {
				refreshCertSummary(section_id, sec);
			};
			if (cpEl && cpEl.node) {
				cpEl.node.addEventListener('input', syncManualCert);
				cpEl.node.addEventListener('change', syncManualCert);
			}
			if (kpEl && kpEl.node) {
				kpEl.node.addEventListener('input', syncManualCert);
				kpEl.node.addEventListener('change', syncManualCert);
			}
			var domEl = sec.getUIElement(section_id, 'domains');
			if (domEl && domEl.node) {
				domEl.node.addEventListener('input', function() { refreshCertSummary(section_id, sec); });
				domEl.node.addEventListener('change', function() { refreshCertSummary(section_id, sec); });
				domEl.node.addEventListener('click', function() {
					setTimeout(function() { refreshCertSummary(section_id, sec); }, 0);
				});
			}
			var modalEl = document.querySelector('.modal .cbi-tabmenu');
			if (modalEl) {
				modalEl.addEventListener('click', function() {
					setTimeout(function() {
						syncUpstreamInsecureVisibility(section_id, sec);
						refreshCertSummary(section_id, sec);
					}, 0);
				});
			}

			syncSharedPortWarning(section_id, sec);
			syncUpstreamInsecureVisibility(section_id, sec);
			refreshCertSummary(section_id, sec);
			setTimeout(function() {
				syncUpstreamInsecureVisibility(section_id, sec);
				refreshCertSummary(section_id, sec);
			}, 0);
		}

		var origRenderModal = s.renderMoreOptionsModal;
		s.renderMoreOptionsModal = function(section_id) {
			activeModalSectionId = section_id;
			modalEditState[section_id] = { userChanged: {} };
			return Promise.resolve(origRenderModal.apply(this, arguments)).then(function(res) {
				bindModalLiveListeners(section_id);
				return res;
			});
		};

		var origMapSave = map.save;
		map.save = function() {
			return Promise.resolve(origMapSave.apply(this, arguments)).then(function(res) {
				Object.keys(freshAddedFields).forEach(function(sid) {
					delete freshAddedFields[sid];
				});
				renderBanner();
				return res;
			});
		};

		renderBanner();

		function syncOpenModalCertSelect() {
			if (!activeModalSectionId)
				return;
			var sec = getActiveModalSection();
			if (!sec)
				return;
			var presetEl = sec.getUIElement(activeModalSectionId, '_cert_preset');
			if (!presetEl || !presetEl.node || !document.body.contains(presetEl.node))
				return;
			var selectNode = presetEl.node.tagName === 'SELECT'
				? presetEl.node
				: presetEl.node.querySelector('select');
			if (!selectNode)
				return;

			var currentVal = typeof presetEl.getValue === 'function' ? presetEl.getValue() : selectNode.value;
			if (!currentVal) {
				var sel = getCurrentCertSelection(activeModalSectionId, sec);
				var matched = findCertByPaths(sel.certPath, sel.keyPath);
				if (matched)
					currentVal = makeCertKey(matched.cert_path, matched.key_path);
			}

			var optsNodes = [ E('option', { value: '' }, '-- 自定义路径 --') ];
			var foundCurrent = currentVal === '';
			certs.forEach(function(c) {
				var k = makeCertKey(c.cert_path, c.key_path);
				if (!k)
					return;
				if (k === currentVal)
					foundCurrent = true;
				optsNodes.push(E('option', { value: k }, api.certLabel(c)));
			});
			if (currentVal && !foundCurrent)
				optsNodes.push(E('option', { value: currentVal }, currentVal.split('|')[0] + ' (当前草稿)'));

			dom.content(selectNode, optsNodes);
			selectNode.value = currentVal || '';
			if (sec.map && typeof sec.map.checkDepends === 'function')
				sec.map.checkDepends();
			refreshCertSummary(activeModalSectionId, sec);
		}

		function updateCerts(certsList) {
			certs = normalizeCerts(certsList);
			populateCertPresetValues();
			syncOpenModalCertSelect();
		}

		function updateState(sitesResp, certsResp, entryResp) {
			if (sitesResp != null && typeof sitesResp === 'object')
				sitesState = sitesResp;
			if (certsResp != null)
				updateCerts(certsResp);
			if (entryResp != null && typeof entryResp === 'object')
				luciEntry = entryResp;

			renderBanner();
			Object.keys(statusNodes).forEach(function(sid) {
				var node = statusNodes[sid];
				if (node && document.body.contains(node))
					renderStatusCell(node, sid);
			});
		}

		return {
			map: map,
			bannerBox: bannerBox,
			updateState: updateState,
			updateCerts: updateCerts
		};
	}
});

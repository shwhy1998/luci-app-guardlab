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

function copyTextFallback(text) {
	var ta = document.createElement('textarea');
	ta.value = text;
	ta.setAttribute('readonly', '');
	ta.style.position = 'fixed';
	ta.style.top = '-9999px';
	ta.style.left = '-9999px';
	ta.style.opacity = '0';
	document.body.appendChild(ta);
	ta.focus();
	ta.select();
	if (typeof ta.setSelectionRange === 'function')
		ta.setSelectionRange(0, text.length);
	var ok = false;
	try {
		ok = document.execCommand('copy');
	} catch (e) {
		ok = false;
	}
	document.body.removeChild(ta);
	return ok;
}

function copyToClipboard(text) {
	if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
		return navigator.clipboard.writeText(text).then(function() {
			return true;
		}, function() {
			return copyTextFallback(text);
		});
	}
	return Promise.resolve(copyTextFallback(text));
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

		function findSharedListenerGroups() {
			var byPort = {};
			uci.sections('guardlab', 'site', function(sec) {
				if (!sec || sec.enabled !== '1')
					return;
				var p = api.parsePort(sec.listen_port);
				if (isNaN(p))
					return;
				var key = String(p);
				if (!byPort[key])
					byPort[key] = [];
				byPort[key].push(sec);
			});

			var shared = [];
			Object.keys(byPort).sort(function(a, b) {
				return Number(a) - Number(b);
			}).forEach(function(portStr) {
				var list = byPort[portStr];
				if (list.length < 2)
					return;
				var names = list.map(function(sec) {
					var n = String(sec.name || '').trim();
					var doms = api.toArray(sec.domains).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
					return n || doms[0] || sec['.name'];
				});
				var anyFallback = list.some(function(sec) {
					if (sec.sni_fallback != null && sec.sni_fallback !== '')
						return sec.sni_fallback === '1';
					return scopeDefaultUciValue(sec.access_scope || 'lan_only', 'sni_fallback') === '1';
				});
				shared.push({
					port: Number(portStr),
					names: names,
					sniFallbackActive: anyFallback
				});
			});
			return shared;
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

			var sharedPorts = findSharedListenerGroups();
			if (sharedPorts.length) {
				var lines = sharedPorts.map(function(g) {
					var policy = g.sniFallbackActive ? '已开启（任一站点开启即对该共享端口生效）' : '未开启';
					return E('li', { style: api.WRAP_STYLE }, [
						E('span', { style: api.MONO_STYLE }, '端口 ' + g.port),
						document.createTextNode('（共享站点：' + g.names.join('、') + '）— 未知域名默认拒绝：' + policy)
					]);
				});
				alerts.push(E('div', { 'class': 'alert-message notice', style: 'margin-bottom:10px;' }, [
					E('p', { style: 'margin-bottom:4px;' }, E('strong', {}, '共享监听端口回退策略摘要')),
					E('ul', { style: 'margin:0 0 0 18px;' }, lines)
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
			'配置 Nginx HTTP/HTTPS 反向代理站点；端口不得与 LuCI 管理入口冲突。修改后点击底部“保存并应用”生效。');
		s.anonymous = false;
		s.addremove = true;
		s.sortable = true;
		s.nodescriptions = true;
		s.addbtntitle = '新增站点';
		s.modaltitle = function(section_id) {
			var name = uci.get('guardlab', section_id, 'name');
			var doms = api.toArray(uci.get('guardlab', section_id, 'domains')).filter(Boolean);
			var label = name || doms[0] || section_id;
			return label ? ('编辑站点：' + label) : '编辑反代站点';
		};

		s.renderSectionAdd = function(extra_class) {
			var btn = E('button', {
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
			Object.keys(initVals).forEach(function(k) {
				uci.set('guardlab', id, k, initVals[k]);
			});
			freshAddedFields[id] = {
				sni_fallback: true,
				probe_block: true,
				limit_mode: true,
				linkage_mode: true
			};
			this.addedSection = id;
			return this.renderMoreOptionsModal(id);
		};

		function openWildcardCopyModal(scheme, port, firstDomain) {
			var suffix = firstDomain.slice(2);
			var defaultHost = 'app.' + suffix;
			var errNode = E('div', { 'class': 'alert-message danger', style: 'display:none;margin-top:8px;' });
			var inputEl = E('input', {
				type: 'text',
				'class': 'cbi-input-text',
				style: 'width:100%;margin-top:6px;',
				value: defaultHost,
				placeholder: defaultHost
			});

			ui.showModal('填写具体访问主机名', [
				E('p', {}, '首域名为泛域名（' + firstDomain + '），请填写具体主机名后再复制访问地址：'),
				inputEl,
				errNode,
				E('div', { 'class': 'right', style: 'margin-top:12px;' }, [
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-neutral',
						click: ui.hideModal
					}, '取消'),
					' ',
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-action important',
						click: function() {
							var host = String(inputEl.value || '').trim();
							if (!host || host.indexOf('*') !== -1 || host.length > 253 || !DOMAIN_RE.test(host)) {
								errNode.style.display = '';
								dom.content(errNode, '请输入有效的具体主机名（不含通配符 *），例如 ' + defaultHost + '。');
								return;
							}
							var url = scheme + '://' + host + ':' + port;
							ui.hideModal();
							copyToClipboard(url).then(function(ok) {
								ui.addNotification(null, E('p', {}, ok
									? ('已复制访问地址：' + url)
									: ('剪贴板不可用，请手动复制：' + url)), ok ? 'info' : 'warning');
							});
						}
					}, '复制地址')
				])
			]);
		}

		s.renderRowActions = function(section_id) {
			var td = form.GridSection.prototype.renderRowActions.call(this, section_id);
			var container = (td && td.firstElementChild) ? td.firstElementChild : td;
			var self = this;

			var cloneBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-neutral',
				title: '复制站点为停用副本',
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
					self.addedSection = null;
					return map.render().then(function() {
						renderBanner();
						ui.addNotification(null, E('p', {},
							'已复制站点（默认停用）。启用前请检查并解决端口或域名冲突。'), 'info');
						return self.renderMoreOptionsModal(newId);
					});
				})
			}, '复制站点');

			var copyUrlBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-neutral',
				title: '复制站点访问地址',
				click: function() {
					var tlsOn = uci.get('guardlab', section_id, 'tls') !== '0';
					var scheme = tlsOn ? 'https' : 'http';
					var port = api.parsePort(uci.get('guardlab', section_id, 'listen_port'));
					var domains = api.toArray(uci.get('guardlab', section_id, 'domains'))
						.map(function(d) { return String(d || '').trim(); })
						.filter(Boolean);
					if (isNaN(port) || !domains.length) {
						ui.addNotification(null, E('p', {}, '请先配置有效监听端口和至少一个域名后再复制访问地址。'), 'warning');
						return;
					}
					var firstDomain = domains[0];
					if (firstDomain.indexOf('*.') === 0) {
						openWildcardCopyModal(scheme, port, firstDomain);
						return;
					}
					var url = scheme + '://' + firstDomain + ':' + port;
					copyToClipboard(url).then(function(ok) {
						ui.addNotification(null, E('p', {}, ok
							? ('已复制访问地址：' + url)
							: ('剪贴板不可用，请手动复制：' + url)), ok ? 'info' : 'warning');
					});
				}
			}, '复制访问地址');

			if (container) {
				container.appendChild(cloneBtn);
				container.appendChild(copyUrlBtn);
			}
			return td;
		};

		s.tab('basic', '基础设置');
		s.tab('https', 'HTTPS');
		s.tab('access', '访问与防护');
		s.tab('advanced', '高级设置');

		var o;

		// === Grid columns & Basic tab ===
		o = s.taboption('basic', form.Flag, 'enabled', '启用');
		o.default = '0';
		o.rmempty = false;
		o.editable = true;

		var colSite = s.option(form.DummyValue, '_col_site', '名称与域名');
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
		o.placeholder = '可选；留空时列表优先显示首域名';

		var domainsOpt = s.taboption('basic', form.DynamicList, 'domains', '域名列表');
		domainsOpt.modalonly = true;
		domainsOpt.rmempty = false;
		domainsOpt.placeholder = 'app.example.test 或 *.example.test';
		domainsOpt.validate = function(section_id, value) {
			var list = api.toArray(value).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
			if (!list.length)
				return '至少需填写一个域名。';
			var seen = {};
			for (var i = 0; i < list.length; i++) {
				var d = list[i];
				if (d.length > 253 || !DOMAIN_RE.test(d))
					return '域名格式无效：' + d;
				var low = d.toLowerCase();
				if (seen[low])
					return '站点内存在重复域名：' + d;
				seen[low] = true;
			}
			return true;
		};

		var colProtoPort = s.option(form.DummyValue, '_col_proto_port', '协议与端口');
		colProtoPort.write = function() {};
		colProtoPort.remove = function() {};
		colProtoPort.textvalue = function(section_id) {
			var tlsOn = uci.get('guardlab', section_id, 'tls') !== '0';
			var port = String(uci.get('guardlab', section_id, 'listen_port') || '').trim();
			return E('span', { style: api.MONO_STYLE }, (tlsOn ? 'HTTPS' : 'HTTP') + ':' + (port || '未设'));
		};

		var portWarnNodes = {};
		function syncSharedPortWarning(section_id) {
			var warnEl = portWarnNodes[section_id];
			if (!warnEl || !document.body.contains(warnEl))
				return;
			var p = api.parsePort(listenPortOpt.formvalue(section_id));
			if (isNaN(p)) {
				warnEl.style.display = 'none';
				dom.content(warnEl, []);
				return;
			}
			var currentTls = tlsOpt.formvalue(section_id) === '1';
			var others = [];
			var tlsMismatch = false;
			uci.sections('guardlab', 'site', function(sec) {
				if (!sec || sec['.name'] === section_id)
					return;
				if (api.parsePort(sec.listen_port) !== p)
					return;
				others.push(getSiteDisplayLabel(sec));
				if (sec.enabled === '1' && (sec.tls !== '0') !== currentTls)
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
			'必填，范围 1–65535；不可与 LuCI HTTP/HTTPS 端口冲突（无论绑定 IP）。');
		listenPortOpt.modalonly = true;
		listenPortOpt.datatype = 'range(1,65535)';
		listenPortOpt.placeholder = '必填，如 8443';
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
				return '监听端口与 LuCI HTTP 端口 (' + luciEntry.http_port + ') 冲突。';
			if (luciEntry.https_enabled && p === Number(luciEntry.https_port))
				return '监听端口与 LuCI HTTPS 端口 (' + luciEntry.https_port + ') 冲突。';
			return true;
		};

		var tlsOpt = s.taboption('basic', form.Flag, 'tls', '启用 HTTPS');
		tlsOpt.modalonly = true;
		tlsOpt.default = '1';
		tlsOpt.rmempty = false;
		tlsOpt.onchange = function(ev, section_id) {
			syncSharedPortWarning(section_id);
		};

		var upstreamOpt = s.taboption('basic', form.Value, 'upstream', '上游完整地址',
			'例如 http://127.0.0.1:8123 或 https://198.51.100.10:8443');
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
			'控制 Nginx 层来源访问策略；公网端口放行仍归 fw4 管理。');
		scopeOpt.value('lan_only', '仅局域网');
		scopeOpt.value('allowlist_only', '仅白名单');
		scopeOpt.value('public', '公网开放');
		scopeOpt.default = 'lan_only';
		scopeOpt.rmempty = false;
		scopeOpt.textvalue = function(section_id) {
			var v = uci.get('guardlab', section_id, 'access_scope') || 'lan_only';
			return SCOPE_LABELS[v] || v;
		};

		var colStatus = s.option(form.DummyValue, '_col_status', '生效状态');
		colStatus.write = function() {};
		colStatus.remove = function() {};
		colStatus.textvalue = function(section_id) {
			var wrap = E('div', {});
			renderStatusCell(wrap, section_id);
			statusNodes[section_id] = wrap;
			return wrap;
		};

		// === HTTPS tab ===
		var certPreset = s.taboption('https', form.ListValue, '_cert_preset', 'ACME 证书',
			'按证书与私钥路径匹配选择；仅读取公开证书元数据，不返回私钥内容。');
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
			var showDetails = this.section.formvalue(section_id, '_show_cert_details') === '1';
			if (showDetails)
				return true;
			if (value && value.indexOf('|') !== -1)
				return true;
			var cp = String(this.section.formvalue(section_id, 'cert_path') || uci.get('guardlab', section_id, 'cert_path') || '').trim();
			var kp = String(this.section.formvalue(section_id, 'key_path') || uci.get('guardlab', section_id, 'key_path') || '').trim();
			if (validateSafePath(cp, '证书') === true && validateSafePath(kp, '私钥') === true)
				return true;
			return '请选择 ACME 证书，或勾选下方“展开证书路径与 SAN 详情”填写自定义路径。';
		};
		certPreset.write = function(section_id, value) {
			if (this.section.formvalue(section_id, 'tls') !== '1')
				return;
			if (this.section.formvalue(section_id, '_show_cert_details') === '1')
				return;
			if (value && value.indexOf('|') !== -1) {
				var sep = value.indexOf('|');
				uci.set('guardlab', section_id, 'cert_path', value.slice(0, sep));
				uci.set('guardlab', section_id, 'key_path', value.slice(sep + 1));
				return;
			}
			var cp = String(this.section.formvalue(section_id, 'cert_path') || '').trim();
			var kp = String(this.section.formvalue(section_id, 'key_path') || '').trim();
			if (cp && kp) {
				uci.set('guardlab', section_id, 'cert_path', cp);
				uci.set('guardlab', section_id, 'key_path', kp);
			}
		};
		certPreset.remove = function() {};

		var certSummaryNodes = {};
		var certSanNodes = {};

		function getCurrentSiteDomains(section_id) {
			var raw = domainsOpt.formvalue(section_id);
			var list = api.toArray(raw).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
			if (!list.length && raw == null) {
				list = api.toArray(uci.get('guardlab', section_id, 'domains'))
					.map(function(v) { return String(v || '').trim(); })
					.filter(Boolean);
			}
			return list;
		}

		function getCurrentCertPaths(section_id) {
			var showDetails = showCertDetailsOpt.formvalue(section_id) === '1';
			if (showDetails) {
				return {
					certPath: String(certPathOpt.formvalue(section_id) || '').trim(),
					keyPath: String(keyPathOpt.formvalue(section_id) || '').trim()
				};
			}
			var presetVal = String(certPreset.formvalue(section_id) || '');
			if (presetVal && presetVal.indexOf('|') !== -1) {
				var sep = presetVal.indexOf('|');
				return {
					certPath: presetVal.slice(0, sep),
					keyPath: presetVal.slice(sep + 1)
				};
			}
			return {
				certPath: String(uci.get('guardlab', section_id, 'cert_path') || '').trim(),
				keyPath: String(uci.get('guardlab', section_id, 'key_path') || '').trim()
			};
		}

		function renderCertSummaryContent(node, section_id) {
			var paths = getCurrentCertPaths(section_id);
			var matched = findCertByPaths(paths.certPath, paths.keyPath);
			if (!paths.certPath && !paths.keyPath) {
				dom.content(node, E('span', {}, '尚未选择证书。'));
				return;
			}
			if (!matched) {
				dom.content(node, E('span', { style: api.WRAP_STYLE },
					'自定义证书路径：' + paths.certPath + '（未匹配到 ACME 目录扫描元数据）'));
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

			if (status === 'expired' || status === 'not_yet_valid' || status === 'key_mismatch' || status === 'unreadable') {
				children.push(E('div', { 'class': 'alert-message danger', style: 'margin-top:6px;' },
					'当前证书状态为“' + statusText + '”，无法通过服务端 TLS 校验。'));
			}

			var uncovered = getUncoveredDomains(matched, getCurrentSiteDomains(section_id));
			if (uncovered.length) {
				children.push(E('div', { 'class': 'alert-message warning', style: 'margin-top:6px;' + api.WRAP_STYLE },
					'域名覆盖警告：所选证书未覆盖以下站点域名：' + uncovered.join('、')));
			}

			dom.content(node, children);
		}

		function renderCertSanContent(node, section_id) {
			var paths = getCurrentCertPaths(section_id);
			var matched = findCertByPaths(paths.certPath, paths.keyPath);
			if (!matched) {
				dom.content(node, E('span', {}, '暂无 SAN 元数据（自定义路径或未扫描到匹配证书）。'));
				return;
			}
			var sans = Array.isArray(matched.dns_names) ? matched.dns_names : [];
			var rows = [];
			if (matched.common_name)
				rows.push(E('div', { style: api.WRAP_STYLE }, 'CN: ' + matched.common_name));
			rows.push(E('div', { style: api.WRAP_STYLE },
				'SAN: ' + (sans.length ? sans.join(', ') : '无')));
			if (matched.not_before || matched.not_after)
				rows.push(E('div', { style: api.MONO_STYLE },
					'有效期: ' + (matched.not_before ? api.fmtTime(matched.not_before) : '—') +
					' 至 ' + (matched.not_after ? api.fmtTime(matched.not_after) : '—')));
			dom.content(node, rows);
		}

		function refreshCertSummaryAndSan(section_id) {
			if (certSummaryNodes[section_id] && document.body.contains(certSummaryNodes[section_id]))
				renderCertSummaryContent(certSummaryNodes[section_id], section_id);
			if (certSanNodes[section_id] && document.body.contains(certSanNodes[section_id]))
				renderCertSanContent(certSanNodes[section_id], section_id);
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
			renderCertSummaryContent(box, section_id);
			return box;
		};

		var showCertDetailsOpt = s.taboption('https', form.Flag, '_show_cert_details', '展开证书路径与 SAN 详情');
		showCertDetailsOpt.modalonly = true;
		showCertDetailsOpt.depends('tls', '1');
		showCertDetailsOpt.retain = true;
		showCertDetailsOpt.cfgvalue = function() { return '0'; };
		showCertDetailsOpt.write = function() {};
		showCertDetailsOpt.remove = function() {};
		showCertDetailsOpt.onchange = function(ev, section_id) {
			refreshCertSummaryAndSan(section_id);
		};

		var certPathOpt = s.taboption('https', form.Value, 'cert_path', '证书路径',
			'例如 /etc/ssl/acme/example.test.fullchain.crt');
		certPathOpt.modalonly = true;
		certPathOpt.depends({ tls: '1', _show_cert_details: '1' });
		certPathOpt.retain = true;
		certPathOpt.rmempty = false;
		certPathOpt.placeholder = '/etc/ssl/acme/example.test.fullchain.crt';
		certPathOpt.validate = function(section_id, value) {
			if (this.section.formvalue(section_id, 'tls') !== '1')
				return true;
			return validateSafePath(value, '证书');
		};

		var keyPathOpt = s.taboption('https', form.Value, 'key_path', '私钥路径',
			'例如 /etc/ssl/acme/example.test.key');
		keyPathOpt.modalonly = true;
		keyPathOpt.depends({ tls: '1', _show_cert_details: '1' });
		keyPathOpt.retain = true;
		keyPathOpt.rmempty = false;
		keyPathOpt.placeholder = '/etc/ssl/acme/example.test.key';
		keyPathOpt.validate = function(section_id, value) {
			if (this.section.formvalue(section_id, 'tls') !== '1')
				return true;
			return validateSafePath(value, '私钥');
		};

		var certSanOpt = s.taboption('https', form.DummyValue, '_cert_san_list', '证书 SAN 列表');
		certSanOpt.modalonly = true;
		certSanOpt.depends({ tls: '1', _show_cert_details: '1' });
		certSanOpt.retain = true;
		certSanOpt.write = function() {};
		certSanOpt.remove = function() {};
		certSanOpt.renderWidget = function(section_id) {
			var box = E('div', {});
			certSanNodes[section_id] = box;
			renderCertSanContent(box, section_id);
			return box;
		};

		certPreset.onchange = function(ev, section_id, value) {
			if (value && value.indexOf('|') !== -1) {
				var sep = value.indexOf('|');
				var cp = value.slice(0, sep);
				var kp = value.slice(sep + 1);
				var certEl = s.getUIElement(section_id, 'cert_path');
				var keyEl = s.getUIElement(section_id, 'key_path');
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
			}
			refreshCertSummaryAndSan(section_id);
		};

		o = s.taboption('https', form.Flag, 'hsts', '启用 HSTS',
			'发送 Strict-Transport-Security 响应头（max-age=31536000）。');
		o.modalonly = true;
		o.depends('tls', '1');
		o.retain = true;
		o.default = '0';
		o.rmempty = false;

		// === Access & Protection tab ===
		o = s.taboption('access', form.DynamicList, 'allow_cidrs', '允许网段（CIDR/IP）',
			'仅白名单模式下至少填写一条；公网开放模式下仅作优先放行条目，不会限制为白名单模式（其余来源仍默认放行）。');
		o.modalonly = true;
		o.depends('access_scope', 'allowlist_only');
		o.depends('access_scope', 'public');
		o.retain = true;
		o.rmempty = false;
		o.placeholder = '198.51.100.0/24';
		o.validate = function(section_id, value) {
			var list = api.toArray(value).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
			var scope = this.section.formvalue(section_id, 'access_scope');
			if (scope === 'allowlist_only' && !list.length)
				return '“仅白名单”模式至少需填写一条允许网段。';
			for (var i = 0; i < list.length; i++) {
				if (!api.isValidCIDROrIP(list[i]))
					return 'IP/CIDR 格式无效：' + list[i];
			}
			return true;
		};

		o = s.taboption('access', form.DynamicList, 'deny_cidrs', '拒绝网段（CIDR/IP）',
			'在所有访问范围下均生效。规则优先级：仅局域网与仅白名单下先匹配拒绝网段再匹配允许/局域网规则；公网开放下先匹配允许网段放行，再匹配拒绝网段拒绝，未命中规则默认放行。');
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = '203.0.113.0/24';
		o.validate = function(section_id, value) {
			var list = api.toArray(value).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
			for (var i = 0; i < list.length; i++) {
				if (!api.isValidCIDROrIP(list[i]))
					return 'IP/CIDR 格式无效：' + list[i];
			}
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

		var sniOpt = s.taboption('access', form.Flag, 'sni_fallback', '未知域名默认拒绝',
			'HTTPS 下拒绝未知 SNI 握手；HTTP 下直接返回 444。共享监听端口时，只要任一已启用站点开启此项，即对该端口整体生效。');
		sniOpt.modalonly = true;
		sniOpt.default = '0';
		sniOpt.rmempty = false;
		registerInheritedField('sni_fallback', sniOpt);

		o = s.taboption('access', form.Flag, 'security_headers', '添加安全响应头',
			'发送 X-Content-Type-Options 与 Referrer-Policy。');
		o.modalonly = true;
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('access', form.ListValue, 'x_frame_options', 'X-Frame-Options');
		o.modalonly = true;
		o.depends('security_headers', '1');
		o.retain = true;
		o.value('SAMEORIGIN', 'SAMEORIGIN');
		o.value('DENY', 'DENY');
		o.value('off', '关闭');
		o.default = 'SAMEORIGIN';

		var probeOpt = s.taboption('access', form.Flag, 'probe_block', '敏感路径探测拦截',
			'命中 /.env、/.git、/wp-login.php 等路径直接返回 444。');
		probeOpt.modalonly = true;
		probeOpt.default = '0';
		probeOpt.rmempty = false;
		registerInheritedField('probe_block', probeOpt);

		var limitModeOpt = s.taboption('access', form.ListValue, 'limit_mode', '限流模式');
		limitModeOpt.modalonly = true;
		limitModeOpt.value('off', '关闭');
		limitModeOpt.value('relaxed', '宽松（20 r/s, burst 60, conn 30）');
		limitModeOpt.value('strict', '严格（5 r/s, burst 15, conn 10）');
		limitModeOpt.value('custom', '自定义');
		limitModeOpt.default = 'off';
		registerInheritedField('limit_mode', limitModeOpt);

		o = s.taboption('access', form.Value, 'limit_rate', '自定义速率（r/s）');
		o.modalonly = true;
		o.depends('limit_mode', 'custom');
		o.retain = true;
		o.datatype = 'range(1,1000)';
		o.default = '20';
		o.rmempty = false;

		o = s.taboption('access', form.Value, 'limit_burst', '自定义突发（burst）');
		o.modalonly = true;
		o.depends('limit_mode', 'custom');
		o.retain = true;
		o.datatype = 'range(1,5000)';
		o.default = '60';
		o.rmempty = false;

		o = s.taboption('access', form.Value, 'limit_conn', '自定义并发连接（conn）');
		o.modalonly = true;
		o.depends('limit_mode', 'custom');
		o.retain = true;
		o.datatype = 'range(1,1000)';
		o.default = '30';
		o.rmempty = false;

		var linkageModeOpt = s.taboption('access', form.ListValue, 'linkage_mode', '联动覆盖',
			'仅可保持或降级全局联动策略，无法将全局模式升级为主动封禁。');
		linkageModeOpt.modalonly = true;
		linkageModeOpt.value('inherit', '继承全局');
		linkageModeOpt.value('monitor', '仅观察');
		linkageModeOpt.value('off', '关闭');
		linkageModeOpt.default = 'off';
		registerInheritedField('linkage_mode', linkageModeOpt);

		scopeOpt.onchange = function(ev, section_id, newScope) {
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
					var uiEl = s.getUIElement(section_id, field);
					if (uiEl && typeof uiEl.setValue === 'function') {
						uiEl.setValue(nextVal);
						if (uiEl.node)
							uiEl.node.dispatchEvent(new Event('change', { bubbles: true }));
					}
				});
				if (typeof s.checkDepends === 'function')
					s.checkDepends();
			} finally {
				isApplyingScopeDefaults = false;
			}
		};

		// === Advanced tab ===
		o = s.taboption('advanced', form.Value, 'listen_ip', '监听 IP',
			'留空监听全部 IPv4 地址。');
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = '留空监听全部 IPv4 地址';
		o.validate = function(section_id, value) {
			var v = String(value || '').trim();
			return !v || api.isValidIP(v) || '监听 IP 格式无效。';
		};

		o = s.taboption('advanced', form.Flag, 'ipv6', '监听 IPv6',
			'未指定监听 IP 时同时监听 [::]:端口。');
		o.modalonly = true;
		o.depends('listen_ip', '');
		o.retain = true;
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'max_body_size', '最大请求体',
			'例如 64m、128m、1g（0 表示不限制）。');
		o.modalonly = true;
		o.default = '64m';
		o.placeholder = '64m';
		o.validate = function(section_id, value) {
			var v = String(value || '').trim();
			if (!v) return true;
			return MAX_BODY_RE.test(v) || '格式无效，例如 64m、1g 或 0。';
		};

		o = s.taboption('advanced', form.Value, 'read_timeout', '读取超时（秒）',
			'范围 10–3600 秒。');
		o.modalonly = true;
		o.datatype = 'range(10,3600)';
		o.default = '120';

		var upstreamInsecureOpt = s.taboption('advanced', form.Flag, 'upstream_insecure', '忽略上游 TLS 证书校验',
			'仅上游使用 https:// 且采用自签证书时开启。');
		upstreamInsecureOpt.modalonly = true;
		upstreamInsecureOpt.retain = true;
		upstreamInsecureOpt.default = '0';
		upstreamInsecureOpt.rmempty = false;

		function syncUpstreamInsecureVisibility(section_id) {
			var insEl = s.getUIElement(section_id, 'upstream_insecure');
			if (!insEl || !insEl.node || !document.body.contains(insEl.node))
				return;
			var row = findCbiValueRow(insEl.node);
			if (!row)
				return;
			var uVal = upstreamOpt.formvalue(section_id);
			if (uVal == null)
				uVal = uci.get('guardlab', section_id, 'upstream') || '';
			var isHttps = /^https:\/\//i.test(String(uVal).trim());
			row.style.display = isHttps ? '' : 'none';
		}

		o = s.taboption('advanced', form.DummyValue, '_direct_headers_note', '代理头策略');
		o.modalonly = true;
		o.write = function() {};
		o.remove = function() {};
		o.cfgvalue = function() {
			return 'DDNS 直连模式：X-Real-IP / X-Forwarded-For / Host / X-Forwarded-Host / X-Forwarded-Proto / X-Forwarded-Port 由后端统一设置，无单独开关。';
		};

		function bindModalLiveListeners(section_id) {
			var portEl = s.getUIElement(section_id, 'listen_port');
			if (portEl && portEl.node) {
				portEl.node.addEventListener('input', function() { syncSharedPortWarning(section_id); });
				portEl.node.addEventListener('change', function() { syncSharedPortWarning(section_id); });
			}
			var upEl = s.getUIElement(section_id, 'upstream');
			if (upEl && upEl.node) {
				upEl.node.addEventListener('input', function() { syncUpstreamInsecureVisibility(section_id); });
				upEl.node.addEventListener('change', function() { syncUpstreamInsecureVisibility(section_id); });
			}
			var cpEl = s.getUIElement(section_id, 'cert_path');
			var kpEl = s.getUIElement(section_id, 'key_path');
			var syncManualCert = function() {
				var cp = String(certPathOpt.formvalue(section_id) || '').trim();
				var kp = String(keyPathOpt.formvalue(section_id) || '').trim();
				var matched = findCertByPaths(cp, kp);
				var presetEl = s.getUIElement(section_id, '_cert_preset');
				if (presetEl && typeof presetEl.setValue === 'function')
					presetEl.setValue(matched ? makeCertKey(matched.cert_path, matched.key_path) : '');
				refreshCertSummaryAndSan(section_id);
			};
			if (cpEl && cpEl.node) {
				cpEl.node.addEventListener('input', syncManualCert);
				cpEl.node.addEventListener('change', syncManualCert);
			}
			if (kpEl && kpEl.node) {
				kpEl.node.addEventListener('input', syncManualCert);
				kpEl.node.addEventListener('change', syncManualCert);
			}
			var domEl = s.getUIElement(section_id, 'domains');
			if (domEl && domEl.node) {
				domEl.node.addEventListener('input', function() { refreshCertSummaryAndSan(section_id); });
				domEl.node.addEventListener('change', function() { refreshCertSummaryAndSan(section_id); });
				domEl.node.addEventListener('click', function() {
					setTimeout(function() { refreshCertSummaryAndSan(section_id); }, 0);
				});
			}

			syncSharedPortWarning(section_id);
			syncUpstreamInsecureVisibility(section_id);
			refreshCertSummaryAndSan(section_id);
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
			var presetEl = s.getUIElement(activeModalSectionId, '_cert_preset');
			if (!presetEl || !presetEl.node || !document.body.contains(presetEl.node))
				return;
			var selectNode = presetEl.node.tagName === 'SELECT'
				? presetEl.node
				: presetEl.node.querySelector('select');
			if (!selectNode)
				return;

			var currentVal = typeof presetEl.getValue === 'function' ? presetEl.getValue() : selectNode.value;
			if (!currentVal) {
				var paths = getCurrentCertPaths(activeModalSectionId);
				var matched = findCertByPaths(paths.certPath, paths.keyPath);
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
			refreshCertSummaryAndSan(activeModalSectionId);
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

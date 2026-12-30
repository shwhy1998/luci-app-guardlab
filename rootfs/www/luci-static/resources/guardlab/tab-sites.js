'use strict';
'require baseclass';
'require form';
'require uci';
'require dom';

var DOMAIN_RE = /^(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
var UPSTREAM_RE = /^https?:\/\/(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._\/-]*)?$/;
var MAX_BODY_RE = /^(?:0|[1-9][0-9]{0,9}[kKmMgG]?)$/;
var SAFE_PATH_RE = /^\/[A-Za-z0-9._\/@+-]+$/;

var SCOPE_LABELS = {
	public: '公网开放',
	lan_only: '仅限局域网',
	allowlist_only: '仅白名单'
};

var LIMIT_LABELS = {
	off: '关闭',
	relaxed: '宽松',
	strict: '严格',
	custom: '自定义'
};

function isValidIP(val) {
	if (!val) return true;
	if (val.indexOf('%') !== -1 || /\s/.test(val)) return false;
	if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(val)) {
		return val.split('.').every(function(part) {
			var n = Number(part);
			return n >= 0 && n <= 255 && String(n) === part;
		});
	}
	return val.indexOf(':') !== -1 && /^[0-9a-fA-F:]+$/.test(val);
}

function isValidCIDROrIP(raw) {
	var s = String(raw || '').trim();
	if (!s || /\s/.test(s) || /[;{}'"\\]/.test(s)) return false;
	var parts = s.split('/');
	if (parts.length > 2) return false;
	if (!isValidIP(parts[0])) return false;
	if (parts.length === 2) {
		if (!/^\d+$/.test(parts[1])) return false;
		var prefix = Number(parts[1]);
		var maxBits = parts[0].indexOf(':') !== -1 ? 128 : 32;
		if (prefix < 0 || prefix > maxBits) return false;
	}
	return true;
}

function toArray(val) {
	if (Array.isArray(val)) return val;
	if (val == null || val === '') return [];
	return [ val ];
}

function formatCertLabel(cert) {
	var extra = [];
	if (typeof cert.days_left === 'number')
		extra.push('剩余 ' + cert.days_left + ' 天');
	if (cert.expired)
		extra.push('已过期');
	if (!cert.key_match)
		extra.push('密钥不匹配');
	return extra.length ? (cert.name + ' (' + extra.join(', ') + ')') : cert.name;
}

return baseclass.extend({
	createPanel: function(opts) {
		var certs = Array.isArray(opts.initialCerts) ? opts.initialCerts : [];
		var luciEntry = opts.initialLuciEntry || {};
		var onRetryApply = opts.onRetryApply || null;

		var errorBox = E('div', { 'class': 'alert-message danger', style: 'display:none;' });

		function updateErrorBanner(errObj) {
			if (!errObj || !errObj.message) {
				errorBox.style.display = 'none';
				dom.content(errorBox, []);
				return;
			}
			var meta = [];
			if (errObj.stage) meta.push('阶段: ' + errObj.stage);
			if (errObj.time) meta.push('时间: ' + errObj.time);
			var children = [
				E('p', {}, [
					E('strong', {}, '最近一次 Nginx 应用失败：'),
					document.createTextNode(errObj.message)
				])
			];
			if (meta.length)
				children.push(E('p', { style: 'margin-bottom:4px;font-variant-numeric:tabular-nums;' }, meta.join(' · ')));
			var actions = [ E('span', {}, '当前配置草稿已保留；修复后请点击“保存并应用”或重试。') ];
			if (onRetryApply) {
				actions.push(E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-neutral',
					style: 'margin-left:8px;',
					click: function() { onRetryApply(); }
				}, '重试应用 Nginx'));
			}
			children.push(E('p', { style: 'margin-bottom:0;' }, actions));
			errorBox.style.display = '';
			dom.content(errorBox, children);
		}

		var map = new form.Map('guardlab');
		var s = map.section(form.GridSection, 'site', '反代站点',
			'配置 Nginx HTTP/HTTPS 反向代理站点；端口不得与 LuCI 管理入口冲突。修改后点击底部“保存并应用”生效。');
		s.addremove = true;
		s.anonymous = true;
		s.sortable = true;
		s.nodescriptions = true;
		s.addbtntitle = '新增站点';
		s.modaltitle = function(section_id) {
			var name = uci.get('guardlab', section_id, 'name');
			return name ? ('编辑站点：' + name) : '编辑反代站点';
		};

		s.tab('basic', '基础');
		s.tab('security', '安全');

		var o;

		// --- Basic tab ---
		o = s.taboption('basic', form.Flag, 'enabled', '启用');
		o.default = '1';
		o.rmempty = false;
		o.editable = true;

		o = s.taboption('basic', form.Value, 'name', '名称');
		o.placeholder = '如：Home Assistant';
		o.rmempty = true;
		o.textvalue = function(section_id) {
			return uci.get('guardlab', section_id, 'name') || section_id;
		};

		o = s.taboption('basic', form.DynamicList, 'domains', '域名');
		o.placeholder = 'app.example.com';
		o.rmempty = false;
		o.textvalue = function(section_id) {
			var list = toArray(uci.get('guardlab', section_id, 'domains'));
			return list.length ? list.join(', ') : '-';
		};
		o.validate = function(section_id, value) {
			var list = toArray(value).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
			if (!list.length)
				return '至少需填写一个域名。';
			for (var i = 0; i < list.length; i++) {
				if (list[i].length > 253 || !DOMAIN_RE.test(list[i]))
					return '域名格式无效：' + list[i];
			}
			return true;
		};

		o = s.taboption('basic', form.Value, 'listen_ip', '监听 IP（可选）', '留空监听全部地址。');
		o.modalonly = true;
		o.placeholder = '留空监听全部地址';
		o.validate = function(section_id, value) {
			var v = String(value || '').trim();
			return isValidIP(v) || '监听 IP 格式无效。';
		};

		o = s.taboption('basic', form.Value, 'listen_port', '监听端口', '范围 1–65535，不可与 LuCI HTTP/HTTPS 端口冲突。');
		o.datatype = 'range(1,65535)';
		o.placeholder = '如 8443';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var p = Number(String(value || '').trim());
			if (!Number.isInteger(p) || p < 1 || p > 65535)
				return '请输入 1–65535 之间的端口。';
			if (luciEntry.http_enabled && p === Number(luciEntry.http_port))
				return '监听端口与 LuCI HTTP 端口 (' + luciEntry.http_port + ') 冲突。';
			if (luciEntry.https_enabled && p === Number(luciEntry.https_port))
				return '监听端口与 LuCI HTTPS 端口 (' + luciEntry.https_port + ') 冲突。';
			return true;
		};

		o = s.taboption('basic', form.Flag, 'ipv6', '监听 IPv6', '未指定监听 IP 时同时监听 [::]:端口。');
		o.default = '0';
		o.rmempty = false;
		o.modalonly = true;

		o = s.taboption('basic', form.Flag, 'tls', '启用 TLS / HTTPS');
		o.default = '1';
		o.rmempty = false;
		o.modalonly = true;

		var certPreset = s.taboption('basic', form.ListValue, '_cert_preset', '选择 ACME 证书',
			'选择后自动填充下方证书与私钥路径（仅读取元数据，不返回私钥内容）。');
		certPreset.modalonly = true;
		certPreset.depends('tls', '1');
		certPreset.retain = true;
		function populateCertPresetValues() {
			certPreset.keylist = [];
			certPreset.vallist = [];
			certPreset.value('', '-- 保持自定义路径 --');
			certs.forEach(function(c, idx) {
				certPreset.value('idx:' + idx, formatCertLabel(c));
			});
		}
		populateCertPresetValues();
		certPreset.cfgvalue = function(section_id) {
			var cp = uci.get('guardlab', section_id, 'cert_path') || '';
			var kp = uci.get('guardlab', section_id, 'key_path') || '';
			for (var i = 0; i < certs.length; i++) {
				if (certs[i].cert_path === cp && certs[i].key_path === kp)
					return 'idx:' + i;
			}
			return '';
		};
		certPreset.write = function() {};
		certPreset.remove = function() {};

		var certPathOpt = s.taboption('basic', form.Value, 'cert_path', '证书路径', '如 /etc/ssl/acme/example.com.fullchain.crt');
		certPathOpt.modalonly = true;
		certPathOpt.depends('tls', '1');
		certPathOpt.retain = true;
		certPathOpt.rmempty = false;
		certPathOpt.placeholder = '/etc/ssl/acme/example.com.fullchain.crt';
		certPathOpt.validate = function(section_id, value) {
			var tlsOn = this.section.formvalue(section_id, 'tls');
			if (tlsOn !== '1') return true;
			var p = String(value || '').trim();
			if (!p || p === '/' || !SAFE_PATH_RE.test(p) || p.indexOf('..') !== -1)
				return '请填写合法的证书绝对路径。';
			return true;
		};

		var keyPathOpt = s.taboption('basic', form.Value, 'key_path', '私钥路径', '如 /etc/ssl/acme/example.com.key');
		keyPathOpt.modalonly = true;
		keyPathOpt.depends('tls', '1');
		keyPathOpt.retain = true;
		keyPathOpt.rmempty = false;
		keyPathOpt.placeholder = '/etc/ssl/acme/example.com.key';
		keyPathOpt.validate = function(section_id, value) {
			var tlsOn = this.section.formvalue(section_id, 'tls');
			if (tlsOn !== '1') return true;
			var p = String(value || '').trim();
			if (!p || p === '/' || !SAFE_PATH_RE.test(p) || p.indexOf('..') !== -1)
				return '请填写合法的私钥绝对路径。';
			return true;
		};

		certPreset.onchange = function(ev, section_id, value) {
			if (!value || value.indexOf('idx:') !== 0) return;
			var cert = certs[Number(value.slice(4))];
			if (!cert) return;
			var sec = this.section;
			var certEl = (sec && sec.getUIElement) ? sec.getUIElement(section_id, 'cert_path') : certPathOpt.getUIElement(section_id);
			var keyEl = (sec && sec.getUIElement) ? sec.getUIElement(section_id, 'key_path') : keyPathOpt.getUIElement(section_id);
			if (certEl) {
				certEl.setValue(cert.cert_path || '');
				if (typeof certEl.triggerValidation === 'function')
					certEl.triggerValidation();
			}
			if (keyEl) {
				keyEl.setValue(cert.key_path || '');
				if (typeof keyEl.triggerValidation === 'function')
					keyEl.triggerValidation();
			}
		};

		o = s.taboption('basic', form.Flag, 'hsts', '启用 HSTS', '发送 Strict-Transport-Security 响应头（max-age=31536000）。');
		o.modalonly = true;
		o.depends('tls', '1');
		o.retain = true;
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('basic', form.Value, 'upstream', '上游地址', '例如 http://127.0.0.1:8123 或 https://192.168.18.10:8443');
		o.placeholder = 'http://127.0.0.1:8123';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var u = String(value || '').trim();
			if (!u || u.length > 512 || !UPSTREAM_RE.test(u) || u.indexOf('..') !== -1)
				return '上游地址须为合法的 http:// 或 https:// URL（不含查询参数或空白字符）。';
			return true;
		};

		o = s.taboption('basic', form.Flag, 'upstream_insecure', '忽略上游 TLS 证书校验', '仅上游使用自签 HTTPS 证书时开启。');
		o.default = '0';
		o.rmempty = false;
		o.modalonly = true;

		o = s.taboption('basic', form.Flag, 'websocket', '支持 WebSocket');
		o.default = '1';
		o.rmempty = false;
		o.modalonly = true;

		o = s.taboption('basic', form.Value, 'max_body_size', '最大请求体', '例如 64m、128m、1g（0 表示不限制）。');
		o.default = '64m';
		o.modalonly = true;
		o.placeholder = '64m';
		o.validate = function(section_id, value) {
			var v = String(value || '').trim();
			if (!v) return true;
			return MAX_BODY_RE.test(v) || '格式无效，例如 64m、1g 或 0。';
		};

		o = s.taboption('basic', form.Value, 'read_timeout', '读取超时（秒）', '范围 10–3600 秒。');
		o.datatype = 'range(10,3600)';
		o.default = '120';
		o.modalonly = true;

		// --- Security tab ---
		o = s.taboption('security', form.ListValue, 'access_scope', '访问范围');
		o.value('public', '公网开放');
		o.value('lan_only', '仅限局域网');
		o.value('allowlist_only', '仅允许白名单网段');
		o.default = 'public';
		o.textvalue = function(section_id) {
			var v = uci.get('guardlab', section_id, 'access_scope') || 'public';
			return SCOPE_LABELS[v] || v;
		};

		o = s.taboption('security', form.DynamicList, 'allow_cidrs', '允许网段（CIDR/IP）',
			'仅白名单模式下至少填写一条；公网开放模式下可选。');
		o.modalonly = true;
		o.depends('access_scope', 'public');
		o.depends('access_scope', 'allowlist_only');
		o.retain = true;
		o.rmempty = false;
		o.placeholder = '192.168.18.0/24';
		o.validate = function(section_id, value) {
			var list = toArray(value).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
			var scope = this.section.formvalue(section_id, 'access_scope');
			if (scope === 'allowlist_only' && !list.length)
				return '“仅允许白名单网段”模式至少需填写一条允许网段。';
			for (var i = 0; i < list.length; i++) {
				if (!isValidCIDROrIP(list[i]))
					return 'IP/CIDR 格式无效：' + list[i];
			}
			return true;
		};

		o = s.taboption('security', form.DynamicList, 'deny_cidrs', '拒绝网段（CIDR/IP）',
			'在所有访问范围下均生效；仅白名单模式下先匹配拒绝再匹配允许。');
		o.modalonly = true;
		o.depends('access_scope', 'public');
		o.depends('access_scope', 'lan_only');
		o.depends('access_scope', 'allowlist_only');
		o.retain = true;
		o.placeholder = '198.51.100.0/24';
		o.validate = function(section_id, value) {
			var list = toArray(value).map(function(v) { return String(v || '').trim(); }).filter(Boolean);
			for (var i = 0; i < list.length; i++) {
				if (!isValidCIDROrIP(list[i]))
					return 'IP/CIDR 格式无效：' + list[i];
			}
			return true;
		};

		o = s.taboption('security', form.Flag, 'security_headers', '添加安全响应头',
			'发送 X-Content-Type-Options 与 Referrer-Policy。');
		o.default = '1';
		o.rmempty = false;
		o.modalonly = true;

		o = s.taboption('security', form.ListValue, 'x_frame_options', 'X-Frame-Options');
		o.modalonly = true;
		o.depends('security_headers', '1');
		o.retain = true;
		o.value('SAMEORIGIN', 'SAMEORIGIN');
		o.value('DENY', 'DENY');
		o.value('off', '关闭');
		o.default = 'SAMEORIGIN';

		o = s.taboption('security', form.Flag, 'sni_fallback', '未知域名默认拒绝',
			'HTTPS 下拒绝未知 SNI 握手；HTTP 下直接返回 444。');
		o.default = '1';
		o.rmempty = false;
		o.modalonly = true;

		o = s.taboption('security', form.Flag, 'probe_block', '拦截常见探测路径',
			'命中 /.env、/.git、/wp-login.php 等路径直接返回 444。');
		o.default = '1';
		o.rmempty = false;
		o.modalonly = true;

		o = s.taboption('security', form.ListValue, 'limit_mode', '限流模式');
		o.value('off', '关闭');
		o.value('relaxed', '宽松（20 r/s, burst 60, conn 30）');
		o.value('strict', '严格（5 r/s, burst 15, conn 10）');
		o.value('custom', '自定义');
		o.default = 'relaxed';
		o.textvalue = function(section_id) {
			var v = uci.get('guardlab', section_id, 'limit_mode') || 'relaxed';
			return LIMIT_LABELS[v] || v;
		};

		o = s.taboption('security', form.Value, 'limit_rate', '自定义速率（r/s）');
		o.modalonly = true;
		o.depends('limit_mode', 'custom');
		o.retain = true;
		o.datatype = 'range(1,1000)';
		o.default = '20';

		o = s.taboption('security', form.Value, 'limit_burst', '自定义突发（burst）');
		o.modalonly = true;
		o.depends('limit_mode', 'custom');
		o.retain = true;
		o.datatype = 'range(1,5000)';
		o.default = '60';

		o = s.taboption('security', form.Value, 'limit_conn', '自定义并发连接（conn）');
		o.modalonly = true;
		o.depends('limit_mode', 'custom');
		o.retain = true;
		o.datatype = 'range(1,1000)';
		o.default = '30';

		updateErrorBanner(opts.initialLastError || null);

		function updateCerts(nextCerts) {
			certs = Array.isArray(nextCerts) ? nextCerts : [];
			populateCertPresetValues();
		}

		function updateLuciEntry(nextEntry) {
			luciEntry = nextEntry || {};
		}

		return {
			map: map,
			errorBox: errorBox,
			updateErrorBanner: updateErrorBanner,
			updateCerts: updateCerts,
			updateLuciEntry: updateLuciEntry
		};
	}
});

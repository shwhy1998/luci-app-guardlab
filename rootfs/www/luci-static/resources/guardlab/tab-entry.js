'use strict';
'require baseclass';
'require form';
'require dom';
'require ui';
'require guardlab.api as api';

var SAFE_PATH_RE = /^\/[A-Za-z0-9._\/@+-]+$/;

function isValidSafePath(raw) {
	var p = String(raw == null ? '' : raw).trim();
	if (!p || p.length > 512) return false;
	if (p.indexOf('..') !== -1 || p.indexOf('//') !== -1) return false;
	return SAFE_PATH_RE.test(p);
}

function formatHostForUrl(host) {
	var h = String(host == null ? '' : host).trim();
	if (!h) return '';
	if (h.indexOf(':') !== -1 && h.charAt(0) !== '[')
		return '[' + h + ']';
	return h;
}

function buildEntryUrl(entry, allowCurrentHostFallback) {
	if (!entry || typeof entry !== 'object') return '';
	var ip = String(entry.listen_ip || '').trim();
	var host = ip;
	if (!host && allowCurrentHostFallback && typeof window !== 'undefined' && window.location)
		host = window.location.hostname || '';
	host = formatHostForUrl(host);
	if (!host) return '';

	var httpOn = !!entry.http_enabled;
	var httpsOn = !!entry.https_enabled;
	var httpPort = Number(entry.http_port || 80);
	var httpsPort = Number(entry.https_port || 443);

	if (httpsOn && (!httpOn || entry.redirect_https))
		return 'https://' + host + ':' + httpsPort + '/cgi-bin/luci/admin/services/guardlab';
	if (httpOn && !httpsOn)
		return 'http://' + host + ':' + httpPort + '/cgi-bin/luci/admin/services/guardlab';
	if (httpsOn)
		return 'https://' + host + ':' + httpsPort + '/cgi-bin/luci/admin/services/guardlab';
	return '';
}

function extractEntryFields(resp) {
	if (!resp || typeof resp !== 'object') return null;
	if (resp.entry && typeof resp.entry === 'object') return resp.entry;
	if (resp.current && typeof resp.current === 'object') return resp.current;
	if (resp.http_enabled !== undefined || resp.https_enabled !== undefined ||
		resp.http_port !== undefined || resp.https_port !== undefined ||
		resp.listen_ip !== undefined)
		return resp;
	return null;
}

function extractPending(resp) {
	if (!resp || typeof resp !== 'object') return null;
	if (resp.pending && typeof resp.pending === 'object' &&
		(resp.pending.state || resp.pending.tx_id))
		return resp.pending;
	return null;
}

function computeRemainingSec(pending) {
	if (!pending || typeof pending !== 'object') return 0;
	if (typeof pending.remaining_sec === 'number' && isFinite(pending.remaining_sec))
		return Math.max(0, Math.floor(pending.remaining_sec));
	if (typeof pending.deadline_unix === 'number' && isFinite(pending.deadline_unix) && pending.deadline_unix > 0)
		return Math.max(0, Math.floor(pending.deadline_unix - Date.now() / 1000));
	return 0;
}

function certSig(list) {
	if (!Array.isArray(list)) return '';
	return list.map(function(c) {
		return [
			c.name || '',
			c.cert_path || '',
			c.key_path || '',
			c.days_left == null ? '' : c.days_left,
			c.status || '',
			c.expired ? '1' : '0',
			c.key_match === false ? '0' : '1'
		].join('|');
	}).join('\n');
}

function certMetaText(cert) {
	if (!cert) return '';
	var bits = [];
	if (cert.common_name) bits.push('CN: ' + cert.common_name);
	if (Array.isArray(cert.dns_names) && cert.dns_names.length)
		bits.push('SAN: ' + cert.dns_names.join(', '));
	if (cert.not_after) bits.push('到期: ' + cert.not_after);
	if (cert.status) bits.push('状态: ' + api.certStatusText(cert.status));
	return bits.join(' · ');
}

function stripNestedMapStyle(node) {
	if (!node) return node;
	node.style.marginTop = '0';
	node.style.paddingTop = '0';
	return node;
}

return baseclass.extend({
	createPanel: function(opts) {
		opts = opts || {};
		var onUpdated = typeof opts.onUpdated === 'function' ? opts.onUpdated : function() {};

		var certs = [];
		var lastCertSig = '';
		var currentVersion = '';
		var confirmedEntry = null;
		var pendingTx = null;
		var remainingSec = 0;
		var isReadLocked = true;
		var hasLoadedOnce = false;
		var isDirty = false;
		var busy = false;
		var certMetaEl = null;

		var entryData = {
			entry: {
				listen_ip: '',
				ipv6: '0',
				lan_only: '1',
				http_enabled: '1',
				http_port: '80',
				https_enabled: '0',
				https_port: '443',
				_cert_choice: '',
				cert_path: '',
				key_path: '',
				redirect_https: '0'
			}
		};

		var bannerBox = E('div', { style: 'display:none;margin-bottom:12px;' });
		var lanWarnBox = E('div', { 'class': 'alert-message warning', style: 'display:none;margin-bottom:12px;' }, [
			E('p', {}, '警告：已关闭“仅限局域网访问”。LuCI 管理入口将允许来自局域网以外的访问，请确认防火墙策略与 HTTPS 证书安全。')
		]);
		var pendingBar = E('div', { style: 'display:none;margin-bottom:12px;' });
		var countdownEl = E('strong', { style: api.MONO_STYLE }, '—');

		var confirmedCell = E('td', { 'class': 'td left', style: api.MONO_STYLE + api.WRAP_STYLE }, '待读取');
		var previewCell = E('td', { 'class': 'td left', style: api.MONO_STYLE + api.WRAP_STYLE }, '—');

		var summarySection = E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [
			E('h3', { style: 'margin-top:0;' }, '入口状态对比'),
			E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', style: 'width:28%;font-weight:600;' }, '当前已确认入口'),
					confirmedCell
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', style: 'width:28%;font-weight:600;' }, '编辑后预览'),
					previewCell
				])
			])
		]);

		var mapHost = E('div');

		var reloadBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral'
		}, '重新读取');

		var applyBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-positive important'
		}, '应用入口配置');

		function setBanner(kind, message) {
			if (!message) {
				bannerBox.style.display = 'none';
				dom.content(bannerBox, []);
				return;
			}
			bannerBox.className = 'alert-message ' + (kind || 'danger');
			bannerBox.style.display = '';
			dom.content(bannerBox, [ E('p', { style: api.WRAP_STYLE }, message) ]);
		}

		function syncButtons() {
			var txBlocking = !!(pendingTx && (pendingTx.state === 'pending' || pendingTx.state === 'rollback_failed'));
			reloadBtn.disabled = busy;
			applyBtn.disabled = busy || isReadLocked || txBlocking;
		}

		function findCertByChoice(choice) {
			if (!choice || choice === 'custom') return null;
			for (var i = 0; i < certs.length; i++) {
				var c = certs[i];
				if ((c.cert_path + '|' + c.key_path) === choice)
					return c;
			}
			return null;
		}

		var map = new form.JSONMap(entryData);
		var s = map.section(
			form.NamedSection,
			'entry',
			'entry',
			'LuCI 管理入口配置',
			'受控修改 /etc/config/nginx 的 _lan 监听配置。应用后需在 90 秒内通过新入口确认，超时或取消将自动恢复旧入口。'
		);
		s.addremove = false;
		s.anonymous = false;

		var o;

		o = s.option(form.Value, 'listen_ip', '监听 IP', '留空表示监听全部 IPv4 地址；修改后请确认仍可访问管理界面。');
		o.placeholder = '留空监听全部 IPv4，如 198.51.100.1';
		o.rmempty = true;
		o.validate = function(section_id, value) {
			var v = String(value == null ? '' : value).trim();
			if (!v) return true;
			return api.isValidIP(v) || '监听 IP 格式无效：请留空或填写合法的 IPv4 / IPv6 地址。';
		};

		o = s.option(form.Flag, 'ipv6', '监听 IPv6', '仅在“监听 IP”留空时生效，同时监听 [::]。');
		o.depends('listen_ip', '');
		o.retain = true;
		o.rmempty = false;

		o = s.option(form.Flag, 'lan_only', '仅限局域网访问', '开启时保留 restrict_locally，建议保持开启。');
		o.rmempty = false;

		o = s.option(form.Flag, 'http_enabled', '启用 HTTP');
		o.rmempty = false;

		o = s.option(form.Value, 'http_port', 'HTTP 端口', '范围 1–65535，不可与 HTTPS 或已启用反代站点端口冲突。');
		o.depends('http_enabled', '1');
		o.retain = true;
		o.datatype = 'range(1,65535)';
		o.placeholder = '80';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var httpOn = this.section.formvalue(section_id, 'http_enabled');
			if (httpOn !== '1') return true;
			return !isNaN(api.parsePort(value)) || 'HTTP 端口无效：请输入 1–65535 之间的整数。';
		};

		o = s.option(form.Flag, 'https_enabled', '启用 HTTPS');
		o.rmempty = false;

		o = s.option(form.Value, 'https_port', 'HTTPS 端口', '范围 1–65535，不可与 HTTP 或已启用反代站点端口冲突。');
		o.depends('https_enabled', '1');
		o.retain = true;
		o.datatype = 'range(1,65535)';
		o.placeholder = '443';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var httpsOn = this.section.formvalue(section_id, 'https_enabled');
			if (httpsOn !== '1') return true;
			var hp = api.parsePort(value);
			if (isNaN(hp))
				return 'HTTPS 端口无效：请输入 1–65535 之间的整数。';
			var httpOn = this.section.formvalue(section_id, 'http_enabled');
			var httpPort = api.parsePort(this.section.formvalue(section_id, 'http_port'));
			if (httpOn === '1' && !isNaN(httpPort) && httpPort === hp)
				return 'HTTP 与 HTTPS 端口不能相同。';
			return true;
		};

		var certChoiceOpt = s.option(form.ListValue, '_cert_choice', 'HTTPS 证书', '从 /etc/ssl/acme 选择已有证书，或选择“自定义证书路径”手动输入。');
		certChoiceOpt.depends('https_enabled', '1');
		certChoiceOpt.retain = true;
		certChoiceOpt.rmempty = false;
		certChoiceOpt.validate = function(section_id, value) {
			var httpsOn = this.section.formvalue(section_id, 'https_enabled');
			if (httpsOn !== '1') return true;
			var v = String(value == null ? '' : value).trim();
			if (!v) return '启用 HTTPS 时必须选择证书或指定自定义路径。';
			if (v === 'custom') return true;
			var cert = findCertByChoice(v);
			if (cert) {
				if (cert.expired) return '所选证书已过期，请更换有效证书。';
				if (cert.key_match === false) return '所选证书与私钥不匹配，请更换有效证书。';
				return true;
			}
			var parts = v.split('|');
			return (parts.length === 2 && isValidSafePath(parts[0]) && isValidSafePath(parts[1])) || '所选证书路径无效。';
		};

		o = s.option(form.Value, 'cert_path', '自定义证书路径', '绝对路径，如 /etc/ssl/acme/example.test.fullchain.crt');
		o.depends({ https_enabled: '1', _cert_choice: 'custom' });
		o.retain = true;
		o.placeholder = '/etc/ssl/acme/example.test.fullchain.crt';
		o.validate = function(section_id, value) {
			var httpsOn = this.section.formvalue(section_id, 'https_enabled');
			var choice = this.section.formvalue(section_id, '_cert_choice');
			if (httpsOn !== '1' || choice !== 'custom') return true;
			return isValidSafePath(value) || '证书路径无效：须为合法绝对路径且不含 .. 或 //。';
		};

		o = s.option(form.Value, 'key_path', '自定义私钥路径', '绝对路径，如 /etc/ssl/acme/example.test.key');
		o.depends({ https_enabled: '1', _cert_choice: 'custom' });
		o.retain = true;
		o.placeholder = '/etc/ssl/acme/example.test.key';
		o.validate = function(section_id, value) {
			var httpsOn = this.section.formvalue(section_id, 'https_enabled');
			var choice = this.section.formvalue(section_id, '_cert_choice');
			if (httpsOn !== '1' || choice !== 'custom') return true;
			return isValidSafePath(value) || '私钥路径无效：须为合法绝对路径且不含 .. 或 //。';
		};

		o = s.option(form.DummyValue, '_cert_meta', '证书信息');
		o.depends('https_enabled', '1');
		o.renderWidget = function() {
			certMetaEl = E('output', {
				style: 'display:inline-block;padding-top:6px;color:var(--text-color-medium);font-size:13px;' + api.WRAP_STYLE
			}, '');
			updateCertMeta();
			return certMetaEl;
		};
		o.write = function() {};
		o.remove = function() {};

		o = s.option(form.Flag, 'redirect_https', 'HTTP 跳转 HTTPS', '自动将 HTTP 请求 302 重定向至 HTTPS 端口。');
		o.depends({ http_enabled: '1', https_enabled: '1' });
		o.retain = true;
		o.rmempty = false;

		function liveVal(name) {
			if (map.root) {
				var v = s.formvalue('entry', name);
				if (v !== null && v !== undefined)
					return String(v);
			}
			var d = entryData.entry[name];
			return d == null ? '' : String(d);
		}

		function updateCertMeta() {
			if (!certMetaEl) return;
			var choice = liveVal('_cert_choice');
			var sel = findCertByChoice(choice);
			if (sel) {
				certMetaEl.textContent = certMetaText(sel);
			} else if (choice === 'custom') {
				var cp = liveVal('cert_path').trim();
				var kp = liveVal('key_path').trim();
				certMetaEl.textContent = (cp || kp)
					? ('自定义证书：' + (cp || '未填写') + ' · 私钥：' + (kp || '未填写'))
					: '请输入证书与私钥绝对路径，提交时由设备核验匹配性。';
			} else {
				certMetaEl.textContent = certs.length
					? '请选择 ACME 证书或选择“自定义证书路径”。'
					: '未在 /etc/ssl/acme 检测到证书，可选择“自定义证书路径”手填。';
			}
		}

		function updateConfirmedDisplay() {
			if (!confirmedEntry || isReadLocked) {
				dom.content(confirmedCell, [ document.createTextNode(hasLoadedOnce ? '未知（读取失败）' : '尚未读取') ]);
				return;
			}
			var nodes = [ document.createTextNode(api.entrySummary(confirmedEntry)) ];
			var url = buildEntryUrl(confirmedEntry, false);
			if (url) {
				nodes.push(document.createTextNode(' · '));
				nodes.push(E('a', { href: url, target: '_blank', rel: 'noopener' }, url));
			}
			dom.content(confirmedCell, nodes);
		}

		function updatePreview() {
			var ip = liveVal('listen_ip').trim();
			var httpOn = liveVal('http_enabled') === '1';
			var httpsOn = liveVal('https_enabled') === '1';
			var httpPort = api.parsePort(liveVal('http_port'));
			var httpsPort = api.parsePort(liveVal('https_port'));
			var ipv6On = !ip && liveVal('ipv6') === '1';
			var redirectOn = httpOn && httpsOn && liveVal('redirect_https') === '1';
			var lanOnlyOn = liveVal('lan_only') === '1';

			lanWarnBox.style.display = lanOnlyOn ? 'none' : '';

			if (!httpOn && !httpsOn) {
				previewCell.style.color = 'var(--error-color-high)';
				previewCell.style.fontWeight = '600';
				dom.content(previewCell, [ document.createTextNode('未启用任何协议（HTTP 与 HTTPS 至少需启用一项）') ]);
				return;
			}

			if (httpOn && httpsOn && !isNaN(httpPort) && !isNaN(httpsPort) && httpPort === httpsPort) {
				previewCell.style.color = 'var(--error-color-high)';
				previewCell.style.fontWeight = '600';
				dom.content(previewCell, [ document.createTextNode('配置冲突：HTTP 与 HTTPS 端口不能同为 ' + httpPort) ]);
				return;
			}

			previewCell.style.color = '';
			previewCell.style.fontWeight = '';

			var draftEntry = {
				listen_ip: ip,
				ipv6: ipv6On,
				http_enabled: httpOn,
				http_port: isNaN(httpPort) ? (liveVal('http_port').trim() || '?') : httpPort,
				https_enabled: httpsOn,
				https_port: isNaN(httpsPort) ? (liveVal('https_port').trim() || '?') : httpsPort,
				redirect_https: redirectOn,
				lan_only: lanOnlyOn
			};

			var nodes = [ document.createTextNode(api.entrySummary(draftEntry)) ];
			var previewUrl = buildEntryUrl(draftEntry, true);
			if (previewUrl) {
				nodes.push(document.createTextNode(' · 预计地址：'));
				nodes.push(E('span', { style: api.MONO_STYLE }, previewUrl));
			}
			dom.content(previewCell, nodes);
		}

		function syncLiveUI() {
			updatePreview();
			updateCertMeta();
		}

		function populateCertChoices(certList, preferredCertPath, preferredKeyPath, keepExistingSelection) {
			certs = Array.isArray(certList) ? certList : [];
			lastCertSig = certSig(certs);

			var prevChoice = keepExistingSelection ? liveVal('_cert_choice') : '';
			var prevCustomCert = keepExistingSelection ? liveVal('cert_path') : '';
			var prevCustomKey = keepExistingSelection ? liveVal('key_path') : '';

			certChoiceOpt.keylist = [];
			certChoiceOpt.vallist = [];
			certChoiceOpt.value('', '-- 请选择证书 --');

			var seenKeys = {};
			var matchedChoice = '';
			for (var i = 0; i < certs.length; i++) {
				var c = certs[i];
				if (!c || !c.cert_path || !c.key_path) continue;
				var key = c.cert_path + '|' + c.key_path;
				if (seenKeys[key]) continue;
				seenKeys[key] = true;
				certChoiceOpt.value(key, api.certLabel(c));
				if (preferredCertPath && c.cert_path === preferredCertPath &&
					(!preferredKeyPath || c.key_path === preferredKeyPath)) {
					matchedChoice = key;
				}
			}

			certChoiceOpt.value('custom', '自定义证书路径');

			if (keepExistingSelection) {
				if (prevChoice === 'custom') {
					entryData.entry._cert_choice = 'custom';
					entryData.entry.cert_path = prevCustomCert;
					entryData.entry.key_path = prevCustomKey;
				} else if (prevChoice && seenKeys[prevChoice]) {
					entryData.entry._cert_choice = prevChoice;
				} else if (prevChoice && prevChoice.indexOf('|') !== -1) {
					var parts = prevChoice.split('|');
					entryData.entry._cert_choice = 'custom';
					entryData.entry.cert_path = parts[0] || '';
					entryData.entry.key_path = parts[1] || '';
				} else {
					entryData.entry._cert_choice = '';
				}
				return;
			}

			if (matchedChoice) {
				entryData.entry._cert_choice = matchedChoice;
				entryData.entry.cert_path = preferredCertPath || '';
				entryData.entry.key_path = preferredKeyPath || '';
			} else if (preferredCertPath || preferredKeyPath) {
				entryData.entry._cert_choice = 'custom';
				entryData.entry.cert_path = preferredCertPath || '';
				entryData.entry.key_path = preferredKeyPath || '';
			} else {
				entryData.entry._cert_choice = '';
				entryData.entry.cert_path = '';
				entryData.entry.key_path = '';
			}
		}

		function syncCertSelectDomInPlace() {
			if (!map.root) return;
			var sel = map.root.querySelector('select[id$="_cert_choice"]');
			if (!sel) return;
			var currentValue = sel.value;
			dom.content(sel, certChoiceOpt.keylist.map(function(k, idx) {
				return E('option', {
					value: k,
					selected: k === currentValue ? 'selected' : null
				}, certChoiceOpt.vallist[idx] || k);
			}));
			if (entryData.entry._cert_choice && currentValue !== entryData.entry._cert_choice)
				sel.value = entryData.entry._cert_choice;
		}

		function renderPendingBar() {
			if (!pendingTx || !pendingTx.state) {
				pendingBar.style.display = 'none';
				dom.content(pendingBar, []);
				return;
			}

			var txId = String(pendingTx.tx_id || '');
			if (pendingTx.state === 'rollback_failed') {
				pendingBar.className = 'alert-message danger';
				pendingBar.style.display = '';

				var errDetail = api.translateError(
					pendingTx.error_code || 'ROLLBACK_FAILED',
					pendingTx.last_error || pendingTx.message || '管理入口自动回滚失败'
				);
				var retryRollbackBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-negative',
					disabled: busy ? 'disabled' : null,
					click: function() { performRollback(txId); }
				}, '重试恢复旧入口');

				dom.content(pendingBar, [
					E('p', { style: 'margin-top:0;font-weight:600;' }, '管理入口自动恢复失败（恢复资料已保留）'),
					E('p', { style: api.WRAP_STYLE }, '原因：' + errDetail + (txId ? (' · 事务：' + txId) : '')),
					E('p', { style: 'margin-bottom:8px;' }, '请勿关闭当前有效会话，可立即尝试重试恢复或核对设备 /etc/config/nginx 与 /etc/guardlab/entry_pending.json。'),
					txId ? E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, [ retryRollbackBtn ]) : ''
				]);
				return;
			}

			if (pendingTx.state !== 'pending') {
				pendingBar.style.display = 'none';
				dom.content(pendingBar, []);
				return;
			}

			pendingBar.className = 'alert-message warning';
			pendingBar.style.display = '';

			var targetObj = (pendingTx.target && typeof pendingTx.target === 'object') ? pendingTx.target : null;
			var newUrl = buildEntryUrl(targetObj, true);

			countdownEl.textContent = remainingSec > 0
				? api.fmtDuration(remainingSec)
				: '已到期（等待设备自动恢复旧入口…）';

			var confirmBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-positive',
				disabled: busy ? 'disabled' : null,
				click: function() { performConfirm(txId); }
			}, '确认新入口');

			var cancelBtn = E('button', {
				type: 'button',
				'class': 'cbi-button cbi-button-negative',
				disabled: busy ? 'disabled' : null,
				click: function() { performRollback(txId); }
			}, '取消并恢复');

			var content = [
				E('p', { style: 'margin-top:0;font-weight:600;' }, [
					document.createTextNode('管理入口待确认：设备端剩余时间 '),
					countdownEl
				])
			];

			if (targetObj) {
				content.push(E('p', { style: api.MONO_STYLE + api.WRAP_STYLE }, '新入口目标：' + api.entrySummary(targetObj)));
			}

			if (newUrl) {
				content.push(E('p', { style: api.WRAP_STYLE }, [
					document.createTextNode('请先通过新管理入口访问并登录（若有需要），再点击确认：'),
					E('a', {
						href: newUrl,
						target: '_blank',
						rel: 'noopener',
						style: api.MONO_STYLE + 'font-weight:600;'
					}, newUrl)
				]));
			} else {
				content.push(E('p', {}, '请通过新管理入口访问本页面后点击“确认新入口”，超时未确认将自动恢复旧入口。'));
			}

			content.push(E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, [
				confirmBtn,
				cancelBtn
			]));

			dom.content(pendingBar, content);
		}

		function applyEntryResponseState(entryResp, updateFormData) {
			hasLoadedOnce = true;

			if (!entryResp || typeof entryResp !== 'object' || !entryResp.ok) {
				isReadLocked = true;
				confirmedEntry = null;
				currentVersion = '';
				pendingTx = extractPending(entryResp);
				remainingSec = pendingTx ? computeRemainingSec(pendingTx) : 0;

				var errText = api.translateError(entryResp, '读取管理入口配置失败');
				setBanner('danger', '管理入口读取失败：' + errText + '。已锁定提交（禁止用默认端口覆盖），请点击“重新读取”重试。');
				updateConfirmedDisplay();
				renderPendingBar();
				syncButtons();
				return false;
			}

			isReadLocked = false;
			currentVersion = String(entryResp.version || '');
			confirmedEntry = extractEntryFields(entryResp);
			pendingTx = extractPending(entryResp);
			remainingSec = pendingTx ? computeRemainingSec(pendingTx) : 0;

			if (!currentVersion || !confirmedEntry) {
				isReadLocked = true;
				setBanner('danger', '管理入口响应缺少版本或配置字段，已锁定提交，请点击“重新读取”重试。');
				updateConfirmedDisplay();
				renderPendingBar();
				syncButtons();
				return false;
			}

			if (updateFormData) {
				var e = entryData.entry;
				e.listen_ip = confirmedEntry.listen_ip ? String(confirmedEntry.listen_ip) : '';
				e.ipv6 = confirmedEntry.ipv6 ? '1' : '0';
				e.lan_only = confirmedEntry.lan_only !== false ? '1' : '0';
				e.http_enabled = confirmedEntry.http_enabled !== false ? '1' : '0';
				e.http_port = String(confirmedEntry.http_port || 80);
				e.https_enabled = confirmedEntry.https_enabled ? '1' : '0';
				e.https_port = String(confirmedEntry.https_port || 443);
				e.redirect_https = (confirmedEntry.redirect_https && e.http_enabled === '1' && e.https_enabled === '1') ? '1' : '0';
				populateCertChoices(certs, confirmedEntry.cert_path || '', confirmedEntry.key_path || '', false);
				isDirty = false;
			}

			updateConfirmedDisplay();
			renderPendingBar();
			syncButtons();
			return true;
		}

		function renderMap() {
			return map.render().then(function(mapNode) {
				stripNestedMapStyle(mapNode);
				// LuCI reuses map.root. Replacing it with itself drops its widget bindings.
				if (mapNode.parentNode !== mapHost)
					dom.content(mapHost, [ mapNode ]);
				syncLiveUI();
				updateConfirmedDisplay();
				renderPendingBar();
				syncButtons();
				return node;
			});
		}

		function refresh(entryResp, certsList) {
			if (Array.isArray(certsList))
				populateCertChoices(certsList, '', '', false);

			if (entryResp == null) {
				hasLoadedOnce = false;
				isReadLocked = true;
				setBanner('info', '正在读取管理入口配置，请稍候或点击“重新读取”。');
				updateConfirmedDisplay();
				renderPendingBar();
				syncButtons();
				return renderMap();
			}

			setBanner('', '');
			applyEntryResponseState(entryResp, true);
			return renderMap();
		}

		function refreshCerts(certsList) {
			if (!Array.isArray(certsList)) return;
			if (certSig(certsList) === lastCertSig) return;
			populateCertChoices(certsList, '', '', true);
			if (map.root) {
				syncCertSelectDomInPlace();
				syncLiveUI();
				return;
			}
			return renderMap();
		}

		function syncPending(entryResp) {
			if (!entryResp || typeof entryResp !== 'object') return;
			if (!entryResp.ok) {
				if (!hasLoadedOnce)
					applyEntryResponseState(entryResp, false);
				return;
			}
			var prevTxId = pendingTx ? pendingTx.tx_id : '';
			var prevState = pendingTx ? pendingTx.state : '';

			if (entryResp.version)
				currentVersion = String(entryResp.version);
			var latestEntry = extractEntryFields(entryResp);
			if (latestEntry)
				confirmedEntry = latestEntry;

			pendingTx = extractPending(entryResp);
			remainingSec = pendingTx ? computeRemainingSec(pendingTx) : 0;

			if (prevTxId && !pendingTx && prevState === 'pending') {
				setBanner('info', '待确认入口事务已结束，已同步最新入口状态。');
				onUpdated(entryResp, certs);
			}

			updateConfirmedDisplay();
			renderPendingBar();
			syncButtons();
		}

		function tickCountdown() {
			if (!pendingTx || pendingTx.state !== 'pending') return;
			if (remainingSec > 0)
				remainingSec--;
			countdownEl.textContent = remainingSec > 0
				? api.fmtDuration(remainingSec)
				: '已到期（等待设备自动恢复旧入口…）';
		}

		function fetchAndReload() {
			if (busy) return Promise.resolve();
			busy = true;
			syncButtons();
			setBanner('', '');

			return Promise.all([
				api.callEntryGet().catch(function(err) { return { ok: false, error: err && err.message ? err.message : String(err) }; }),
				api.callCerts().catch(function() { return { ok: false, certs: [] }; })
			]).then(function(res) {
				var entryResp = res[0];
				var certRes = res[1];
				var list = (certRes && Array.isArray(certRes.certs)) ? certRes.certs : [];
				if (Array.isArray(list))
					certs = list;
				applyEntryResponseState(entryResp, true);
				if (entryResp && entryResp.ok)
					onUpdated(entryResp, certs);
				return renderMap();
			}).finally(function() {
				busy = false;
				syncButtons();
			});
		}

		function handleReloadClick() {
			if (busy) return;
			if (!isDirty) {
				fetchAndReload();
				return;
			}
			ui.showModal('放弃未保存草稿', [
				E('p', {}, '当前管理入口表单存在未应用的修改。重新读取将覆盖草稿内容，确定继续吗？'),
				E('div', { 'class': 'right' }, [
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-neutral',
						click: ui.hideModal
					}, '取消'),
					' ',
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-negative',
						click: function() {
							ui.hideModal();
							isDirty = false;
							fetchAndReload();
						}
					}, '放弃修改并重新读取')
				])
			]);
		}

		function performConfirm(txId) {
			if (busy || !txId) return;
			busy = true;
			syncButtons();
			renderPendingBar();

			var token = (typeof L !== 'undefined' && L.env && L.env.token) ? L.env.token : '';
			var body = 'token=' + encodeURIComponent(token) + '&tx_id=' + encodeURIComponent(txId);

			fetch('/cgi-bin/luci/admin/services/guardlab/entry-proof', {
				method: 'POST',
				credentials: 'same-origin',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: body
			}).then(function(httpResp) {
				return httpResp.text().then(function(txt) {
					var parsed = null;
					try {
						parsed = txt ? JSON.parse(txt) : null;
					} catch (e) {
						parsed = null;
					}
					if (!parsed || typeof parsed !== 'object')
						return { ok: false, error: 'COMMAND_FAILED', message: 'HTTP ' + httpResp.status };
					return parsed;
				});
			}).then(function(proofRes) {
				if (!proofRes || !proofRes.ok || !proofRes.proof) {
					var pErr = api.translateError(proofRes, '获取新入口确认凭据失败，请确认当前正通过新管理入口访问');
					setBanner('danger', '确认新入口失败：' + pErr);
					ui.addNotification(null, E('p', '确认新入口失败：' + pErr), 'danger');
					return null;
				}
				return api.callEntryConfirm(txId, proofRes.proof);
			}).then(function(confirmRes) {
				if (!confirmRes) return;
				if (confirmRes.ok === false || (confirmRes.state && confirmRes.state !== 'confirmed')) {
					var cErr = api.translateError(confirmRes, '确认新入口失败');
					setBanner('danger', '确认新入口失败：' + cErr);
					ui.addNotification(null, E('p', '确认新入口失败：' + cErr), 'danger');
					return;
				}
				setBanner('info', '新管理入口已确认并永久生效。');
				ui.addNotification(null, E('p', '新管理入口已确认并生效。'), 'info');
			}).catch(function(err) {
				var msg = api.translateError(err, String(err));
				setBanner('danger', '确认新入口异常：' + msg);
				ui.addNotification(null, E('p', '确认新入口异常：' + msg), 'danger');
			}).finally(function() {
				return api.callEntryGet().catch(function(err) {
					return { ok: false, error: err && err.message ? err.message : String(err) };
				}).then(function(latest) {
					busy = false;
					applyEntryResponseState(latest, !!(latest && latest.ok && !isDirty));
					if (latest && latest.ok)
						onUpdated(latest, certs);
					renderPendingBar();
					syncButtons();
				});
			});
		}

		function performRollback(txId) {
			if (busy || !txId) return;
			busy = true;
			syncButtons();
			renderPendingBar();

			api.callEntryRollback(txId).then(function(res) {
				var state = res && res.state;
				var errCode = res && (res.error_code || res.error);
				if (state === 'rollback_failed' || errCode === 'ROLLBACK_FAILED' || !res || res.ok === false) {
					var rbErr = api.translateError(res || 'ROLLBACK_FAILED', '取消并恢复旧入口失败，恢复资料已保留');
					setBanner('danger', '恢复旧入口失败：' + rbErr);
					ui.addNotification(null, E('p', '恢复旧入口失败：' + rbErr), 'danger');
					return;
				}
				setBanner('info', '已取消待确认变更并恢复旧管理入口。');
				ui.addNotification(null, E('p', '已取消变更并恢复旧管理入口。'), 'info');
			}).catch(function(err) {
				var msg = api.translateError(err, String(err));
				setBanner('danger', '恢复旧入口异常：' + msg);
				ui.addNotification(null, E('p', '恢复旧入口异常：' + msg), 'danger');
			}).finally(function() {
				return api.callEntryGet().catch(function(err) {
					return { ok: false, error: err && err.message ? err.message : String(err) };
				}).then(function(latest) {
					busy = false;
					applyEntryResponseState(latest, !!(latest && latest.ok && !isDirty));
					if (latest && latest.ok)
						onUpdated(latest, certs);
					renderPendingBar();
					syncButtons();
				});
			});
		}

		function submit() {
			if (busy) return;
			if (isReadLocked || !currentVersion) {
				setBanner('danger', '管理入口尚未成功读取或版本缺失，禁止提交。请先点击“重新读取”。');
				syncButtons();
				return;
			}
			if (pendingTx && (pendingTx.state === 'pending' || pendingTx.state === 'rollback_failed')) {
				setBanner('warning', '当前存在未完成的管理入口事务，请先处理待确认条中的操作。');
				syncButtons();
				return;
			}

			setBanner('', '');
			return map.save(null, true).then(function() {
				var d = entryData.entry;
				var listenIP = String(d.listen_ip || '').trim();
				var httpEnabled = d.http_enabled === '1';
				var httpsEnabled = d.https_enabled === '1';
				var httpPort = api.parsePort(d.http_port);
				var httpsPort = api.parsePort(d.https_port);

				if (listenIP && !api.isValidIP(listenIP)) {
					setBanner('danger', '监听 IP 格式无效：请留空或填写合法的 IPv4 / IPv6 地址。');
					return;
				}
				if (!httpEnabled && !httpsEnabled) {
					setBanner('danger', 'HTTP 与 HTTPS 至少需启用一项。');
					return;
				}
				if (httpEnabled && isNaN(httpPort)) {
					setBanner('danger', 'HTTP 端口无效：请输入 1–65535 之间的整数。');
					return;
				}
				if (httpsEnabled && isNaN(httpsPort)) {
					setBanner('danger', 'HTTPS 端口无效：请输入 1–65535 之间的整数。');
					return;
				}
				if (httpEnabled && httpsEnabled && httpPort === httpsPort) {
					setBanner('danger', 'HTTP 与 HTTPS 端口不能相同。');
					return;
				}

				var certPath = '';
				var keyPath = '';
				if (httpsEnabled) {
					var choice = String(d._cert_choice || '').trim();
					if (choice === 'custom') {
						certPath = String(d.cert_path || '').trim();
						keyPath = String(d.key_path || '').trim();
					} else {
						var sel = findCertByChoice(choice);
						if (sel) {
							certPath = sel.cert_path || '';
							keyPath = sel.key_path || '';
						} else if (choice.indexOf('|') !== -1) {
							var parts = choice.split('|');
							certPath = parts[0] || '';
							keyPath = parts[1] || '';
						}
					}
					if (!isValidSafePath(certPath) || !isValidSafePath(keyPath)) {
						setBanner('danger', '启用 HTTPS 时必须选择有效证书或填写合法的证书与私钥绝对路径。');
						return;
					}
				}

				var payload = {
					base_version: currentVersion,
					listen_ip: listenIP,
					ipv6: !listenIP && d.ipv6 === '1',
					http_enabled: httpEnabled,
					http_port: httpEnabled ? httpPort : (isNaN(httpPort) ? 80 : httpPort),
					https_enabled: httpsEnabled,
					https_port: httpsEnabled ? httpsPort : (isNaN(httpsPort) ? 443 : httpsPort),
					cert_path: certPath,
					key_path: keyPath,
					redirect_https: !!(d.redirect_https === '1' && httpEnabled && httpsEnabled),
					lan_only: d.lan_only === '1'
				};

				busy = true;
				applyBtn.textContent = '应用中…';
				syncButtons();

				return api.callEntryApply(payload).then(function(res) {
					if (!res || res.ok === false || res.error || res.error_code) {
						var msg = api.translateError(res, '应用管理入口配置失败');
						setBanner('danger', '应用入口配置失败：' + msg + '（当前草稿已保留，可修改后重试）');
						ui.addNotification(null, E('p', '应用入口配置失败：' + msg), 'danger');
						return;
					}

					isDirty = false;
					pendingTx = (res.pending && typeof res.pending === 'object') ? res.pending : {
						tx_id: res.tx_id || '',
						state: res.state || 'pending',
						deadline_unix: res.deadline_unix || 0,
						remaining_sec: res.remaining_sec,
						target: res.target || payload
					};
					remainingSec = computeRemainingSec(pendingTx);

					renderPendingBar();
					syncButtons();
					setBanner('info', '候选管理入口已临时生效，请立即通过新地址确认；超时未确认将自动回滚。');
					ui.addNotification(null, E('p', '候选管理入口已应用，请在倒计时结束前点击“确认新入口”。'), 'warning');
					onUpdated(res, certs);
				}).catch(function(err) {
					var msg = api.translateError(err, String(err));
					setBanner('danger', '应用入口配置异常：' + msg + '（当前草稿已保留）');
					ui.addNotification(null, E('p', '应用入口配置异常：' + msg), 'danger');
				}).finally(function() {
					busy = false;
					applyBtn.textContent = '应用入口配置';
					syncButtons();
					renderPendingBar();
				});
			}).catch(function(err) {
				var msg = (err && err.message) ? err.message : String(err);
				setBanner('danger', msg);
			});
		}

		function markDirtyAndSync() {
			isDirty = true;
			syncLiveUI();
		}

		mapHost.addEventListener('input', markDirtyAndSync);
		mapHost.addEventListener('change', markDirtyAndSync);
		reloadBtn.addEventListener('click', handleReloadClick);
		applyBtn.addEventListener('click', submit);

		if (Array.isArray(opts.initialCerts))
			populateCertChoices(opts.initialCerts, '', '', false);
		if (opts.initialEntry != null)
			applyEntryResponseState(opts.initialEntry, true);
		else {
			isReadLocked = true;
			setBanner('info', '切换至“管理入口”页签后自动读取当前配置。');
			updateConfirmedDisplay();
			syncButtons();
		}

		var actionBar = E('div', {
			'class': 'cbi-section',
			style: 'margin-top:12px;'
		}, [
			E('div', {
				style: 'display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;'
			}, [
				E('span', { 'class': 'cbi-value-description' }, '独立操作 /etc/config/nginx，支持 90 秒限时确认与超时自动恢复。'),
				E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, [
					reloadBtn,
					applyBtn
				])
			])
		]);

		var node = E('div', { 'class': 'guardlab-entry-panel' }, [
			bannerBox,
			lanWarnBox,
			pendingBar,
			summarySection,
			mapHost,
			actionBar
		]);

		return {
			node: node,
			render: renderMap,
			refresh: refresh,
			refreshCerts: refreshCerts,
			tickCountdown: tickCountdown,
			syncPending: syncPending,
			hasPending: function() {
				return !!(pendingTx && pendingTx.state === 'pending');
			}
		};
	}
});

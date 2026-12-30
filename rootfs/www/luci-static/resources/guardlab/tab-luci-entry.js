'use strict';
'require baseclass';
'require form';
'require dom';
'require ui';

function isValidListenIP(val) {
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

function parsePort(raw) {
	var s = String(raw == null ? '' : raw).trim();
	if (!/^\d+$/.test(s)) return NaN;
	var n = Number(s);
	return (n >= 1 && n <= 65535) ? n : NaN;
}

function certLabel(cert) {
	var parts = [];
	if (cert.common_name && cert.common_name !== cert.name)
		parts.push(cert.common_name);
	if (typeof cert.days_left === 'number')
		parts.push('剩余 ' + cert.days_left + ' 天');
	if (cert.expired)
		parts.push('已过期');
	if (!cert.key_match)
		parts.push('密钥不匹配');
	return parts.length ? (cert.name + ' (' + parts.join(', ') + ')') : cert.name;
}

function certMetaText(cert) {
	if (!cert) return '';
	var bits = [];
	if (cert.common_name) bits.push('CN: ' + cert.common_name);
	if (Array.isArray(cert.dns_names) && cert.dns_names.length)
		bits.push('SAN: ' + cert.dns_names.join(', '));
	if (cert.not_after) bits.push('到期: ' + cert.not_after);
	if (cert.expired) bits.push('状态: 已过期');
	else if (!cert.key_match) bits.push('状态: 密钥不匹配');
	return bits.join(' · ');
}

function certSig(list) {
	if (!Array.isArray(list)) return '';
	return list.map(function(c) {
		return [
			c.name || '',
			c.cert_path || '',
			c.key_path || '',
			c.days_left == null ? '' : c.days_left,
			c.expired ? '1' : '0',
			c.key_match ? '1' : '0'
		].join('|');
	}).join('\n');
}

function stripNestedMapStyle(node) {
	if (!node) return node;
	node.style.marginTop = '0';
	node.style.paddingTop = '0';
	return node;
}

return baseclass.extend({
	createPanel: function(opts) {
		var callLuciEntrySet = opts.callLuciEntrySet;
		var callLuciEntryGet = opts.callLuciEntryGet;
		var callListCerts = opts.callListCerts;
		var onUpdated = opts.onUpdated || function() {};

		var certs = [];
		var lastCertSig = '';
		var currentCertPath = '';
		var currentKeyPath = '';
		var busy = false;
		var previewEl = null;
		var certMetaEl = null;
		var loadError = '';

		var entryData = {
			entry: {
				listen_ip: '',
				ipv6: '0',
				http_enabled: '1',
				http_port: '80',
				https_enabled: '0',
				https_port: '443',
				cert_choice: '',
				redirect_https: '0',
				lan_only: '1'
			}
		};

		var bannerBox = E('div', { style: 'display:none;' });
		var lanWarnBox = E('div', { 'class': 'alert-message warning', style: 'display:none;' }, [
			E('p', {}, '警告：已关闭“仅限局域网访问”。LuCI 管理入口将允许来自局域网以外的访问，请确认防火墙策略与 HTTPS 证书配置安全。')
		]);
		var mapHost = E('div');

		var saveBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-positive important'
		}, '保存并应用 LuCI 入口');
		var reloadBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral'
		}, '重新读取');

		function setBanner(kind, message) {
			if (!message) {
				bannerBox.style.display = 'none';
				dom.content(bannerBox, []);
				return;
			}
			bannerBox.className = 'alert-message ' + (kind || 'danger');
			bannerBox.style.display = '';
			dom.content(bannerBox, [ E('p', {}, message) ]);
		}

		function findCertByChoice(choice) {
			if (!choice || choice.indexOf('idx:') !== 0) return null;
			return certs[Number(choice.slice(4))] || null;
		}

		var map = new form.JSONMap(entryData);
		var s = map.section(
			form.NamedSection,
			'entry',
			'entry',
			'LuCI 管理入口',
			'管理 Nginx 的 _lan 监听配置，保存前自动执行 nginx -t 校验并在失败时回滚。'
		);
		s.addremove = false;
		s.anonymous = false;

		var o;

		o = s.option(form.DummyValue, '_preview', '当前入口');
		o.renderWidget = function() {
			previewEl = E('output', {
				style: 'display:inline-block;padding-top:6px;font-variant-numeric:tabular-nums;'
			}, '');
			updatePreview();
			return previewEl;
		};
		o.write = function() {};
		o.remove = function() {};

		o = s.option(form.Value, 'listen_ip', '监听 IP', '留空监听全部地址；修改后请确认仍可访问管理界面。');
		o.placeholder = '留空监听全部地址，如 192.168.18.1';
		o.rmempty = true;
		o.validate = function(section_id, value) {
			var v = String(value || '').trim();
			return isValidListenIP(v) || '监听 IP 格式无效：请留空或填写合法的 IPv4 / IPv6 地址。';
		};

		o = s.option(form.Flag, 'ipv6', '监听 IPv6', '留空监听 IP 时同时监听 [::]。');
		o.depends('listen_ip', '');
		o.retain = true;
		o.rmempty = false;

		o = s.option(form.Flag, 'http_enabled', '启用 HTTP');
		o.rmempty = false;

		o = s.option(form.Value, 'http_port', 'HTTP 端口', '范围 1–65535，不可与 HTTPS 或反代站点端口冲突。');
		o.depends('http_enabled', '1');
		o.retain = true;
		o.datatype = 'range(1,65535)';
		o.placeholder = '80';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var httpOn = this.section.formvalue(section_id, 'http_enabled');
			if (httpOn !== '1') return true;
			return !isNaN(parsePort(value)) || 'HTTP 端口无效：请输入 1–65535 之间的整数。';
		};

		o = s.option(form.Flag, 'https_enabled', '启用 HTTPS');
		o.rmempty = false;

		o = s.option(form.Value, 'https_port', 'HTTPS 端口', '范围 1–65535，不可与 HTTP 或反代站点端口冲突。');
		o.depends('https_enabled', '1');
		o.retain = true;
		o.datatype = 'range(1,65535)';
		o.placeholder = '443';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var httpsOn = this.section.formvalue(section_id, 'https_enabled');
			if (httpsOn !== '1') return true;
			var hp = parsePort(value);
			if (isNaN(hp))
				return 'HTTPS 端口无效：请输入 1–65535 之间的整数。';
			var httpOn = this.section.formvalue(section_id, 'http_enabled');
			var httpPort = parsePort(this.section.formvalue(section_id, 'http_port'));
			if (httpOn === '1' && !isNaN(httpPort) && httpPort === hp)
				return 'HTTP 与 HTTPS 端口不能相同。';
			return true;
		};

		var certChoiceOpt = s.option(form.ListValue, 'cert_choice', 'ACME 证书', '仅读取 /etc/ssl/acme 元数据，不返回私钥内容。');
		certChoiceOpt.depends('https_enabled', '1');
		certChoiceOpt.retain = true;
		certChoiceOpt.rmempty = false;
		certChoiceOpt.validate = function(section_id, value) {
			var httpsOn = this.section.formvalue(section_id, 'https_enabled');
			if (httpsOn !== '1') return true;
			var v = String(value || '').trim();
			if (!v) return '启用 HTTPS 时必须选择一个有效的 ACME 证书。';
			if (v === 'current' && currentCertPath && currentKeyPath) return true;
			var cert = findCertByChoice(v);
			return (cert && cert.cert_path && cert.key_path) || '所选 ACME 证书路径无效。';
		};

		o = s.option(form.DummyValue, '_cert_meta', '证书信息');
		o.depends('https_enabled', '1');
		o.renderWidget = function() {
			certMetaEl = E('output', {
				style: 'display:inline-block;padding-top:6px;color:var(--text-color-medium);font-size:13px;'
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

		o = s.option(form.Flag, 'lan_only', '仅限局域网访问', '开启时包含 restrict_locally，推荐保持开启。');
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
			var choice = liveVal('cert_choice');
			var sel = findCertByChoice(choice);
			if (sel) {
				certMetaEl.textContent = certMetaText(sel);
			} else if (choice === 'current' && currentCertPath) {
				certMetaEl.textContent = '当前路径: ' + currentCertPath;
			} else {
				certMetaEl.textContent = certs.length ? '请选择上方 ACME 证书。' : '未在 /etc/ssl/acme 检测到可用 ACME 证书。';
			}
		}

		function updatePreview() {
			var ip = liveVal('listen_ip').trim();
			var host = !ip ? '*' : (ip.indexOf(':') !== -1 ? ('[' + ip + ']') : ip);
			var httpOn = liveVal('http_enabled') === '1';
			var httpsOn = liveVal('https_enabled') === '1';
			var httpPort = liveVal('http_port').trim() || '?';
			var httpsPort = liveVal('https_port').trim() || '?';
			var ipv6On = !ip && liveVal('ipv6') === '1';
			var redirectOn = httpOn && httpsOn && liveVal('redirect_https') === '1';
			var lanOnlyOn = liveVal('lan_only') === '1';
			var scopeText = lanOnlyOn ? '仅限局域网' : '允许外部访问';
			var suffix = ipv6On ? ' (IPv4 + IPv6)' : '';

			if (previewEl) {
				if (!httpOn && !httpsOn) {
					previewEl.style.color = 'var(--error-color-high)';
					previewEl.style.fontWeight = '600';
					previewEl.textContent = '未启用任何协议（HTTP 与 HTTPS 至少需启用一项）';
				} else {
					previewEl.style.color = '';
					previewEl.style.fontWeight = '';
					var protoText;
					if (redirectOn) {
						protoText = 'http://' + host + ':' + httpPort + ' → https://' + host + ':' + httpsPort;
					} else {
						var parts = [];
						if (httpOn) parts.push('http://' + host + ':' + httpPort);
						if (httpsOn) parts.push('https://' + host + ':' + httpsPort);
						protoText = parts.join(' · ');
					}
					previewEl.textContent = protoText + suffix + ' · ' + scopeText;
				}
			}

			lanWarnBox.style.display = lanOnlyOn ? 'none' : '';
		}

		function populateCertChoices(certList, keepCertPath, keepKeyPath) {
			certs = Array.isArray(certList) ? certList : [];
			lastCertSig = certSig(certs);
			currentCertPath = keepCertPath || '';
			currentKeyPath = keepKeyPath || '';

			certChoiceOpt.keylist = [];
			certChoiceOpt.vallist = [];
			certChoiceOpt.value('', '-- 请选择 ACME 证书 --');

			var matched = '';
			certs.forEach(function(c, idx) {
				var optVal = 'idx:' + idx;
				certChoiceOpt.value(optVal, certLabel(c));
				if (currentCertPath && c.cert_path === currentCertPath && (!currentKeyPath || c.key_path === currentKeyPath))
					matched = optVal;
			});

			if (currentCertPath && !matched) {
				certChoiceOpt.value('current', '当前配置 (' + currentCertPath + ')');
				matched = 'current';
			}

			entryData.entry.cert_choice = matched;
		}

		function applyEntryToData(entry) {
			if (!entry || entry.ok === false) {
				loadError = '读取 LuCI 入口配置失败：' + ((entry && entry.error) || '未知错误');
				setBanner('danger', loadError);
				return false;
			}
			loadError = '';
			setBanner('', '');
			var e = entryData.entry;
			e.listen_ip = entry.listen_ip ? String(entry.listen_ip) : '';
			e.ipv6 = entry.ipv6 ? '1' : '0';
			e.http_enabled = entry.http_enabled !== false ? '1' : '0';
			e.http_port = String(entry.http_port || 80);
			e.https_enabled = entry.https_enabled ? '1' : '0';
			e.https_port = String(entry.https_port || 443);
			e.lan_only = entry.lan_only !== false ? '1' : '0';
			populateCertChoices(certs, entry.cert_path || '', entry.key_path || '');
			e.redirect_https = (entry.redirect_https && e.http_enabled === '1' && e.https_enabled === '1') ? '1' : '0';
			return true;
		}

		function syncLiveUI() {
			updatePreview();
			updateCertMeta();
		}

		function renderMap() {
			return map.render().then(function(mapNode) {
				stripNestedMapStyle(mapNode);
				dom.content(mapHost, [ mapNode ]);
				syncLiveUI();
				return node;
			});
		}

		function refresh(newEntry, newCerts) {
			if (Array.isArray(newCerts))
				populateCertChoices(newCerts, currentCertPath, currentKeyPath);
			if (newEntry)
				applyEntryToData(newEntry);
			return renderMap();
		}

		function refreshCertsOnly(certList) {
			if (!Array.isArray(certList)) return;
			if (certSig(certList) === lastCertSig) return;
			var selCert = findCertByChoice(liveVal('cert_choice'));
			var keepCert = selCert ? selCert.cert_path : currentCertPath;
			var keepKey = selCert ? selCert.key_path : currentKeyPath;
			populateCertChoices(certList, keepCert, keepKey);
			return renderMap();
		}

		function fetchAndReload() {
			if (busy) return Promise.resolve();
			busy = true;
			saveBtn.disabled = true;
			reloadBtn.disabled = true;
			return Promise.all([
				callLuciEntryGet().catch(function(err) { return { ok: false, error: String(err) }; }),
				callListCerts().catch(function() { return { ok: false, certs: [] }; })
			]).then(function(res) {
				var entry = res[0];
				var certRes = res[1];
				var list = (certRes && Array.isArray(certRes.certs)) ? certRes.certs : [];
				populateCertChoices(list, (entry && entry.cert_path) || currentCertPath, (entry && entry.key_path) || currentKeyPath);
				applyEntryToData(entry);
				return renderMap().then(function() {
					onUpdated(entry, list);
				});
			}).finally(function() {
				busy = false;
				saveBtn.disabled = false;
				reloadBtn.disabled = false;
			});
		}

		function submit() {
			if (busy) return;
			setBanner('', '');
			return map.save(null, true).then(function() {
				var d = entryData.entry;
				var listenIP = String(d.listen_ip || '').trim();
				var httpEnabled = d.http_enabled === '1';
				var httpsEnabled = d.https_enabled === '1';
				var httpPort = parsePort(d.http_port);
				var httpsPort = parsePort(d.https_port);

				if (!isValidListenIP(listenIP)) {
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
					var choice = String(d.cert_choice || '');
					var sel = findCertByChoice(choice);
					if (sel) {
						certPath = sel.cert_path || '';
						keyPath = sel.key_path || '';
					} else if (choice === 'current') {
						certPath = currentCertPath;
						keyPath = currentKeyPath;
					}
					if (!certPath || !keyPath) {
						setBanner('danger', '启用 HTTPS 时必须选择一个有效的 ACME 证书。');
						return;
					}
				}

				var payload = {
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
				saveBtn.disabled = true;
				reloadBtn.disabled = true;
				saveBtn.textContent = '应用中…';

				return callLuciEntrySet(payload).then(function(res) {
					if (!res || !res.ok) {
						var msg = (res && res.error) || '应用失败，已回滚 /etc/config/nginx。';
						setBanner('danger', 'LuCI 入口保存失败：' + msg);
						ui.addNotification(null, E('p', 'LuCI 入口保存失败：' + msg), 'danger');
						return;
					}
					currentCertPath = certPath;
					currentKeyPath = keyPath;
					ui.addNotification(null, E('p', 'LuCI 入口已保存并生效。如修改了端口或协议，请使用新地址重新访问。'), 'info');
					onUpdated(res, certs);
					syncLiveUI();
				}).catch(function(err) {
					var msg = String(err);
					setBanner('danger', 'LuCI 入口保存异常：' + msg);
					ui.addNotification(null, E('p', 'LuCI 入口保存异常：' + msg), 'danger');
				}).finally(function() {
					busy = false;
					saveBtn.disabled = false;
					reloadBtn.disabled = false;
					saveBtn.textContent = '保存并应用 LuCI 入口';
				});
			}).catch(function(err) {
				setBanner('danger', (err && err.message) ? err.message : String(err));
			});
		}

		mapHost.addEventListener('input', syncLiveUI);
		mapHost.addEventListener('change', syncLiveUI);
		saveBtn.addEventListener('click', submit);
		reloadBtn.addEventListener('click', fetchAndReload);

		populateCertChoices(
			opts.initialCerts || [],
			(opts.initialEntry && opts.initialEntry.cert_path) || '',
			(opts.initialEntry && opts.initialEntry.key_path) || ''
		);
		applyEntryToData(opts.initialEntry || {});

		var actionBar = E('div', {
			'class': 'guardlab-luci-actions',
			style: 'background:var(--background-color-low);border-top:1px solid var(--border-color-medium);border-radius:0 0 3px 3px;padding:12px 16px;margin-top:12px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;'
		}, [
			E('span', { style: 'color:var(--text-color-medium);font-size:13px;' }, '独立保存至 /etc/config/nginx，不与防火墙或反代站点混提。'),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, [
				reloadBtn,
				saveBtn
			])
		]);

		var node = E('div', { 'class': 'guardlab-luci-entry' }, [
			bannerBox,
			lanWarnBox,
			mapHost,
			actionBar
		]);

		return {
			node: node,
			render: renderMap,
			refresh: refresh,
			refreshCerts: refreshCertsOnly
		};
	}
});

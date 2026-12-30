'use strict';
'require baseclass';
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
	if (val.indexOf(':') !== -1 && /^[0-9a-fA-F:]+$/.test(val))
		return true;
	return false;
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

function formRow(label, field, descr, id) {
	var children = [
		E('label', { 'class': 'cbi-value-title' }, label),
		E('div', { 'class': 'cbi-value-field' }, [
			field,
			descr ? E('div', { 'class': 'cbi-value-description' }, descr) : ''
		])
	];
	var attrs = { 'class': 'cbi-value' };
	if (id) attrs.id = id;
	return E('div', attrs, children);
}

function inlineCheck(checkbox, text) {
	return E('label', {
		style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer;font-weight:normal;'
	}, [
		checkbox,
		E('span', {}, text)
	]);
}

function previewRow(label, contentNode) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', style: 'width:28%;' }, label),
		E('td', { 'class': 'td left' }, [ contentNode ])
	]);
}

return baseclass.extend({
	createPanel: function(opts) {
		var callLuciEntrySet = opts.callLuciEntrySet;
		var callLuciEntryGet = opts.callLuciEntryGet;
		var callListCerts = opts.callListCerts;
		var onUpdated = opts.onUpdated || function() {};

		var certs = [];
		var busy = false;

		var bannerBox = E('div', { style: 'display:none;' });
		var lanWarnBox = E('div', { 'class': 'alert-message warning', style: 'display:none;' }, [
			E('p', {}, '警告：已关闭“仅限局域网访问”。LuCI 管理入口将允许来自局域网以外的访问，请确认防火墙策略与 HTTPS 证书配置安全。')
		]);
		var previewBox = E('span', { style: 'font-variant-numeric:tabular-nums;' });
		var policyBox = E('span', {});

		var listenIpInput = E('input', {
			type: 'text',
			'class': 'cbi-input-text',
			style: 'width:240px;max-width:100%;font-variant-numeric:tabular-nums;',
			placeholder: '留空监听全部地址，如 192.168.18.1'
		});
		var ipv6Check = E('input', { type: 'checkbox' });
		var httpCheck = E('input', { type: 'checkbox' });
		var httpPortInput = E('input', {
			type: 'number',
			'class': 'cbi-input-text',
			style: 'width:96px;font-variant-numeric:tabular-nums;',
			min: '1',
			max: '65535',
			placeholder: '80'
		});
		var httpsCheck = E('input', { type: 'checkbox' });
		var httpsPortInput = E('input', {
			type: 'number',
			'class': 'cbi-input-text',
			style: 'width:96px;font-variant-numeric:tabular-nums;',
			min: '1',
			max: '65535',
			placeholder: '443'
		});
		var certSelect = E('select', { 'class': 'cbi-input-select' });
		var certMetaBox = E('div', { 'class': 'cbi-value-description' });
		var redirectCheck = E('input', { type: 'checkbox' });
		var lanOnlyCheck = E('input', { type: 'checkbox' });

		var ipv6Row = formRow(
			'监听 IPv6',
			inlineCheck(ipv6Check, '同时监听 [::]（IPv6 全地址）'),
			null
		);
		var httpPortWrap = E('span', {
			style: 'display:inline-flex;align-items:center;gap:6px;'
		}, [
			E('span', { 'class': 'cbi-value-description', style: 'margin:0;' }, '端口'),
			httpPortInput
		]);
		var httpsPortWrap = E('span', {
			style: 'display:inline-flex;align-items:center;gap:6px;'
		}, [
			E('span', { 'class': 'cbi-value-description', style: 'margin:0;' }, '端口'),
			httpsPortInput
		]);
		var httpRow = formRow(
			'HTTP',
			E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:12px;' }, [
				inlineCheck(httpCheck, '启用 HTTP'),
				httpPortWrap
			]),
			'端口范围 1–65535，不可与 HTTPS 或反代站点端口冲突。'
		);
		var httpsRow = formRow(
			'HTTPS',
			E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:12px;' }, [
				inlineCheck(httpsCheck, '启用 HTTPS'),
				httpsPortWrap
			]),
			null
		);
		var certRow = formRow(
			'ACME 证书',
			E('div', {}, [ certSelect, certMetaBox ]),
			'仅读取 /etc/ssl/acme 元数据，不返回私钥内容。'
		);
		var redirectRow = formRow(
			'HTTP 跳转 HTTPS',
			inlineCheck(redirectCheck, '自动将 HTTP 请求 302 重定向至 HTTPS'),
			null
		);

		var saveBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-save'
		}, '保存并应用 LuCI 入口');
		var reloadBtn = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-neutral'
		}, '重新读取');

		var currentCertPath = '';
		var currentKeyPath = '';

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

		function findSelectedCert() {
			var v = certSelect.value;
			if (!v) return null;
			if (v.indexOf('idx:') === 0) {
				var idx = Number(v.slice(4));
				return certs[idx] || null;
			}
			return null;
		}

		function updateCertMeta() {
			var sel = findSelectedCert();
			if (sel) {
				certMetaBox.textContent = certMetaText(sel);
			} else if (certSelect.value === 'current' && currentCertPath) {
				certMetaBox.textContent = '当前路径: ' + currentCertPath;
			} else {
				certMetaBox.textContent = certs.length ? '' : '未在 /etc/ssl/acme 检测到可用 ACME 证书。';
			}
		}

		function rebuildCertSelect(certList, keepCertPath, keepKeyPath) {
			certs = Array.isArray(certList) ? certList : [];
			currentCertPath = keepCertPath || '';
			currentKeyPath = keepKeyPath || '';

			while (certSelect.firstChild)
				certSelect.removeChild(certSelect.firstChild);

			certSelect.appendChild(E('option', { value: '' }, '-- 请选择 ACME 证书 --'));

			var matched = '';
			certs.forEach(function(c, idx) {
				var optVal = 'idx:' + idx;
				certSelect.appendChild(E('option', { value: optVal }, certLabel(c)));
				if (currentCertPath && c.cert_path === currentCertPath && (!currentKeyPath || c.key_path === currentKeyPath))
					matched = optVal;
			});

			if (currentCertPath && !matched) {
				certSelect.appendChild(E('option', { value: 'current' }, '当前配置 (' + currentCertPath + ')'));
				matched = 'current';
			}

			certSelect.value = matched;
			updateCertMeta();
		}

		function updatePreview() {
			var ip = listenIpInput.value.trim();
			var host = !ip ? '*' : (ip.indexOf(':') !== -1 ? ('[' + ip + ']') : ip);
			var httpOn = !!httpCheck.checked;
			var httpsOn = !!httpsCheck.checked;
			var httpPort = String(httpPortInput.value || '').trim() || '?';
			var httpsPort = String(httpsPortInput.value || '').trim() || '?';
			var suffix = (!ip && ipv6Check.checked) ? ' (IPv4 + IPv6)' : '';

			if (!httpOn && !httpsOn) {
				previewBox.setAttribute('style', 'color:#c00;font-weight:600;');
				previewBox.textContent = '未启用任何协议（HTTP 与 HTTPS 至少需启用一项）';
			} else {
				previewBox.setAttribute('style', 'font-variant-numeric:tabular-nums;');
				if (httpOn && httpsOn && redirectCheck.checked) {
					previewBox.textContent = 'http://' + host + ':' + httpPort + ' → https://' + host + ':' + httpsPort + suffix;
				} else {
					var parts = [];
					if (httpOn) parts.push('http://' + host + ':' + httpPort);
					if (httpsOn) parts.push('https://' + host + ':' + httpsPort);
					previewBox.textContent = parts.join(' · ') + suffix;
				}
			}

			policyBox.textContent = lanOnlyCheck.checked
				? '仅限局域网（restrict_locally）'
				: '允许外部访问（已关闭 restrict_locally）';
		}

		function syncVisibility() {
			var hasListenIp = listenIpInput.value.trim() !== '';
			ipv6Row.style.display = hasListenIp ? 'none' : '';
			httpPortWrap.style.display = httpCheck.checked ? 'inline-flex' : 'none';
			httpPortInput.disabled = !httpCheck.checked;
			httpsPortWrap.style.display = httpsCheck.checked ? 'inline-flex' : 'none';
			httpsPortInput.disabled = !httpsCheck.checked;
			certRow.style.display = httpsCheck.checked ? '' : 'none';
			redirectRow.style.display = (httpCheck.checked && httpsCheck.checked) ? '' : 'none';
			if (!(httpCheck.checked && httpsCheck.checked))
				redirectCheck.checked = false;
			lanWarnBox.style.display = lanOnlyCheck.checked ? 'none' : '';
			updatePreview();
		}

		function applyEntry(entry) {
			if (!entry || entry.ok === false) {
				setBanner('danger', '读取 LuCI 入口配置失败：' + ((entry && entry.error) || '未知错误'));
				return;
			}
			setBanner('', '');
			listenIpInput.value = entry.listen_ip || '';
			ipv6Check.checked = !!entry.ipv6;
			httpCheck.checked = entry.http_enabled !== false;
			httpPortInput.value = entry.http_port || 80;
			httpsCheck.checked = !!entry.https_enabled;
			httpsPortInput.value = entry.https_port || 443;
			lanOnlyCheck.checked = entry.lan_only !== false;
			rebuildCertSelect(certs, entry.cert_path || '', entry.key_path || '');
			redirectCheck.checked = !!(entry.redirect_https && httpCheck.checked && httpsCheck.checked);
			syncVisibility();
		}

		function refresh(newEntry, newCerts) {
			if (Array.isArray(newCerts))
				rebuildCertSelect(newCerts, currentCertPath, currentKeyPath);
			if (newEntry)
				applyEntry(newEntry);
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
				rebuildCertSelect(list, entry && entry.cert_path || currentCertPath, entry && entry.key_path || currentKeyPath);
				applyEntry(entry);
				onUpdated(entry, list);
			}).finally(function() {
				busy = false;
				saveBtn.disabled = false;
				reloadBtn.disabled = false;
			});
		}

		function refreshCertsOnly(certList) {
			if (!Array.isArray(certList)) return;
			var selCert = findSelectedCert();
			var keepCert = selCert ? selCert.cert_path : currentCertPath;
			var keepKey = selCert ? selCert.key_path : currentKeyPath;
			rebuildCertSelect(certList, keepCert, keepKey);
		}

		function submit() {
			if (busy) return;
			var listenIP = listenIpInput.value.trim();
			var httpEnabled = !!httpCheck.checked;
			var httpsEnabled = !!httpsCheck.checked;
			var httpPort = parsePort(httpPortInput.value);
			var httpsPort = parsePort(httpsPortInput.value);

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
				var sel = findSelectedCert();
				if (sel) {
					certPath = sel.cert_path || '';
					keyPath = sel.key_path || '';
				} else if (certSelect.value === 'current') {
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
				ipv6: !listenIP && !!ipv6Check.checked,
				http_enabled: httpEnabled,
				http_port: httpEnabled ? httpPort : (isNaN(httpPort) ? 80 : httpPort),
				https_enabled: httpsEnabled,
				https_port: httpsEnabled ? httpsPort : (isNaN(httpsPort) ? 443 : httpsPort),
				cert_path: certPath,
				key_path: keyPath,
				redirect_https: !!(redirectCheck.checked && httpEnabled && httpsEnabled),
				lan_only: !!lanOnlyCheck.checked
			};

			busy = true;
			saveBtn.disabled = true;
			reloadBtn.disabled = true;
			saveBtn.textContent = '应用中…';
			setBanner('', '');

			callLuciEntrySet(payload).then(function(res) {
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
		}

		listenIpInput.addEventListener('input', syncVisibility);
		ipv6Check.addEventListener('change', updatePreview);
		httpCheck.addEventListener('change', syncVisibility);
		httpPortInput.addEventListener('input', updatePreview);
		httpsCheck.addEventListener('change', syncVisibility);
		httpsPortInput.addEventListener('input', updatePreview);
		redirectCheck.addEventListener('change', updatePreview);
		lanOnlyCheck.addEventListener('change', syncVisibility);
		certSelect.addEventListener('change', updateCertMeta);
		saveBtn.addEventListener('click', submit);
		reloadBtn.addEventListener('click', fetchAndReload);

		rebuildCertSelect(opts.initialCerts || [], opts.initialEntry && opts.initialEntry.cert_path || '', opts.initialEntry && opts.initialEntry.key_path || '');
		applyEntry(opts.initialEntry || {});

		var headerSection = E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [
			E('h3', { style: 'margin-top:0;' }, 'LuCI 管理入口'),
			E('div', { 'class': 'cbi-section-descr' }, '管理 Nginx 的 _lan 监听配置，保存前自动执行 nginx -t 校验并在失败时回滚。'),
			bannerBox,
			lanWarnBox,
			E('table', { 'class': 'table', style: 'margin-bottom:0;' }, [
				previewRow('生效入口预览', previewBox),
				previewRow('访问策略', policyBox)
			])
		]);

		var listenSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, '监听与访问控制'),
			E('div', { 'class': 'cbi-section-node' }, [
				formRow('监听 IP', listenIpInput, '留空监听全部地址；修改后请确认仍可访问管理界面。'),
				ipv6Row,
				formRow('仅限局域网访问', inlineCheck(lanOnlyCheck, '启用 restrict_locally，仅允许局域网访问（推荐）'), null)
			])
		]);

		var protoSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, '协议与端口'),
			E('div', { 'class': 'cbi-section-node' }, [
				httpRow,
				httpsRow,
				certRow,
				redirectRow
			])
		]);

		var actionBar = E('div', {
			style: 'display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-top:14px;padding-top:12px;border-top:1px solid rgba(128,128,128,0.22);'
		}, [
			E('span', { 'class': 'cbi-value-description', style: 'margin:0;' }, '独立提交至 /etc/config/nginx，避免与防火墙或反代站点混提。'),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, [
				reloadBtn,
				saveBtn
			])
		]);

		var node = E('div', { 'class': 'guardlab-luci-entry' }, [
			headerSection,
			listenSection,
			protoSection,
			actionBar
		]);

		return {
			node: node,
			refresh: refresh,
			refreshCerts: refreshCertsOnly
		};
	}
});

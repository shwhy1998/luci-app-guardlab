'use strict';
'require baseclass';
'require form';
'require uci';
'require ui';
'require dom';

var PROBE_PATH_RE = /^\/[A-Za-z0-9._\/-]+$/;
var MONO_STYLE = 'font-variant-numeric:tabular-nums;';

var SOURCE_BADGES = {
	scan: '防扫',
	nginx: 'Nginx联动',
	manual: '手动'
};

var REASON_TEXT = {
	probe: '探测命中',
	burst: '异常突发',
	manual: '手动封禁'
};

function fmtTimeout(sec) {
	sec = Number(sec || 0);
	if (sec <= 0) return '-';
	var h = Math.floor(sec / 3600);
	var m = Math.floor((sec % 3600) / 60);
	var s = sec % 60;
	if (h > 0) return h + ' 小时 ' + m + ' 分';
	if (m > 0) return m + ' 分 ' + s + ' 秒';
	return s + ' 秒';
}

function isValidIP(raw) {
	var s = String(raw || '').trim();
	if (!s || s.indexOf('%') !== -1 || /\s/.test(s)) return false;
	if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(s)) {
		return s.split('.').every(function(part) {
			var n = Number(part);
			return n >= 0 && n <= 255 && String(n) === part;
		});
	}
	return s.indexOf(':') !== -1 && /^[0-9a-fA-F:]+$/.test(s);
}

function formatReasonSite(item) {
	var parts = [];
	if (item.reason)
		parts.push(REASON_TEXT[item.reason] || item.reason);
	else if (item.source === 'scan')
		parts.push('防扫描');
	if (item.site) {
		parts.push(item.port ? (item.site + ':' + item.port) : item.site);
	}
	return parts.length ? parts.join(' · ') : '-';
}

return baseclass.extend({
	createPanel: function(opts) {
		var callBan = opts.callBan;
		var callUnban = opts.callUnban;
		var callBanPermanent = opts.callBanPermanent;
		var onRefresh = opts.onRefresh;

		var dynBox = E('div');
		var lastEntries = Array.isArray(opts.initialEntries) ? opts.initialEntries : [];
		var dynPage = 1;
		var PAGE_SIZE = 10;

		var banIpInput = E('input', {
			type: 'text',
			'class': 'cbi-input-text',
			placeholder: '输入 IPv4 或 IPv6',
			style: 'min-width:200px;'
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
			click: function() {
				var ip = banIpInput.value.trim();
				var timeout = Number(banDurationSelect.value || 3600);
				if (!isValidIP(ip)) {
					ui.addNotification(null, E('p', '请输入合法的 IPv4 或 IPv6 地址。'), 'danger');
					return;
				}
				banBtn.disabled = true;
				callBan(ip, timeout).then(function(res) {
					if (res && res.ok) {
						banIpInput.value = '';
						ui.addNotification(null, E('p', '已临时封禁 ' + ip + (res.warning ? ('（' + res.warning + '）') : '')), res.warning ? 'warning' : 'info');
						return onRefresh();
					}
					ui.addNotification(null, E('p', '封禁失败：' + ((res && res.error) || '未知错误')), 'danger');
				}).catch(function(err) {
					ui.addNotification(null, E('p', '封禁异常：' + String(err)), 'danger');
				}).finally(function() {
					banBtn.disabled = false;
				});
			}
		}, '手动封禁');

		var manualSection = E('div', { 'class': 'cbi-section', style: 'margin-top:0;' }, [
			E('h3', { style: 'margin-top:0;' }, '活跃动态封禁'),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px;' }, [
				banIpInput,
				banDurationSelect,
				banBtn
			]),
			dynBox
		]);

		function renderDynamic(entries) {
			entries = Array.isArray(entries) ? entries : [];
			lastEntries = entries;
			var totalPages = Math.max(1, Math.ceil(entries.length / PAGE_SIZE));
			if (dynPage > totalPages) dynPage = totalPages;
			var start = (dynPage - 1) * PAGE_SIZE;
			var slice = entries.slice(start, start + PAGE_SIZE);

			if (!entries.length) {
				dom.content(dynBox, [ E('p', { 'class': 'cbi-section-descr' }, '当前无动态封禁记录（共 0 条）。') ]);
				return;
			}

			var tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, 'IP'),
					E('th', { 'class': 'th' }, '国家/地区'),
					E('th', { 'class': 'th' }, '来源'),
					E('th', { 'class': 'th' }, '原因 / 站点'),
					E('th', { 'class': 'th' }, '剩余时长'),
					E('th', { 'class': 'th right' }, '操作')
				])
			].concat(slice.map(function(item) {
				var sourceText = SOURCE_BADGES[item.source] || item.source || '防扫';
				var unbanBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-neutral',
					click: function() {
						unbanBtn.disabled = true;
						permBtn.disabled = true;
						callUnban(item.ip).then(function(res) {
							if (res && res.ok)
								ui.addNotification(null, E('p', '已解封 ' + item.ip), 'info');
							else
								ui.addNotification(null, E('p', '解封失败：' + ((res && res.error) || '未知错误')), 'danger');
							return onRefresh();
						}).catch(function(err) {
							ui.addNotification(null, E('p', '解封异常：' + String(err)), 'danger');
							unbanBtn.disabled = false;
							permBtn.disabled = false;
						});
					}
				}, '解封');

				var permBtn = E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-remove',
					style: 'margin-left:6px;',
					click: function() {
						unbanBtn.disabled = true;
						permBtn.disabled = true;
						callBanPermanent(item.ip).then(function(res) {
							if (res && res.ok && res.warning)
								ui.addNotification(null, E('p', res.warning), 'warning');
							else if (res && res.ok)
								ui.addNotification(null, E('p', '已将 ' + item.ip + ' 加入永久黑名单'), 'info');
							else
								ui.addNotification(null, E('p', '拉黑失败：' + ((res && res.error) || '未知错误')), 'danger');
							return onRefresh();
						}).catch(function(err) {
							ui.addNotification(null, E('p', '拉黑异常：' + String(err)), 'danger');
							unbanBtn.disabled = false;
							permBtn.disabled = false;
						});
					}
				}, '永久拉黑');

				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', style: MONO_STYLE }, item.ip),
					E('td', { 'class': 'td' }, item.country || '未知'),
					E('td', { 'class': 'td' }, E('span', { 'class': 'label' }, sourceText)),
					E('td', { 'class': 'td' }, formatReasonSite(item)),
					E('td', { 'class': 'td', style: MONO_STYLE }, fmtTimeout(item.expires_sec)),
					E('td', { 'class': 'td right' }, [ unbanBtn, permBtn ])
				]);
			})));

			var children = [
				E('div', { 'class': 'cbi-section-descr' }, '共 ' + entries.length + ' 个动态封禁 IP。'),
				tbl
			];
			if (totalPages > 1) {
				children.push(E('div', { style: 'margin-top:10px;display:flex;align-items:center;gap:10px;' }, [
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-neutral',
						disabled: dynPage <= 1 ? 'disabled' : null,
						click: function() { if (dynPage > 1) { dynPage--; renderDynamic(lastEntries); } }
					}, '上一页'),
					E('span', { style: MONO_STYLE }, '第 ' + dynPage + ' / ' + totalPages + ' 页'),
					E('button', {
						type: 'button',
						'class': 'cbi-button cbi-button-neutral',
						disabled: dynPage >= totalPages ? 'disabled' : null,
						click: function() { if (dynPage < totalPages) { dynPage++; renderDynamic(lastEntries); } }
					}, '下一页')
				]));
			}
			dom.content(dynBox, children);
		}

		// Linkage NamedSection: check existence after uci.load('guardlab') has finished
		var hasLinkage = uci.sections('guardlab', 'linkage').some(function(sec) {
			return sec['.name'] === 'linkage';
		});

		var linkageMap = null;
		var missingNotice = null;
		if (hasLinkage) {
			linkageMap = new form.Map('guardlab');
			var ls = linkageMap.section(form.NamedSection, 'linkage', 'linkage', 'Nginx 联动封禁策略',
				'监控 Nginx 安全事件并在命中探测路径或异常状态突发时写入独立封禁集合；修改后点击底部“保存并应用”生效。');
			ls.addremove = false;
			ls.anonymous = false;

			var o;
			o = ls.option(form.Flag, 'enabled', '启用联动封禁',
				'防火墙停用时自动切换为“仅观察”模式，仅记录命中不执行封禁。');
			o.default = '1';
			o.rmempty = false;

			o = ls.option(form.Flag, 'probe_enabled', '敏感探测封禁',
				'命中 /.env、/.git、/wp-login.php 或下方额外路径时计入统计。');
			o.depends('enabled', '1');
			o.retain = true;
			o.default = '1';
			o.rmempty = false;

			o = ls.option(form.Value, 'probe_threshold', '探测触发阈值（次）');
			o.depends({ enabled: '1', probe_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(1,20)';
			o.default = '2';

			o = ls.option(form.Value, 'probe_window', '探测统计窗口（秒）');
			o.depends({ enabled: '1', probe_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(10,600)';
			o.default = '60';

			o = ls.option(form.Value, 'probe_ban_timeout', '探测封禁时长（秒）');
			o.depends({ enabled: '1', probe_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(60,604800)';
			o.default = '3600';

			o = ls.option(form.DynamicList, 'extra_probe_paths', '额外敏感探测路径',
				'以 / 开头（例如 /backup.zip、/secret/），保存后自动写入 Nginx 规则。');
			o.depends({ enabled: '1', probe_enabled: '1' });
			o.retain = true;
			o.placeholder = '/backup.zip';
			o.validate = function(section_id, value) {
				var list = Array.isArray(value) ? value : (value ? [ value ] : []);
				for (var i = 0; i < list.length; i++) {
					var p = String(list[i] || '').trim();
					if (!p) continue;
					if (p.length > 128 || !PROBE_PATH_RE.test(p) || p.indexOf('..') !== -1 || p.indexOf('//') !== -1)
						return '探测路径格式无效：' + p;
				}
				return true;
			};

			o = ls.option(form.Flag, 'burst_enabled', '异常状态突发封禁',
				'同一来源在窗口内累计命中指定 HTTP 状态码超过阈值时自动封禁。');
			o.depends('enabled', '1');
			o.retain = true;
			o.default = '1';
			o.rmempty = false;

			o = ls.option(form.MultiValue, 'burst_statuses', '触发状态码');
			o.depends({ enabled: '1', burst_enabled: '1' });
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
				var masterOn = this.section.formvalue(section_id, 'enabled');
				var burstOn = this.section.formvalue(section_id, 'burst_enabled');
				if (masterOn !== '1' || burstOn !== '1') return true;
				var list = Array.isArray(value)
					? value
					: (typeof value === 'string' && value.trim() !== '' ? value.trim().split(/\s+/) : []);
				if (!list.length)
					return '启用异常突发封禁时至少需选择一个状态码。';
				return true;
			};

			o = ls.option(form.Value, 'burst_threshold', '突发触发阈值（次）');
			o.depends({ enabled: '1', burst_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(5,1000)';
			o.default = '20';

			o = ls.option(form.Value, 'burst_window', '突发统计窗口（秒）');
			o.depends({ enabled: '1', burst_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(10,600)';
			o.default = '60';

			o = ls.option(form.Value, 'burst_ban_timeout', '突发封禁时长（秒）');
			o.depends({ enabled: '1', burst_enabled: '1' });
			o.retain = true;
			o.datatype = 'range(60,604800)';
			o.default = '3600';
		} else {
			missingNotice = E('div', { 'class': 'alert-message warning' }, [
				E('p', {}, '当前配置缺少 linkage 联动配置段（可能来自未迁移的 V1 配置）。请升级或重新初始化 GuardLab 配置后再调整联动策略。')
			]);
		}

		renderDynamic(lastEntries);

		return {
			manualSection: manualSection,
			linkageMap: linkageMap,
			missingNotice: missingNotice,
			renderDynamic: renderDynamic
		};
	}
});

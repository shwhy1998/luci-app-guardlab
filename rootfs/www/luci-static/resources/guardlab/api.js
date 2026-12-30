'use strict';
'require baseclass';
'require rpc';

var MONO_STYLE = 'font-variant-numeric:tabular-nums;';
var WRAP_STYLE = 'overflow-wrap:anywhere;word-break:break-word;';

var callStatus = rpc.declare({
	object: 'luci.guardlab',
	method: 'status',
	expect: {}
});

var callFeeds = rpc.declare({
	object: 'luci.guardlab',
	method: 'feeds',
	expect: {}
});

var callSites = rpc.declare({
	object: 'luci.guardlab',
	method: 'sites',
	expect: {}
});

var callCerts = rpc.declare({
	object: 'luci.guardlab',
	method: 'certs',
	expect: {}
});

var callEntryGet = rpc.declare({
	object: 'luci.guardlab',
	method: 'entry_get',
	expect: {}
});

var callBansRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'bans',
	params: [ 'search', 'source', 'site', 'sort', 'order', 'page', 'page_size' ],
	expect: {}
});

var callEventsRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'events',
	params: [ 'kind', 'source', 'limit' ],
	expect: {}
});

var callReloadRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'reload',
	params: [ 'module' ],
	expect: {}
});

var callSync = rpc.declare({
	object: 'luci.guardlab',
	method: 'sync',
	expect: {}
});

var callEntryApplyRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'entry_apply',
	params: [
		'base_version',
		'listen_ip',
		'ipv6',
		'http_enabled',
		'http_port',
		'https_enabled',
		'https_port',
		'cert_path',
		'key_path',
		'redirect_https',
		'lan_only'
	],
	expect: {}
});

var callEntryConfirmRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'entry_confirm',
	params: [ 'tx_id', 'proof' ],
	expect: {}
});

var callEntryRollbackRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'entry_rollback',
	params: [ 'tx_id' ],
	expect: {}
});

var callBanRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'ban',
	params: [ 'ip', 'timeout' ],
	expect: {}
});

var callUnbanRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'unban',
	params: [ 'ip' ],
	expect: {}
});

var callBanPermanentRaw = rpc.declare({
	object: 'luci.guardlab',
	method: 'ban_permanent',
	params: [ 'ip' ],
	expect: {}
});

var ERROR_MESSAGES = {
	ENTRY_PENDING: '管理入口存在待确认的变更，请先确认或取消后再操作',
	STALE_CONFIG: '配置已被其他操作更新，请刷新后重试',
	UNSUPPORTED_NGINX_CONFIG: '检测到无法无损解析的 Nginx 自定义配置，已拒绝修改',
	UNSUPPORTED_LEGACY_CONFIG: '检测到不受支持的旧版配置格式，请先清理后再启用 V2',
	PORT_CONFLICT: '监听端口存在冲突，请修改后重试',
	PORT_CONFLICT_LUCI: '站点端口与 LuCI 管理入口端口冲突',
	PORT_CONFLICT_SITE: '管理入口端口与已启用的反向代理站点端口冲突',
	TLS_MISMATCH: '同一共享监听端口的 TLS 设置或证书配置不一致',
	DOMAIN_CONFLICT: '同一监听端口下存在重复的域名配置',
	INVALID_DOMAIN: '域名格式无效',
	INVALID_UPSTREAM: '上游服务地址格式无效',
	INVALID_CIDR: 'IP 或 CIDR 网段格式无效',
	INVALID_PATH: '文件路径格式无效或包含非法字符',
	INVALID_CERT: '证书或私钥文件无效、已过期或与私钥不匹配',
	INVALID_LIMIT: '限流参数超出允许范围',
	INVALID_TIMEOUT: '超时或封禁时长参数无效',
	INVALID_BODY_SIZE: '请求体大小限制格式无效',
	INVALID_LISTEN_IP: '监听 IP 地址格式无效',
	MISSING_ALLOWLIST: '仅白名单模式必须至少填写一条有效的允许网段',
	UNMANAGED_FILE_CONFLICT: '检测到同名非受管配置文件，已停止覆盖以防破坏外部配置',
	LEGACY_FILES_PRESENT: '检测到旧版 GuardLab 残留文件，请先清理后再操作',
	WATCHDOG_START_FAILED: '管理入口恢复守护任务启动失败，已中止切换',
	ROLLBACK_FAILED: '配置自动回滚失败，请检查设备恢复状态',
	RESTORE_FAILED: '备份配置恢复失败，请人工核对配置文件',
	TEST_FAILED: '配置预检未通过',
	RELOAD_FAILED: '服务重载失败',
	VERIFY_FAILED: '新配置生效核验失败',
	PROTECTED_ADDRESS: '目标地址属于受保护地址（回环/内网/WAN/链路本地），禁止封禁',
	CONFLICT_ALLOWLIST: '目标地址命中永久白名单，请先处理白名单冲突',
	UNCOMMITTED_UCI_CHANGES: '存在尚未提交的 GuardLab 配置草稿，请先提交或重置后再执行',
	COMMAND_FAILED: '后台命令执行失败',
	CSRF_INVALID: '会话安全令牌无效，请刷新页面后重试',
	METHOD_NOT_ALLOWED: '请求方法不被允许',
	FORBIDDEN: '当前会话权限不足，无法执行此操作',
	INSUFFICIENT_MEMORY: '可用内存不足，已保留当前运行规则并中止本次更新',

	CERT_EXPIRED: '所选证书已过期',
	NO_PENDING_TX: '当前没有待确认的管理入口事务',
	TX_EXPIRED: '管理入口确认已超时，设备将自动恢复旧入口',
	TX_MISMATCH: '事务标识与当前待确认变更不匹配',
	TX_NOT_PENDING: '该入口事务已结束，无法重复处理',
	INVALID_PROOF: '确认凭据无效，请通过新管理入口登录后重试',
	UNTRUSTED_PROOF_CONTEXT: '无法验证当前请求是否来自新管理入口，已拒绝确认',
	MISSING_SESSION: '缺少有效登录会话，请重新登录后确认',
	LISTENER_MISMATCH: '当前访问端口与新入口配置不一致，请从新地址访问后确认',
	SERVER_ADDR_MISMATCH: '当前访问地址与新入口监听地址不匹配',
	LAN_ONLY_VIOLATION: '仅局域网入口拒绝来自非本地网段的确认请求',
	LOCK_FAILED: '系统忙，获取配置操作锁失败，请稍后重试',
	NGINX_READ_FAILED: '读取系统 Nginx 配置失败',
	NGINX_WRITE_FAILED: '写入系统 Nginx 配置失败',
	NGINX_TEST_FAILED: 'Nginx 配置语法预检失败',
	NGINX_RELOAD_FAILED: '系统 Nginx 重载失败',
	LISTENER_VERIFY_FAILED: '管理入口新监听地址核验未通过',
	FIREWALL_APPLY_FAILED: '入站防护规则应用失败',
	FIREWALL_STOP_FAILED: '入站防护停用失败',
	NGINX_APPLY_FAILED: '反向代理配置应用失败',
	WATCH_RELOAD_FAILED: '联动引擎重载失败',
	CRON_SYNC_FAILED: '定时同步任务更新失败',
	LUCI_ENTRY_READ_FAILED: '读取管理入口状态失败',
	INVALID_ARGUMENT: '请求参数无效',
	UNAVAILABLE: '服务或状态当前不可用'
};

function translateError(code, fallback) {
	var rawCode = code;
	var fb = fallback;
	if (rawCode && typeof rawCode === 'object') {
		fb = fb || rawCode.message || rawCode.error;
		rawCode = rawCode.error_code || rawCode.code || rawCode.error;
	}
	var key = String(rawCode == null ? '' : rawCode).trim();
	if (key && Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, key))
		return ERROR_MESSAGES[key];
	var upper = key.toUpperCase();
	if (upper && Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, upper))
		return ERROR_MESSAGES[upper];
	if (fb != null && String(fb).trim() !== '')
		return String(fb).trim();
	return key || '未知错误';
}

function createReqGuard() {
	var seqs = {};
	return {
		next: function(key) {
			var k = String(key == null ? 'default' : key);
			seqs[k] = (seqs[k] || 0) + 1;
			return seqs[k];
		},
		isLatest: function(key, seq) {
			var k = String(key == null ? 'default' : key);
			return seqs[k] === seq;
		},
		reset: function(key) {
			if (key == null) {
				seqs = {};
				return;
			}
			delete seqs[String(key)];
		}
	};
}

function pad2(n) {
	return n < 10 ? '0' + n : String(n);
}

function formatDateObj(d) {
	return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) +
		' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
}

function fmtNum(n) {
	if (n == null || n === '') return '—';
	var num = Number(n);
	if (!isFinite(num)) return '—';
	return num.toLocaleString('en-US');
}

function fmtBytes(n) {
	if (n == null || n === '') return '—';
	var num = Number(n);
	if (!isFinite(num)) return '—';
	if (num < 0) num = 0;
	if (num < 1024) return num + ' B';
	if (num < 1048576) return (num / 1024).toFixed(1) + ' KiB';
	if (num < 1073741824) return (num / 1048576).toFixed(2) + ' MiB';
	return (num / 1073741824).toFixed(2) + ' GiB';
}

function fmtDuration(sec) {
	if (sec == null || sec === '') return '—';
	var s = Math.floor(Number(sec));
	if (!isFinite(s)) return '—';
	if (s <= 0) return '0 秒';
	var days = Math.floor(s / 86400);
	var hours = Math.floor((s % 86400) / 3600);
	var mins = Math.floor((s % 3600) / 60);
	var rem = s % 60;
	var parts = [];
	if (days > 0) parts.push(days + ' 天');
	if (hours > 0) parts.push(hours + ' 小时');
	if (mins > 0) parts.push(mins + ' 分');
	if (rem > 0 || !parts.length) parts.push(rem + ' 秒');
	return parts.join(' ');
}

function fmtEpoch(sec) {
	if (sec == null || sec === '') return '—';
	var n = Number(sec);
	if (!isFinite(n) || n <= 0) return '—';
	var ms = n > 1e12 ? n : n * 1000;
	var d = new Date(ms);
	if (isNaN(d.getTime())) return '—';
	return formatDateObj(d);
}

function fmtTime(val) {
	if (val == null || val === '') return '—';
	if (typeof val === 'number')
		return fmtEpoch(val);
	var s = String(val).trim();
	if (!s) return '—';
	if (/^\d+$/.test(s))
		return fmtEpoch(Number(s));
	var parsed = Date.parse(s);
	if (!isNaN(parsed))
		return formatDateObj(new Date(parsed));
	return s;
}

var CERT_STATUS_TEXT = {
	valid: '有效',
	expiring_soon: '即将过期',
	expired: '已过期',
	not_yet_valid: '尚未生效',
	key_mismatch: '密钥不匹配',
	domain_mismatch: '域名未覆盖',
	unreadable: '不可读取'
};

function certStatusText(status) {
	var key = String(status == null ? '' : status).trim().toLowerCase();
	return CERT_STATUS_TEXT[key] || '未知';
}

function certLabel(cert) {
	if (!cert || typeof cert !== 'object') return '';
	var base = cert.name || cert.cert_path || '未命名证书';
	var parts = [];
	if (cert.common_name && cert.common_name !== cert.name)
		parts.push(cert.common_name);
	if (typeof cert.days_left === 'number' && !cert.expired && !cert.not_yet_valid)
		parts.push('剩余 ' + cert.days_left + ' 天');
	if (cert.status && cert.status !== 'valid') {
		parts.push(certStatusText(cert.status));
	} else {
		if (cert.expired) parts.push('已过期');
		if (cert.not_yet_valid) parts.push('尚未生效');
		if (cert.key_match === false) parts.push('密钥不匹配');
		if (cert.expiring_soon) parts.push('即将过期');
	}
	return parts.length ? (base + ' (' + parts.join(', ') + ')') : base;
}

function entrySummary(entry) {
	if (!entry || typeof entry !== 'object') return '未知';
	var httpOn = !!entry.http_enabled;
	var httpsOn = !!entry.https_enabled;
	var httpPort = entry.http_port || 80;
	var httpsPort = entry.https_port || 443;
	var parts = [];

	if (httpOn && httpsOn && entry.redirect_https) {
		parts.push('HTTP:' + httpPort + ' → HTTPS:' + httpsPort);
	} else {
		if (httpOn) parts.push('HTTP:' + httpPort);
		if (httpsOn) parts.push('HTTPS:' + httpsPort);
	}
	if (!parts.length)
		parts.push('未启用');
	if (entry.listen_ip)
		parts.push(String(entry.listen_ip));
	if (entry.ipv6)
		parts.push('IPv6');
	parts.push(entry.lan_only === false ? '非仅局域网' : '仅局域网');
	return parts.join(' · ');
}

function kvRow(label, content) {
	var cells = Array.isArray(content) ? content : [ content ];
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', style: 'width:28%;' }, label),
		E('td', { 'class': 'td left' }, cells)
	]);
}

function toArray(val) {
	if (Array.isArray(val)) return val;
	if (val == null || val === '') return [];
	return [ val ];
}

function isValidIPv4(s) {
	if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(s)) return false;
	var parts = s.split('.');
	for (var i = 0; i < parts.length; i++) {
		var p = parts[i];
		if (p.length > 1 && p.charAt(0) === '0') return false;
		var n = Number(p);
		if (n < 0 || n > 255) return false;
	}
	return true;
}

function isValidIPv6(s) {
	if (!s || s.indexOf(':') === -1 || s.indexOf('%') !== -1 || /\s/.test(s))
		return false;
	var dblParts = s.split('::');
	if (dblParts.length > 2) return false;

	var countGroups = function(segment, allowTrailingV4) {
		if (!segment) return 0;
		var items = segment.split(':');
		var count = 0;
		for (var i = 0; i < items.length; i++) {
			var g = items[i];
			if (!g) return -1;
			if (i === items.length - 1 && allowTrailingV4 && g.indexOf('.') !== -1) {
				if (!isValidIPv4(g)) return -1;
				count += 2;
			} else {
				if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return -1;
				count += 1;
			}
		}
		return count;
	};

	if (dblParts.length === 1) {
		return countGroups(dblParts[0], true) === 8;
	}
	var leftCount = countGroups(dblParts[0], false);
	var rightCount = countGroups(dblParts[1], true);
	if (leftCount < 0 || rightCount < 0) return false;
	return (leftCount + rightCount) < 8;
}

function isValidIP(raw) {
	var s = String(raw == null ? '' : raw).trim();
	if (!s || s.indexOf('/') !== -1) return false;
	return isValidIPv4(s) || isValidIPv6(s);
}

function isValidCIDROrIP(raw) {
	var s = String(raw == null ? '' : raw).trim();
	if (!s) return false;
	var slashIdx = s.indexOf('/');
	if (slashIdx === -1)
		return isValidIP(s);
	if (s.indexOf('/', slashIdx + 1) !== -1)
		return false;
	var ip = s.slice(0, slashIdx);
	var prefixStr = s.slice(slashIdx + 1);
	if (!/^\d+$/.test(prefixStr)) return false;
	var prefix = Number(prefixStr);
	if (isValidIPv4(ip))
		return prefix >= 0 && prefix <= 32;
	if (isValidIPv6(ip))
		return prefix >= 0 && prefix <= 128;
	return false;
}

function parsePort(raw) {
	var s = String(raw == null ? '' : raw).trim();
	if (!/^\d+$/.test(s)) return NaN;
	var n = Number(s);
	return (n >= 1 && n <= 65535) ? n : NaN;
}

return baseclass.extend({
	MONO_STYLE: MONO_STYLE,
	WRAP_STYLE: WRAP_STYLE,
	ERROR_MESSAGES: ERROR_MESSAGES,

	callStatus: callStatus,
	callFeeds: callFeeds,
	callSites: callSites,
	callCerts: callCerts,
	callEntryGet: callEntryGet,
	callSync: callSync,

	callBans: function(opts, source, site, sort, order, page, pageSize) {
		if (opts && typeof opts === 'object' && !Array.isArray(opts)) {
			return callBansRaw(
				opts.search != null ? opts.search : '',
				opts.source || 'all',
				opts.site || '',
				opts.sort || 'expires',
				opts.order || 'desc',
				opts.page != null ? opts.page : 1,
				opts.page_size != null ? opts.page_size : 20
			);
		}
		return callBansRaw(opts, source, site, sort, order, page, pageSize);
	},

	callEvents: function(opts, source, limit) {
		if (opts && typeof opts === 'object' && !Array.isArray(opts)) {
			return callEventsRaw(
				opts.kind || 'logs',
				opts.source || 'all',
				opts.limit != null ? opts.limit : 200
			);
		}
		return callEventsRaw(opts, source, limit);
	},

	callReload: function(mod) {
		if (mod && typeof mod === 'object')
			return callReloadRaw(mod.module || 'all');
		return callReloadRaw(mod || 'all');
	},

	callEntryApply: function(payload, listenIP, ipv6, httpEnabled, httpPort, httpsEnabled, httpsPort, certPath, keyPath, redirectHttps, lanOnly) {
		if (payload && typeof payload === 'object') {
			return callEntryApplyRaw(
				payload.base_version || '',
				payload.listen_ip || '',
				!!payload.ipv6,
				payload.http_enabled !== false,
				payload.http_port != null ? payload.http_port : 80,
				!!payload.https_enabled,
				payload.https_port != null ? payload.https_port : 443,
				payload.cert_path || '',
				payload.key_path || '',
				!!payload.redirect_https,
				payload.lan_only !== false
			);
		}
		return callEntryApplyRaw(payload, listenIP, ipv6, httpEnabled, httpPort, httpsEnabled, httpsPort, certPath, keyPath, redirectHttps, lanOnly);
	},

	callEntryConfirm: function(txId, proof) {
		if (txId && typeof txId === 'object')
			return callEntryConfirmRaw(txId.tx_id || '', txId.proof || '');
		return callEntryConfirmRaw(txId, proof);
	},

	callEntryRollback: function(txId) {
		if (txId && typeof txId === 'object')
			return callEntryRollbackRaw(txId.tx_id || '');
		return callEntryRollbackRaw(txId);
	},

	callBan: function(ip, timeout) {
		if (ip && typeof ip === 'object')
			return callBanRaw(ip.ip || '', ip.timeout != null ? ip.timeout : 3600);
		return callBanRaw(ip, timeout != null ? timeout : 3600);
	},

	callUnban: function(ip) {
		if (ip && typeof ip === 'object')
			return callUnbanRaw(ip.ip || '');
		return callUnbanRaw(ip);
	},

	callBanPermanent: function(ip) {
		if (ip && typeof ip === 'object')
			return callBanPermanentRaw(ip.ip || '');
		return callBanPermanentRaw(ip);
	},

	methods: {
		status: callStatus,
		feeds: callFeeds,
		sites: callSites,
		certs: callCerts,
		entry_get: callEntryGet,
		bans: callBansRaw,
		events: callEventsRaw,
		reload: callReloadRaw,
		sync: callSync,
		entry_apply: callEntryApplyRaw,
		entry_confirm: callEntryConfirmRaw,
		entry_rollback: callEntryRollbackRaw,
		ban: callBanRaw,
		unban: callUnbanRaw,
		ban_permanent: callBanPermanentRaw
	},

	createReqGuard: createReqGuard,
	translateError: translateError,
	fmtNum: fmtNum,
	fmtBytes: fmtBytes,
	fmtDuration: fmtDuration,
	fmtEpoch: fmtEpoch,
	fmtTime: fmtTime,
	certStatusText: certStatusText,
	certLabel: certLabel,
	entrySummary: entrySummary,
	kvRow: kvRow,
	toArray: toArray,
	isValidIP: isValidIP,
	isValidCIDROrIP: isValidCIDROrIP,
	parsePort: parsePort
});

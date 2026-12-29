'use strict';
'require baseclass';
'require form';
'require uci';

return baseclass.extend({
	createMap: function() {
		var map = new form.Map('guardlab');
		var s = map.section(form.NamedSection, 'main', 'guardlab', '防火墙护栏',
			'保留 V1 入站防火墙策略与永久黑白名单，修改后点击底部“保存并应用”生效。');
		s.addremove = false;
		s.anonymous = false;

		var o;
		o = s.option(form.Flag, 'enabled', '启用 GuardLab');
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'auto_exempt_nginx', '自动豁免 Nginx 反代端口',
			'开启后，已启用且访问范围不是“仅限局域网”的反代站点 TCP 监听端口将自动跳过动态防扫描与动态封禁（威胁源/黑名单仍照常拦截）。');
		o.default = '1';
		o.rmempty = false;

		function addFeedFlag(id, title, desc) {
			var f = s.option(form.Flag, '_feed_' + id, title, desc);
			f.rmempty = false;
			f.cfgvalue = function(section_id) {
				var cur = uci.get('guardlab', section_id, 'feeds');
				if (!Array.isArray(cur)) cur = cur ? [ cur ] : [];
				return cur.indexOf(id) !== -1 ? '1' : '0';
			};
			f.write = function(section_id, value) {
				var cur = uci.get('guardlab', section_id, 'feeds');
				if (!Array.isArray(cur)) cur = cur ? [ cur ] : [];
				var next = cur.filter(function(x) { return x !== id; });
				if (value === '1') next.push(id);
				uci.set('guardlab', section_id, 'feeds', next);
			};
			f.remove = function(section_id) { f.write(section_id, '0'); };
			return f;
		}

		addFeedFlag('littlejake_all', '订阅 LittleJake 全量聚合', '国内 USTC + 主流国际威胁源聚合（IPv4 + IPv6）。');
		addFeedFlag('spamhaus_dropv6', '订阅 Spamhaus DROPv6', '权威恶意 IPv6 网段列表。');

		o = s.option(form.ListValue, 'geoip_mode', 'GeoIP 入站策略', '按国家/地区过滤 WAN 新建入站连接（IPv4 + IPv6）。');
		o.value('off', '关闭');
		o.value('allow', '仅放行指定国家（如仅 CN）');
		o.value('block', '封禁指定国家');
		o.default = 'off';

		o = s.option(form.DynamicList, 'geoip_countries', '国家代码（ISO-2）', '两位国家代码，例如 CN、HK、US。');
		o.depends('geoip_mode', 'allow');
		o.depends('geoip_mode', 'block');
		o.retain = true;
		o.placeholder = 'CN';
		o.validate = function(section_id, value) {
			var codes = Array.isArray(value) ? value : [ value ];
			return codes.every(function(code) {
				var cc = String(code || '').trim();
				return !cc || /^[A-Za-z]{2}$/.test(cc);
			}) || '每个国家代码须为两个英文字母，例如 CN。';
		};

		o = s.option(form.Flag, 'antiscan_enabled', '内核级动态防扫描', '同一来源的非豁免 WAN 入站新建流量超过阈值时，自动临时封禁该来源。');
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'auto_update', '每日自动更新订阅', '默认每日凌晨自动同步情报源并重载规则。');
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.DynamicList, 'allowlist', '永久白名单',
			'支持 IPv4 / IPv6 单 IP 或 CIDR 网段，匹配后永远优先放行，不受威胁源、GeoIP 或防扫描影响。');
		o.placeholder = '1.2.3.4 或 240e::/20';

		o = s.option(form.DynamicList, 'blocklist', '永久黑名单',
			'无条件丢弃来自该地址的 WAN 入站连接。');
		o.placeholder = '203.0.113.0/24';

		var showAdv = s.option(form.Flag, '_show_advanced', '显示高级设置',
			'一般保持默认即可；展开后可调整 WAN 接口、豁免端口、防扫描阈值与日志限速。');
		showAdv.default = '0';
		showAdv.cfgvalue = function() { return '0'; };
		showAdv.write = function() {};
		showAdv.remove = function() {};

		o = s.option(form.DynamicList, 'wan_ifaces', 'WAN 接口（可选）', '留空自动识别默认 WAN 出口（如 pppoe-wan）。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.placeholder = 'pppoe-wan';

		o = s.option(form.DynamicList, 'custom_feeds', '自定义订阅 URL', '每行一个 IP/CIDR 的纯文本 HTTP/HTTPS 列表。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.placeholder = 'https://example.com/blocklist.txt';

		o = s.option(form.DynamicList, 'exempt_ports', '防扫描豁免端口',
			'仅跳过动态防扫描与动态封禁，威胁情报黑名单仍照常拦截；格式如 udp/500、tcp/51798、both/51798。仅需手动填写非反代端口（如 IKEv2 udp/500、udp/4500）；已启用的非局域网反代站点 TCP 端口由“自动豁免 Nginx 反代端口”自动处理。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.placeholder = 'udp/500';

		o = s.option(form.Value, 'antiscan_threshold', '防扫描触发阈值（新建连接数）');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.datatype = 'range(3,1000)';
		o.default = '15';

		o = s.option(form.Value, 'antiscan_window', '防扫描统计窗口（秒）');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.datatype = 'range(1,300)';
		o.default = '10';

		o = s.option(form.Value, 'antiscan_ban_timeout', '动态封禁时长（秒）');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.datatype = 'range(60,604800)';
		o.default = '3600';

		o = s.option(form.Flag, 'log_enabled', '记录拦截日志（限速采样）');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'log_rate', '日志限速', '例如 5/minute、10/minute。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.default = '5/minute';

		o = s.option(form.Value, 'update_hour', '自动更新小时（0–23）', '在该小时的 15 分自动同步并应用规则。');
		o.depends('_show_advanced', '1');
		o.retain = true;
		o.datatype = 'range(0,23)';
		o.default = '4';

		return map;
	}
});

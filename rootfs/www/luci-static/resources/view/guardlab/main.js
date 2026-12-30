'use strict';
'require view';
'require uci';
'require ui';
'require poll';
'require dom';
'require guardlab.api as api';
'require guardlab.tab-overview as tabOverview';
'require guardlab.tab-sites as tabSites';
'require guardlab.tab-firewall as tabFirewall';
'require guardlab.tab-events as tabEvents';
'require guardlab.tab-entry as tabEntry';

function stripNestedMapStyle(node) {
	if (!node) return node;
	node.style.marginTop = '0';
	node.style.paddingTop = '0';
	return node;
}

function buildScopeNotice(staged) {
	staged = staged || {};
	var guardlabChanges = Array.isArray(staged.guardlab) ? staged.guardlab : [];
	var siteIDs = {};
	uci.sections('guardlab', 'site').forEach(function(sec) {
		siteIDs[sec['.name']] = true;
	});
	var geoRuleIDs = {};
	uci.sections('guardlab', 'geo_rule').forEach(function(sec) {
		geoRuleIDs[sec['.name']] = true;
	});

	var areasMap = {};
	guardlabChanges.forEach(function(entry) {
		if (!Array.isArray(entry) || !entry.length) return;
		var op = entry[0];
		var sid = entry[1];
		var opt = entry[2];
		if (sid === 'main' || geoRuleIDs[sid] || (op === 'add' && opt === 'geo_rule')) {
			areasMap['入站防护'] = true;
		} else if (sid === 'linkage') {
			areasMap['联动封禁'] = true;
		} else if (siteIDs[sid] || (op === 'add' && opt === 'site') || op === 'order' || ((op === 'remove' || op === 'set') && !!sid)) {
			areasMap['反向代理'] = true;
		}
	});

	var areas = [];
	if (areasMap['反向代理']) areas.push('反向代理');
	if (areasMap['入站防护']) areas.push('入站防护');
	if (areasMap['联动封禁']) areas.push('联动封禁');

	var otherPackages = Object.keys(staged).filter(function(pkg) {
		return pkg !== 'guardlab' && Array.isArray(staged[pkg]) && staged[pkg].length > 0;
	});

	var parts = [];
	if (areas.length)
		parts.push('GuardLab 涉及区域：' + areas.join('、'));
	else if (guardlabChanges.length)
		parts.push('GuardLab 存在待提交变更');
	else
		parts.push('GuardLab 无待提交变更');

	if (otherPackages.length)
		parts.push('同时存在其他 UCI 包待提交变更（' + otherPackages.join(', ') + '）');
	else
		parts.push('无其他 UCI 包待提交变更');

	return {
		areas: areas,
		otherPackages: otherPackages,
		text: parts.join('；') + '。'
	};
}

function extractEntryBody(resp) {
	if (!resp || typeof resp !== 'object') return {};
	if (resp.entry && typeof resp.entry === 'object') return resp.entry;
	if (resp.current && typeof resp.current === 'object') return resp.current;
	return resp;
}

function formatSyncMessage(res) {
	if (!res || res.ok === false)
		return { text: api.translateError(res, '同步情报失败'), kind: 'danger' };
	var sources = Array.isArray(res.sources) ? res.sources :
		(res.sync && Array.isArray(res.sync.sources) ? res.sync.sources : []);
	var feeds = sources.filter(function(s) { return s && s.id !== 'mmdb' && s.id !== 'sync_report'; });
	var cachedCount = feeds.filter(function(s) { return s.cached; }).length;
	var failedCount = feeds.filter(function(s) { return !s.ok && !s.cached; }).length;
	var mmdb = sources.filter(function(s) { return s && s.id === 'mmdb'; })[0];

	var notes = [];
	if (failedCount > 0) notes.push(failedCount + ' 个源同步失败且无可用缓存');
	if (cachedCount > 0) notes.push(cachedCount + ' 个源回退旧缓存');
	if (mmdb && !mmdb.ok)
		notes.push(mmdb.cached ? '归属地库更新失败（使用旧库）' : '归属地库更新失败且无旧库');
	if (!notes.length) notes.push('情报与规则已同步');
	return {
		text: notes.join('，') + '。',
		kind: (failedCount > 0) ? 'danger' : (cachedCount > 0 || (mmdb && !mmdb.ok) ? 'warning' : 'info')
	};
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('guardlab'),
			api.callStatus().then(function(res) {
				return { data: res, err: null };
			}, function(err) {
				return { data: null, err: err || 'status_failed' };
			})
		]);
	},

	_parseAndSaveMaps: function() {
		var maps = this._maps || [];
		return maps.reduce(function(p, m) {
			return p.then(function() {
				if (typeof m.checkDepends === 'function')
					m.checkDepends();
				return m.parse();
			});
		}, Promise.resolve()).then(function() {
			return uci.save();
		}).then(function() {
			return uci.changes();
		}).then(function(staged) {
			var scope = buildScopeNotice(staged);
			return ui.changes.init().then(function() {
				return scope;
			});
		});
	},

	handleSave: function() {
		var maps = this._maps || [];
		return this._parseAndSaveMaps().then(function(scope) {
			ui.addNotification(null, E('p', '配置草稿已保存（尚未应用）。' + scope.text),
				scope.otherPackages.length ? 'warning' : 'info');
			return uci.load('guardlab');
		}).then(function() {
			return maps.reduce(function(p, m) {
				return p.then(function() {
					return typeof m.renderContents === 'function' ? m.renderContents() : null;
				});
			}, Promise.resolve());
		});
	},

	handleSaveApply: function(ev, mode) {
		var self = this;
		return this._parseAndSaveMaps().then(function(scope) {
			if (scope.otherPackages.length) {
				ui.addNotification(null, E('p', '正在应用配置：' + scope.text), 'warning');
			}
			return ui.changes.apply(mode == '0');
		}).then(function() {
			return uci.load('guardlab').catch(function() { return null; });
		}).then(function() {
			if (typeof self._afterApplyRefresh === 'function')
				return self._afterApplyRefresh();
		});
	},

	handleReset: function() {
		var maps = this._maps || [];
		return maps.reduce(function(p, m) {
			return p.then(function() {
				return typeof m.reset === 'function' ? m.reset() : null;
			});
		}, Promise.resolve());
	},

	addFooter: function() {
		var footer = this.super('addFooter', arguments);
		var actions = (footer && typeof footer.querySelector === 'function')
			? footer.querySelector('.cbi-page-actions')
			: null;
		this._globalFooter = actions || (footer && footer.style ? footer : null);
		if (this._globalFooter && this._globalFooter.style)
			this._globalFooter.style.display = (this._activeTab === 'sites' || this._activeTab === 'firewall') ? '' : 'none';
		return footer;
	},

	render: function(data) {
		var self = this;
		var statusWrap = (data && data[1]) ? data[1] : { data: null, err: null };
		var lastStatus = statusWrap.data || {};
		var reqGuard = api.createReqGuard();

		var activeTab = 'overview';
		self._activeTab = activeTab;
		var busy = false;
		var loadedTabs = { overview: true };
		var overviewTick = 0;
		var eventsTick = 0;
		var entryTick = 0;

		var tabsRoot = null;
		var rootNode = null;

		function syncFooterVisibility(tabName) {
			self._activeTab = tabName;
			var show = (tabName === 'sites' || tabName === 'firewall');
			function applyVis() {
				if (self._globalFooter && self._globalFooter.style) {
					self._globalFooter.style.display = show ? '' : 'none';
					return;
				}
				var list = document.querySelectorAll('.cbi-page-actions');
				for (var i = 0; i < list.length; i++) {
					if (!rootNode || !rootNode.contains(list[i]))
						list[i].style.display = show ? '' : 'none';
				}
			}
			applyVis();
			window.requestAnimationFrame(applyVis);
		}

		function navigateToTab(tabName) {
			if (!tabName || !rootNode) return;
			var btn = rootNode.querySelector('.cbi-tabmenu > li[data-tab="' + tabName + '"] > a, ul.cbi-tabmenu > li[data-tab="' + tabName + '"] > a');
			if (btn) {
				btn.click();
				return;
			}
			var li = rootNode.querySelector('.cbi-tabmenu > li[data-tab="' + tabName + '"]');
			if (li) li.click();
		}

		function setBusy(nextBusy) {
			busy = !!nextBusy;
			if (overviewPanel && typeof overviewPanel.setBusy === 'function')
				overviewPanel.setBusy(busy);
			if (fwPanel && typeof fwPanel.setBusy === 'function')
				fwPanel.setBusy(busy);
		}

		function refreshOverviewStatus() {
			var seq = reqGuard.next('status');
			return api.callStatus().then(function(st) {
				if (!reqGuard.isLatest('status', seq)) return null;
				lastStatus = st || {};
				overviewPanel.updateStatus(lastStatus, null);
				if (!loadedTabs.sites && sitesPanel && typeof sitesPanel.updateState === 'function')
					sitesPanel.updateState(lastStatus, null, (lastStatus.nginx && lastStatus.nginx.luci_entry) || null);
				return lastStatus;
			}, function(err) {
				if (!reqGuard.isLatest('status', seq)) return null;
				overviewPanel.updateStatus(null, err || 'status_failed');
				return null;
			});
		}

		function runReloadModule(mod) {
			if (busy) return Promise.resolve();
			setBusy(true);
			return api.callReload(mod || 'all').then(function(res) {
				if (!res || res.ok === false) {
					ui.addNotification(null, E('p', '重新应用失败：' + api.translateError(res, '操作失败')), 'danger');
				} else {
					ui.addNotification(null, E('p', '模块重新应用完成。'), 'info');
				}
			}, function(err) {
				ui.addNotification(null, E('p', '重新应用异常：' + api.translateError(err, String(err))), 'danger');
			}).finally(function() {
				setBusy(false);
				return refreshActiveTab(activeTab);
			});
		}

		function runSync() {
			if (busy) return Promise.resolve();
			setBusy(true);
			return api.callSync().then(function(res) {
				var msg = formatSyncMessage(res);
				ui.addNotification(null, E('p', msg.text), msg.kind);
			}, function(err) {
				ui.addNotification(null, E('p', '同步异常：' + api.translateError(err, String(err))), 'danger');
			}).finally(function() {
				setBusy(false);
				return refreshActiveTab(activeTab);
			});
		}

		function refreshSitesData() {
			var seq = reqGuard.next('sites');
			return Promise.all([
				api.callSites().catch(function(err) { return { ok: false, error: err && err.message ? err.message : String(err) }; }),
				api.callCerts().catch(function() { return null; }),
				api.callEntryGet().catch(function() { return null; })
			]).then(function(res) {
				if (!reqGuard.isLatest('sites', seq)) return;
				loadedTabs.sites = true;
				var sitesResp = res[0];
				var certsResp = res[1];
				var entryResp = res[2];

				var nextSites = (sitesResp && sitesResp.ok !== false) ? sitesResp : null;
				var nextCerts = (certsResp && (Array.isArray(certsResp) || Array.isArray(certsResp.certs))) ? certsResp : null;
				var nextEntry = (entryResp && entryResp.ok !== false) ? extractEntryBody(entryResp) : null;

				if (certsResp && Array.isArray(certsResp.certs))
					entryPanel.refreshCerts(certsResp.certs);
				if (sitesPanel && typeof sitesPanel.updateState === 'function')
					sitesPanel.updateState(nextSites, nextCerts, nextEntry);
			});
		}

		function refreshFirewallData() {
			var seq = reqGuard.next('firewall');
			return Promise.all([
				api.callFeeds().catch(function(err) { return { ok: false, error: err && err.message ? err.message : String(err) }; }),
				api.callStatus().then(function(res) {
					return { data: res, err: null };
				}, function(err) {
					return { data: null, err: err || 'status_failed' };
				})
			]).then(function(res) {
				if (!reqGuard.isLatest('firewall', seq)) return;
				loadedTabs.firewall = true;
				var feedsResp = res[0];
				var stWrap = res[1];

				if (stWrap.data) {
					lastStatus = stWrap.data;
					overviewPanel.updateStatus(lastStatus, null);
				} else if (stWrap.err) {
					overviewPanel.updateStatus(null, stWrap.err);
				}

				if (typeof fwPanel.updateFeeds === 'function' && feedsResp)
					fwPanel.updateFeeds(feedsResp);
				if (typeof fwPanel.updateStatus === 'function' && stWrap.data)
					fwPanel.updateStatus(stWrap.data, stWrap.err);
			});
		}

		function refreshEntryData(forceFullRefresh) {
			var seq = reqGuard.next('entry');
			return Promise.all([
				api.callEntryGet().catch(function(err) {
					return { ok: false, error: err && err.message ? err.message : String(err) };
				}),
				api.callCerts().catch(function() { return null; })
			]).then(function(res) {
				if (!reqGuard.isLatest('entry', seq)) return;
				var entryResp = res[0];
				var certsResp = res[1];
				var certsList = (certsResp && Array.isArray(certsResp.certs)) ? certsResp.certs : null;

				if (!loadedTabs.entry || forceFullRefresh) {
					loadedTabs.entry = true;
					return entryPanel.refresh(entryResp, certsList);
				}
				if (certsList)
					entryPanel.refreshCerts(certsList);
				entryPanel.syncPending(entryResp);
			});
		}

		function pollEntryStatusOnly() {
			var seq = reqGuard.next('entry_poll');
			return api.callEntryGet().catch(function(err) {
				return { ok: false, error: err && err.message ? err.message : String(err) };
			}).then(function(entryResp) {
				if (!reqGuard.isLatest('entry_poll', seq)) return;
				entryPanel.syncPending(entryResp);
			});
		}

		function refreshActiveTab(tabName) {
			switch (tabName) {
			case 'overview':
				return refreshOverviewStatus();
			case 'sites':
				return refreshSitesData();
			case 'firewall':
				return refreshFirewallData();
			case 'events':
				loadedTabs.events = true;
				if (eventsPanel && typeof eventsPanel.refreshActive === 'function')
					return eventsPanel.refreshActive();
				return Promise.resolve();
			case 'entry':
				return refreshEntryData(false);
			default:
				return Promise.resolve();
			}
		}

		this._afterApplyRefresh = function() {
			var tasks = [ refreshOverviewStatus() ];
			if (activeTab && activeTab !== 'overview')
				tasks.push(refreshActiveTab(activeTab));
			return Promise.all(tasks);
		};

		var overviewPanel = tabOverview.createPanel({
			onNavigate: navigateToTab,
			onReloadModule: runReloadModule,
			onSync: runSync
		});

		var sitesPanel = tabSites.createPanel({
			initialCerts: [],
			initialLuciEntry: (lastStatus.nginx && lastStatus.nginx.luci_entry) || {},
			initialSitesState: lastStatus,
			initialLastError: lastStatus.nginx_last_error || (lastStatus.nginx && lastStatus.nginx.last_error) || null,
			onRetryApply: function() { return runReloadModule('nginx'); }
		});

		var fwPanel = (typeof tabFirewall.createPanel === 'function')
			? tabFirewall.createPanel({
				initialStatus: lastStatus,
				initialFeeds: null,
				onSync: runSync
			})
			: { map: tabFirewall.createMap() };

		var eventsPanel = tabEvents.createPanel({
			onNavigate: navigateToTab,
			onStatusRefresh: refreshOverviewStatus
		});

		var entryPanel = tabEntry.createPanel({
			initialEntry: null,
			initialCerts: [],
			onUpdated: function(entryResp, certsList) {
				var nextEntry = (entryResp && entryResp.ok !== false) ? extractEntryBody(entryResp) : null;
				var nextCerts = Array.isArray(certsList) ? { certs: certsList } : null;
				if (sitesPanel && typeof sitesPanel.updateState === 'function' && (nextEntry || nextCerts))
					sitesPanel.updateState(null, nextCerts, nextEntry);
				refreshOverviewStatus();
			}
		});

		this._maps = [];
		if (sitesPanel && sitesPanel.map)
			this._maps.push(sitesPanel.map);
		if (fwPanel && fwPanel.map)
			this._maps.push(fwPanel.map);
		if (fwPanel && fwPanel.geoRuleMap)
			this._maps.push(fwPanel.geoRuleMap);
		if (fwPanel && fwPanel.linkMap)
			this._maps.push(fwPanel.linkMap);

		if (statusWrap.err)
			overviewPanel.updateStatus(null, statusWrap.err);
		else
			overviewPanel.updateStatus(lastStatus, null);

		var sitesMapPromise = (sitesPanel && sitesPanel.map) ? sitesPanel.map.render() : Promise.resolve(null);
		var fwMapPromise = (fwPanel && fwPanel.map) ? fwPanel.map.render() : Promise.resolve(null);
		var fwGeoRuleMapPromise = (fwPanel && fwPanel.geoRuleMap) ? fwPanel.geoRuleMap.render() : Promise.resolve(null);
		var fwLinkMapPromise = (fwPanel && fwPanel.linkMap) ? fwPanel.linkMap.render() : Promise.resolve(null);
		var eventsRenderPromise = (eventsPanel && typeof eventsPanel.render === 'function')
			? eventsPanel.render()
			: Promise.resolve(eventsPanel ? eventsPanel.node : E('div'));
		var entryRenderPromise = entryPanel.render();

		return Promise.all([
			sitesMapPromise,
			fwMapPromise,
			fwGeoRuleMapPromise,
			fwLinkMapPromise,
			eventsRenderPromise,
			entryRenderPromise
		]).then(function(rendered) {
			var renderedSitesMap = rendered[0];
			var renderedFwMap = rendered[1];
			var renderedFwGeoRuleMap = rendered[2];
			var renderedFwLinkMap = rendered[3];
			var renderedEventsNode = rendered[4] || (eventsPanel ? eventsPanel.node : E('div'));

			var overviewPane = E('div', {
				'data-tab': 'overview',
				'data-tab-title': '概览'
			}, [ overviewPanel.node ]);

			var sitesChildren = [];
			if (sitesPanel && sitesPanel.bannerBox)
				sitesChildren.push(sitesPanel.bannerBox);
			if (renderedSitesMap)
				sitesChildren.push(stripNestedMapStyle(renderedSitesMap));
			var sitesPane = E('div', {
				'data-tab': 'sites',
				'data-tab-title': '反向代理'
			}, sitesChildren);

			var fwChildren = [];
			if (fwPanel && fwPanel.listConflictNode)
				fwChildren.push(fwPanel.listConflictNode);
			if (fwPanel && typeof fwPanel.mountGeoRules === 'function')
				fwPanel.mountGeoRules(renderedFwGeoRuleMap);
			if (fwPanel && typeof fwPanel.mountLinkage === 'function')
				fwPanel.mountLinkage(renderedFwLinkMap);
			if (renderedFwMap)
				fwChildren.push(stripNestedMapStyle(renderedFwMap));
			else if (renderedFwLinkMap)
				fwChildren.push(fwPanel.linkageBannerNode, stripNestedMapStyle(renderedFwLinkMap));
			else if (fwPanel && fwPanel.missingLinkNotice)
				fwChildren.push(fwPanel.missingLinkNotice);
			var firewallPane = E('div', {
				'data-tab': 'firewall',
				'data-tab-title': '入站防护'
			}, fwChildren);

			var eventsPane = E('div', {
				'data-tab': 'events',
				'data-tab-title': '安全事件'
			}, [ renderedEventsNode ]);

			var entryPane = E('div', {
				'data-tab': 'entry',
				'data-tab-title': '管理入口'
			}, [ entryPanel.node ]);

			var panes = [ overviewPane, sitesPane, firewallPane, eventsPane, entryPane ];
			tabsRoot = E('div', {}, panes);

			rootNode = E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, 'GuardLab'),
				E('div', { 'class': 'cbi-map-descr' }, 'WAN 入站防护与 Nginx 反向代理安全网关。'),
				tabsRoot
			]);

			var MAIN_TABS = { overview: 1, sites: 1, firewall: 1, events: 1, entry: 1 };
			var savedMainTab = '';
			try {
				var stTab = window.sessionStorage.getItem('guardlab.main_tab');
				if (stTab && MAIN_TABS[stTab]) savedMainTab = stTab;
			} catch (e) {}
			var tabPersistReady = false;

			if (savedMainTab) {
				activeTab = savedMainTab;
				self._activeTab = savedMainTab;
				panes.forEach(function(pane) {
					if (pane.getAttribute('data-tab') === savedMainTab)
						pane.setAttribute('data-tab-active', 'true');
				});
			}

			panes.forEach(function(pane) {
				pane.addEventListener('cbi-tab-active', function(ev) {
					if (ev.target !== pane || pane.getAttribute('data-tab-active') !== 'true') return;
					var tab = (ev && ev.detail && ev.detail.tab) || pane.getAttribute('data-tab') || 'overview';
					activeTab = tab;
					if (tabPersistReady && MAIN_TABS[tab]) {
						try { window.sessionStorage.setItem('guardlab.main_tab', tab); } catch (e) {}
					}
					overviewTick = 0;
					eventsTick = 0;
					entryTick = 0;
					syncFooterVisibility(tab);
					refreshActiveTab(tab);
				});
			});

			// Attach tabsRoot inside rootNode BEFORE calling ui.tabs.initTabGroup
			ui.tabs.initTabGroup(tabsRoot.childNodes);
			if (tabsRoot.previousElementSibling) {
				tabsRoot.previousElementSibling.style.marginTop = '10px';
				tabsRoot.previousElementSibling.style.marginBottom = '10px';
			}
			for (var pIdx = 0; pIdx < panes.length; pIdx++) {
				if (panes[pIdx].getAttribute('data-tab-active') === 'true') {
					activeTab = panes[pIdx].getAttribute('data-tab') || activeTab;
					break;
				}
			}
			tabPersistReady = true;
			syncFooterVisibility(activeTab);

			if (self._visHandler)
				document.removeEventListener('visibilitychange', self._visHandler);
			self._visHandler = function() {
				if (document.hidden) return;
				overviewTick = 0;
				eventsTick = 0;
				entryTick = 0;
				refreshActiveTab(activeTab);
			};
			document.addEventListener('visibilitychange', self._visHandler);

			if (self._pollFn)
				poll.remove(self._pollFn);
			self._pollFn = function() {
				if (document.hidden) return;

				if (activeTab === 'overview') {
					overviewTick++;
					if (overviewTick % 10 === 0 && !busy)
						return refreshOverviewStatus();
					return;
				}

				if (activeTab === 'events') {
					eventsTick++;
					var subTab = 'bans';
					if (eventsPanel) {
						if (typeof eventsPanel.getActiveSubTab === 'function')
							subTab = eventsPanel.getActiveSubTab() || 'bans';
						else if (eventsPanel.activeSubTab)
							subTab = eventsPanel.activeSubTab;
					}
					var isPaused = false;
					if (eventsPanel) {
						if (typeof eventsPanel.isPaused === 'function')
							isPaused = !!eventsPanel.isPaused();
						else
							isPaused = !!eventsPanel.paused;
					}

					if (subTab === 'bans') {
						if (eventsTick % 10 === 0 && eventsPanel && typeof eventsPanel.refreshActive === 'function')
							return eventsPanel.refreshActive();
					} else if (!isPaused) {
						if (eventsTick % 5 === 0 && eventsPanel && typeof eventsPanel.refreshActive === 'function')
							return eventsPanel.refreshActive();
					}
					return;
				}

				if (activeTab === 'entry') {
					if (entryPanel.hasPending()) {
						entryPanel.tickCountdown();
						entryTick++;
						if (entryTick % 5 === 0)
							return pollEntryStatusOnly();
					} else {
						entryTick = 0;
					}
					return;
				}
			};
			poll.add(self._pollFn, 1);

			return rootNode;
		});
	}
});

'use strict';

const TOKEN_KEY = 'citadel.console.token';
const POLL_MS = 12000;

const VIEW_META = {
  overview: { title: '安全总览' },
  alerts: { title: '告警处置' },
  traffic: { title: '流量日志' },
  blocklist: { title: '封禁名单' },
  policies: { title: '策略与白名单' },
  integrity: { title: '主机完整性' },
  integrations: { title: '接入与集成' },
};
const VIEW_ORDER = Object.keys(VIEW_META);

const SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const SEV_LABEL = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' };
const STATUS_LABEL = { open: '待处理', acknowledged: '已确认', resolved: '已解决' };
const ROLE_LABEL = { admin: '管理员', analyst: '分析员', viewer: '只读', ingest: '数据接入' };
const LAYER_LABEL = {
  outer_wall: '边界防护', moat: '速率限制', barbican: '诱饵检测', inner_wall: '文件完整性',
  beacon: '告警通知', keep: '策略与情报', ingest: '外部接入',
};
const SOURCE_LABEL = { auto: '自动封禁', manual: '手动封禁', threat_feed: '情报封禁', config: '配置文件', dashboard: '控制台' };
const EVENT_LABEL = {
  'request.allowed': '请求放行', 'request.blocked': 'WAF 拦截', 'request.throttled': '速率限制', 'request.deceived': '诱饵响应',
  'ban.auto': '自动封禁', 'ban.manual': '手动封禁', 'ban.revoked': '解除封禁', 'feed.applied': '情报已应用', 'feed.rejected': '情报被拒绝',
  'integrity.baseline': '建立完整性基线', 'integrity.changed': '文件完整性告警', 'integrity.clean': '完整性巡检正常',
  'alert.updated': '告警状态更新', 'token.created': '创建 API 令牌', 'token.revoked': '吊销 API 令牌',
  'allowlist.added': '新增白名单', 'allowlist.removed': '移除白名单', 'system.enforcement_error': '系统封禁失败',
  'beacon.sent': 'Webhook 已送达', 'beacon.failed': 'Webhook 发送失败', 'upstream.error': '上游不可用',
};

const state = {
  token: '',
  me: null,
  view: 'overview',
  overview: null,
  events: [],
  alerts: [],
  alertSummary: null,
  bans: [],
  allowlist: [],
  feed: null,
  integrity: null,
  tokens: [],
  alertFilter: 'open',
  alertSeverity: '',
  eventFilter: 'all',
  eventSearch: '',
  banFilter: 'active',
  banSearch: '',
  selectedAlertId: null,
  authenticated: false,
  pollTimer: null,
  refreshChain: Promise.resolve(),
  toastTimer: null,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

class AuthError extends Error {}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[char]));
}

function fmtInt(value) {
  const n = Number(value || 0);
  return Number.isFinite(n) ? n.toLocaleString('zh-CN') : '0';
}

function fmtDateTime(seconds) {
  if (!seconds) return '—';
  const d = new Date(Number(seconds) * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  return `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

function fmtIso(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return fmtDateTime(d.getTime() / 1000);
}

function fmtClock(seconds) {
  if (!seconds) return '—';
  const d = new Date(Number(seconds) * 1000);
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

function ago(seconds) {
  if (!seconds) return '—';
  const delta = Math.max(0, Math.floor(Date.now() / 1000 - Number(seconds)));
  if (delta < 60) return `${delta} 秒前`;
  if (delta < 3600) return `${Math.floor(delta / 60)} 分钟前`;
  if (delta < 86400) return `${Math.floor(delta / 3600)} 小时前`;
  return `${Math.floor(delta / 86400)} 天前`;
}

function remaining(seconds) {
  if (!seconds) return '—';
  const delta = Math.max(0, Math.floor(Number(seconds) - Date.now() / 1000));
  if (delta <= 0) return '即将到期';
  if (delta < 60) return `还剩 ${delta} 秒`;
  if (delta < 3600) return `还剩 ${Math.floor(delta / 60)} 分钟`;
  if (delta < 86400) return `还剩 ${Math.floor(delta / 3600)} 小时`;
  return `还剩 ${Math.floor(delta / 86400)} 天`;
}

function sevBadge(severity) {
  const key = String(severity || 'info');
  return `<span class="badge badge-${esc(key)}">${esc(SEV_LABEL[key] || key)}</span>`;
}

function statusBadge(status) {
  const klass = status === 'resolved' ? 'green' : (status === 'acknowledged' ? 'amber' : 'red');
  return `<span class="badge badge-${klass}">${esc(STATUS_LABEL[status] || status)}</span>`;
}

function layerLabel(layer) {
  return LAYER_LABEL[layer] || layer || '—';
}

function pretty(value) {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      if (parsed && typeof parsed === 'object') return JSON.stringify(parsed, null, 2);
    } catch (_err) {
      return value;
    }
  }
  if (typeof value === 'object') return JSON.stringify(value, null, 2);
  return String(value);
}

function toast(message, isError = false) {
  const node = $('#toast');
  if (!node) return;
  node.textContent = message;
  node.classList.toggle('is-error', Boolean(isError));
  node.classList.add('is-show');
  window.clearTimeout(state.toastTimer);
  state.toastTimer = window.setTimeout(() => node.classList.remove('is-show'), 4200);
}

async function api(path, options = {}) {
  const opts = { ...options, headers: { ...(options.headers || {}) } };
  if (opts.body !== undefined && typeof opts.body !== 'string') opts.body = JSON.stringify(opts.body);
  if (state.token) opts.headers.Authorization = `Bearer ${state.token}`;
  if (opts.body !== undefined) opts.headers['Content-Type'] = 'application/json';
  let response;
  try {
    response = await fetch(path, opts);
  } catch (_err) {
    throw new Error('无法连接控制台服务，请检查服务是否正在运行。');
  }
  const raw = await response.text();
  let data = null;
  try { data = raw ? JSON.parse(raw) : null; } catch (_err) { data = null; }
  if (response.status === 401) {
    handleAuthLost();
    throw new AuthError((data && data.message) || '登录已失效');
  }
  if (!response.ok) {
    const detail = (data && (data.message || data.error)) || `请求失败（HTTP ${response.status}）`;
    throw new Error(detail);
  }
  return data;
}

function showLogin(message = '') {
  const screen = $('#loginScreen');
  const app = $('#app');
  if (screen) screen.hidden = false;
  if (app) app.hidden = true;
  const error = $('#loginError');
  if (error) error.textContent = message;
  document.body.removeAttribute('data-role');
  window.clearInterval(state.pollTimer);
  state.pollTimer = null;
}

function handleAuthLost() {
  state.authLostShown = true;
  state.authenticated = false;
  state.token = '';
  state.me = null;
  state.selectedAlertId = null;
  sessionStorage.removeItem(TOKEN_KEY);
  $('#alertDrawerBackdrop').hidden = true;
  showLogin('登录已失效，请重新输入管理员令牌。');
}

function startPolling() {
  window.clearInterval(state.pollTimer);
  state.pollTimer = window.setInterval(() => {
    if (!document.hidden && state.authenticated) refresh();
  }, POLL_MS);
}

async function enterApp() {
  $('#loginScreen').hidden = true;
  $('#app').hidden = false;
  document.body.dataset.role = state.me.role;
  state.authenticated = true;
  if (!state.pollTimer) startPolling();
  switchView(state.view, false);
  renderChrome();
  await refresh();
}

async function loginWithToken(raw) {
  const value = String(raw || '').trim();
  if (!value) {
    $('#loginError').textContent = '请输入管理员令牌。';
    return;
  }
  state.token = value;
  state.authLostShown = false;
  try {
    const identity = await api('/api/auth/me');
    if (identity.principal.role === 'ingest') {
      $('#loginError').textContent = 'ingest 令牌仅用于事件接入 API，不能登录控制台。';
      state.token = '';
      state.me = null;
      sessionStorage.removeItem(TOKEN_KEY);
      return;
    }
    state.me = { ...identity.principal, permissions: identity.permissions };
    sessionStorage.setItem(TOKEN_KEY, value);
    await enterApp();
  } catch (err) {
    if (!(err instanceof AuthError)) $('#loginError').textContent = err.message;
    state.token = '';
    state.me = null;
    sessionStorage.removeItem(TOKEN_KEY);
  }
}

function switchView(name, scroll = true) {
  if (!VIEW_META[name]) name = 'overview';
  state.view = name;
  for (const panel of $$('[data-view-panel]')) panel.hidden = panel.dataset.viewPanel !== name;
  for (const button of $$('.nav-item[data-view]')) {
    const active = button.dataset.view === name;
    button.classList.toggle('is-active', active);
    if (active) button.setAttribute('aria-current', 'page'); else button.removeAttribute('aria-current');
  }
  const meta = VIEW_META[name];
  $('#topTitle').textContent = meta.title;
  document.title = `Citadel · ${meta.title}`;
  if (name !== 'alerts') closeAlertDrawer();
  if (scroll) window.scrollTo({ top: 0, behavior: 'smooth' });
}

function refresh() {
  if (!state.token || !state.me) return Promise.resolve();
  state.refreshChain = state.refreshChain.then(doRefresh).catch((err) => {
    if (!(err instanceof AuthError)) toast(err.message || '刷新失败', true);
  });
  return state.refreshChain;
}

async function doRefresh() {
  if (!state.token || !state.me) return;
  const paths = [
    '/api/overview', '/api/events?limit=250', '/api/alerts?limit=300', '/api/bans',
    '/api/allowlist', '/api/feed', '/api/integrity',
  ];
  const results = await Promise.all(paths.map((path) => api(path)));
  if (!state.token) return;
  state.overview = results[0];
  state.events = results[1].events || [];
  state.alerts = results[2].alerts || [];
  state.alertSummary = results[2].summary || null;
  state.bans = results[3].bans || [];
  state.allowlist = results[4].allowlist || [];
  state.feed = results[5];
  state.integrity = results[6];
  if (state.me.permissions && state.me.permissions.admin) {
    const tokenData = await api('/api/tokens');
    state.tokens = tokenData.tokens || [];
  } else {
    state.tokens = [];
  }
  renderAll();
}

function renderAll() {
  renderChrome();
  renderOverview();
  renderAlerts();
  renderTraffic();
  renderBans();
  renderPolicies();
  renderIntegrity();
  renderIntegrations();
}

function renderChrome() {
  const me = state.me;
  const o = state.overview;
  if (me) {
    document.body.dataset.role = me.role;
    const displayName = me.kind === 'bootstrap_admin' ? '管理员' : (me.name || '—');
    $('#userName').textContent = displayName;
    $('#userRole').textContent = ROLE_LABEL[me.role] || me.role;
    $('#userAvatar').textContent = me.kind === 'bootstrap_admin' ? 'AD' : String(me.name || 'A').slice(0, 2).toUpperCase();
  }
  const meta = VIEW_META[state.view];
  if (meta) {
    $('#topTitle').textContent = meta.title;
    document.title = `Citadel · ${meta.title}`;
  }
  if (!o) return;
  const mode = $('#modeBadge');
  mode.textContent = o.demo ? 'DEMO' : 'PRODUCTION';
  mode.className = `env-pill${o.demo ? '' : ' production'}`;
  $('#sideVersion').textContent = `v${o.version || '—'}`;
  $('#systemStatusText').textContent = o.demo ? 'DEMO 模式 · 运行正常' : '核心组件运行正常';
  $('#workspaceName').textContent = o.demo ? '演示工作区' : '生产工作区';
  $('#demoNotice').hidden = !o.demo;
  const sync = $('#syncTop');
  sync.disabled = !(me && me.permissions && me.permissions.admin);
  sync.title = sync.disabled ? '需要管理员令牌' : '同步并验签威胁情报';
  const open = (o.alerts && o.alerts.by_status && o.alerts.by_status.open) || 0;
  const badge = $('#navAlertBadge');
  badge.hidden = open === 0;
  badge.textContent = open > 99 ? '99+' : String(open);
}

function renderOverview() {
  const o = state.overview;
  if (!o) return;
  const s = o.stats || {};
  $('#kpiRequests').textContent = fmtInt(s.requests_24h);
  $('#kpiRequestsSub').textContent = `${fmtInt(s.allowed_24h)} 次放行`;
  $('#kpiBlocked').textContent = fmtInt(s.blocked_24h);
  const ratio = s.requests_24h ? Math.round((s.blocked_24h / s.requests_24h) * 100) : 0;
  $('#kpiBlockedSub').textContent = s.requests_24h ? `占全部请求 ${ratio}%` : '近 24 小时暂无请求';
  $('#kpiBans').textContent = fmtInt(s.active_bans);
  $('#kpiBansSub').textContent = `24h 自动封禁 ${fmtInt(s.auto_bans_24h)} 次`;
  $('#kpiAlerts').textContent = fmtInt(s.open_alerts);
  $('#kpiAlertsSub').textContent = `已确认 ${fmtInt(s.acknowledged_alerts)} · 高危事件 ${fmtInt(s.high_events_24h)}`;

  const threat = o.threat || { level: 'calm', label: '正常', detail: '' };
  const pill = $('#threatPill');
  pill.textContent = `${threat.label} · ${threat.detail}`;
  pill.className = `threat-pill ${threat.level}`;

  renderTrafficChart(o.traffic_series || []);
  renderHealth(o);
  renderOverviewAlerts();
  renderOverviewEvents(o);
  renderPipeline(o);
}

function renderTrafficChart(series) {
  const host = $('#trafficChart');
  if (!host) return;
  if (!Array.isArray(series) || series.length === 0) {
    host.innerHTML = '<div class="chart-empty">暂无流量数据</div>';
    return;
  }
  const W = 720, H = 232, left = 39, right = 12, top = 12, bottom = 28;
  const plotW = W - left - right, plotH = H - top - bottom;
  const n = series.length;
  const maxRaw = Math.max(4, ...series.map((item) => Number(item.requests) || 0));
  const step = Math.max(1, Math.ceil(maxRaw / 4));
  const yMax = step * 4;
  const x = (index) => left + plotW * (index / Math.max(1, n - 1));
  const y = (value) => top + plotH - (value / yMax) * plotH;
  const points = series.map((item, index) => [x(index), y(Number(item.requests) || 0)]);
  const line = points.map((point, index) => `${index === 0 ? 'M' : 'L'}${point[0].toFixed(1)},${point[1].toFixed(1)}`).join(' ');
  const area = `${line} L${x(n - 1).toFixed(1)},${(top + plotH).toFixed(1)} L${x(0).toFixed(1)},${(top + plotH).toFixed(1)} Z`;
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="请求与拦截趋势">`;
  for (let i = 0; i <= 4; i += 1) {
    const gy = top + (plotH * i) / 4;
    const value = Math.round(yMax - (yMax * i) / 4);
    svg += `<line class="chart-grid-line" x1="${left}" y1="${gy}" x2="${W - right}" y2="${gy}"/>`;
    svg += `<text class="chart-axis-text" x="${left - 7}" y="${gy + 3}" text-anchor="end">${value}</text>`;
  }
  const labels = Array.from(new Set([0, Math.floor((n - 1) / 2), n - 1]));
  for (const index of labels) {
    const anchor = index === 0 ? 'start' : (index === n - 1 ? 'end' : 'middle');
    svg += `<text class="chart-axis-text" x="${x(index).toFixed(1)}" y="${H - 7}" text-anchor="${anchor}">${esc(fmtClock(series[index].ts))}</text>`;
  }
  svg += `<path class="chart-area" d="${area}"/>`;
  svg += `<path class="chart-line" d="${line}"/>`;
  const barW = Math.max(2, Math.min(5, plotW / n - 2));
  series.forEach((item, index) => {
    const blocked = Number(item.blocked) || 0;
    if (blocked > 0) {
      const h = (blocked / yMax) * plotH;
      svg += `<rect class="chart-bar" x="${(x(index) - barW / 2).toFixed(1)}" y="${(top + plotH - h).toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="1.5"/>`;
    }
  });
  svg += '</svg>';
  host.innerHTML = svg;
}

function renderHealth(o) {
  const enf = o.enforcement || {};
  const preflight = enf.preflight || {};
  const feed = o.feed || {};
  const integ = o.integrity || {};
  const integrityState = integ.status || 'pending';
  const feedState = !feed.enabled ? 'warn' : (feed.last ? 'ok' : 'warn');
  const integrityOk = integrityState === 'clean' || integrityState === 'baseline';
  const integrityWarn = integrityState === 'disabled' || integrityState === 'not_configured' || integrityState === 'pending';
  const rows = [
    ['Gateway', o.demo ? '内置演示站点' : (o.urls && o.urls.protected) || '上游已配置', 'ok', '在线'],
    ['Policy engine', `${fmtInt(feed.rules_total)} 条 WAF 规则生效`, 'ok', '运行中'],
    ['Intelligence', feed.last ? `情报 v${feed.last.version} 已验签` : (feed.enabled ? '等待首次同步' : '情报订阅未启用'), feedState, feedState === 'ok' ? '正常' : '关注'],
    ['File integrity', `${fmtInt(integ.files)} 个文件受保护`, integrityOk ? 'ok' : (integrityWarn ? 'warn' : 'error'), integrityOk ? '正常' : (integrityState === 'changed' ? '异常' : '待配置')],
    ['Enforcement', enf.label || enf.mode || '网关层', preflight.ok ? 'ok' : 'warn', preflight.ok ? '运行中' : '待检查'],
    ['Alerting', o.beacon && o.beacon.enabled ? 'Webhook 已配置' : '站内告警队列', 'ok', '就绪'],
  ];
  $('#healthList').innerHTML = rows.map(([name, detail, tone, stateLabel]) => `
    <div class="health-item">
      <span class="health-dot ${tone === 'ok' ? '' : tone}"></span>
      <div><strong>${esc(name)}</strong><span class="health-detail">${esc(detail)}</span></div>
      <span class="health-state ${tone}">${esc(stateLabel)}</span>
    </div>`).join('');
  const hasProblem = rows.some((row) => row[2] !== 'ok');
  const pill = $('#healthPill');
  pill.textContent = hasProblem ? '需要关注' : '运行正常';
  pill.className = `badge ${hasProblem ? 'badge-amber' : 'badge-green'}`;
}

function sortedAlerts(list) {
  return [...list].sort((a, b) => (SEV_ORDER[b.severity] || 0) - (SEV_ORDER[a.severity] || 0) || b.last_seen - a.last_seen);
}

function renderOverviewAlerts() {
  const open = sortedAlerts(state.alerts.filter((item) => item.status === 'open')).slice(0, 4);
  const host = $('#overviewAlerts');
  if (!open.length) {
    host.innerHTML = '<div class="overview-empty">当前没有待处理告警。</div>';
    return;
  }
  host.innerHTML = open.map((item) => `
    <button class="overview-alert" type="button" data-open-alert="${item.id}">
      <span class="sev-dot ${esc(item.severity)}"></span>
      <span class="overview-alert-main">
        <span class="overview-alert-title">${esc(item.title)}</span>
        <span class="overview-alert-meta"><span>${esc(item.ip || '—')}</span><span>${esc(item.type)}</span><span>${esc(ago(item.last_seen))}</span></span>
      </span>
      <span class="overview-alert-count">×${fmtInt(item.occurrences)}</span>
    </button>`).join('');
}

function renderOverviewEvents(o) {
  const events = state.events.slice(0, 6);
  const host = $('#overviewEvents');
  if (!events.length) {
    host.innerHTML = '<div class="overview-empty">还没有事件记录。</div>';
    return;
  }
  host.innerHTML = events.map((event) => `
    <div class="activity-item">
      <span class="sev-dot ${esc(event.severity)}"></span>
      <div class="activity-body">
        <div class="activity-message">${esc(event.message)}</div>
        <div class="activity-meta"><span>${esc(EVENT_LABEL[event.type] || event.type)}</span><span>${esc(event.ip || '—')}</span><span>${esc(ago(event.ts))}</span></div>
      </div>
    </div>`).join('');
}

function renderPipeline(o) {
  const host = $('#pipelineGrid');
  host.innerHTML = (o.layers || []).map((layer) => `
    <div class="pipeline-item" data-tone="${esc(layer.tone)}">
      <div class="pipeline-top"><span class="pipeline-name">${esc(layer.name)}</span><span class="pipeline-state">${esc(layer.status)}</span></div>
      <div class="pipeline-metric">${esc(layer.metric)}</div>
      <div class="pipeline-detail">${esc(layer.detail)}</div>
    </div>`).join('');
}

function renderAlerts() {
  const summary = state.alertSummary || { by_status: { open: 0, acknowledged: 0, resolved: 0 } };
  const statuses = summary.by_status || {};
  const all = (statuses.open || 0) + (statuses.acknowledged || 0) + (statuses.resolved || 0);
  $('#alertCountOpen').textContent = fmtInt(statuses.open || 0);
  $('#alertCountAcknowledged').textContent = fmtInt(statuses.acknowledged || 0);
  $('#alertCountResolved').textContent = fmtInt(statuses.resolved || 0);
  $('#alertCountAll').textContent = fmtInt(all);
  for (const tab of $$('[data-alert-status]')) tab.classList.toggle('is-active', tab.dataset.alertStatus === state.alertFilter);
  const select = $('#alertSeverityFilter');
  if (select.value !== state.alertSeverity) select.value = state.alertSeverity;

  const filtered = state.alerts.filter((item) => (state.alertFilter === 'all' || item.status === state.alertFilter)
    && (!state.alertSeverity || item.severity === state.alertSeverity));
  const body = $('#alertsBody');
  body.innerHTML = filtered.map((item) => `
    <tr>
      <td>${sevBadge(item.severity)}</td>
      <td><button class="link-btn" type="button" data-open-alert="${item.id}">${esc(item.title)}</button><span class="cell-sub">${esc(item.type)}</span></td>
      <td class="cell-ip">${esc(item.ip || '—')}</td>
      <td>×${fmtInt(item.occurrences)}</td>
      <td class="cell-time">${esc(ago(item.last_seen))}<small>${esc(fmtDateTime(item.last_seen))}</small></td>
      <td>${statusBadge(item.status)}</td>
      <td>${esc(item.assignee || '—')}</td>
      <td class="align-right"><button class="btn btn-secondary btn-xs" type="button" data-open-alert="${item.id}">处置</button></td>
    </tr>`).join('');
  $('#alertsEmpty').hidden = filtered.length > 0;
}

function eventMatches(event) {
  const filter = state.eventFilter;
  const type = String(event.type || '');
  if (filter === 'high' && (SEV_ORDER[event.severity] || 0) < 3) return false;
  if (filter === 'request' && !type.startsWith('request.')) return false;
  if (filter === 'ban' && !type.startsWith('ban.')) return false;
  if (filter === 'ingest' && !type.startsWith('ingest.')) return false;
  if (filter === 'system' && (type.startsWith('request.') || type.startsWith('ban.') || type.startsWith('ingest.'))) return false;
  const needle = state.eventSearch.trim().toLowerCase();
  if (!needle) return true;
  const haystack = [event.ip, event.message, event.type, event.layer, event.severity, layerLabel(event.layer)].join(' ').toLowerCase();
  return haystack.includes(needle);
}

function renderTraffic() {
  for (const chip of $$('[data-event-filter]')) chip.classList.toggle('is-active', chip.dataset.eventFilter === state.eventFilter);
  const search = $('#eventSearch');
  if (search.value !== state.eventSearch) search.value = state.eventSearch;
  const filtered = state.events.filter(eventMatches);
  const total = state.events.length;
  $('#eventsCount').textContent = filtered.length === total ? fmtInt(total) : `${fmtInt(filtered.length)} / ${fmtInt(total)}`;
  $('#eventsBody').innerHTML = filtered.map((event) => {
    const details = event.details && typeof event.details === 'object' ? event.details : {};
    const rules = Array.isArray(details.rule_ids) ? details.rule_ids : [];
    const chips = rules.slice(0, 4).map((rule) => `<span class="rule-chip">${esc(rule)}</span>`).join('');
    return `
      <tr>
        <td class="cell-time">${esc(fmtDateTime(event.ts))}<small>${esc(ago(event.ts))}</small></td>
        <td>${sevBadge(event.severity)}</td>
        <td class="cell-ip">${esc(event.ip || '—')}</td>
        <td class="layer-label">${esc(layerLabel(event.layer))}</td>
        <td><div class="event-message">${esc(event.message)}</div><div class="cell-sub">${esc(EVENT_LABEL[event.type] || event.type)}${rules.length ? ' ·' : ''}${chips ? ` <span class="rule-chips">${chips}</span>` : ''}</div></td>
      </tr>`;
  }).join('');
  $('#eventsEmpty').hidden = filtered.length > 0;
}

function renderBans() {
  const activeCount = state.bans.filter((item) => item.active).length;
  $('#bansActiveCount').textContent = fmtInt(activeCount);
  for (const button of $$('[data-ban-filter]')) button.classList.toggle('is-active', button.dataset.banFilter === state.banFilter);
  const search = $('#banSearch');
  if (search.value !== state.banSearch) search.value = state.banSearch;
  const needle = state.banSearch.trim().toLowerCase();
  const filtered = state.bans.filter((ban) => {
    if (state.banFilter === 'active' && !ban.active) return false;
    if (!needle) return true;
    return [ban.ip, ban.reason, ban.source, ban.status].join(' ').toLowerCase().includes(needle);
  });
  $('#bansBody').innerHTML = filtered.map((ban) => `
    <tr class="${ban.active ? '' : 'ban-expired'}">
      <td class="cell-ip">${esc(ban.ip)}</td>
      <td><span class="ban-reason">${esc(ban.reason)}</span><span class="ban-sub"><span class="source-tag source-${esc(ban.source)}">${esc(SOURCE_LABEL[ban.source] || ban.source)}</span>${esc(ban.active ? `到期 ${fmtDateTime(ban.expires_at)}` : (`${ban.status === 'revoked' ? '已解封' : '已过期'} · ${fmtDateTime(ban.expires_at)}`))}</span></td>
      <td class="cell-time">${esc(ban.active ? remaining(ban.expires_at) : '—')}<small>${esc(ban.status === 'active' ? fmtDateTime(ban.expires_at) : '')}</small></td>
      <td><div class="action-row">${ban.active ? `<button class="btn btn-secondary btn-xs" type="button" data-unban="${esc(ban.ip)}">解封</button>` : ''}<button class="btn btn-secondary btn-xs" type="button" data-evidence="${esc(ban.ip)}">证据</button></div></td>
    </tr>`).join('');
  $('#bansEmpty').hidden = filtered.length > 0;
}

function renderPolicies() {
  const feed = state.feed || { rules: [], history: [], last: null, enabled: false };
  const last = feed.last;
  const title = $('#feedStatusTitle');
  title.textContent = last ? `v${last.version}` : (feed.enabled ? '等待首次同步' : '情报订阅未启用');
  const meta = $('#feedStatusMeta');
  meta.textContent = last ? `${fmtIso(last.applied_time)} · ${last.details && last.details.feed ? last.details.feed : '已验签并应用'}` : (feed.manifest || '尚未同步');
  const badges = [];
  if (last) {
    badges.push('<span class="intel-badge verified">ED25519 已验证</span>');
    badges.push(`<span class="intel-badge">${fmtInt(last.ips_active)} IPs</span>`);
    badges.push(`<span class="intel-badge">${fmtInt(last.rules_count)} rules</span>`);
  } else {
    badges.push(`<span class="intel-badge">${feed.enabled ? '待验签' : 'DISABLED'}</span>`);
  }
  $('#intelBadges').innerHTML = badges.join('');
  const history = (feed.history || []).slice(0, 5);
  $('#feedHistory').innerHTML = history.length ? history.map((entry) => `
    <div class="history-item"><strong>v${esc(entry.version)} · ${esc(fmtIso(entry.applied_time))}</strong><p>${fmtInt(entry.ips_active)} 个 IP · ${fmtInt(entry.rules_count)} 条规则</p></div>`).join('')
    : '<p class="history-empty">还没有已应用的情报版本。</p>';
  $('#ruleCounts').innerHTML = `
    <span class="rule-count-pill">${fmtInt(feed.rules_total)} total</span>
    <span class="rule-count-pill">${fmtInt(feed.rules_core)} core</span>
    <span class="rule-count-pill">${fmtInt(feed.rules_custom)} custom</span>`;
  $('#ruleList').innerHTML = (feed.rules || []).map((rule) => `
    <details class="rule-item">
      <summary><span class="rule-id">${esc(rule.id)}</span><span class="rule-message">${esc(rule.message)}</span><span class="rule-rule-meta">$${esc(rule.score)} · ${esc(SEV_LABEL[rule.severity] || rule.severity)}</span></summary>
      <div class="rule-detail"><p>字段：${esc((rule.fields || []).join(', '))}</p><code class="rule-pattern">${esc(rule.pattern)}</code></div>
    </details>`).join('');

  const allowlist = state.allowlist || [];
  $('#allowlistBody').innerHTML = allowlist.map((item) => `
    <tr>
      <td class="cell-ip">${esc(item.network)}</td>
      <td><span class="source-tag">${esc(SOURCE_LABEL[item.source] || item.source)}</span></td>
      <td>${esc(item.note || '—')}</td>
      <td class="cell-time">${esc(item.created_time ? fmtIso(item.created_time) : '—')}</td>
      <td class="align-right">${item.removable ? `<button class="btn btn-secondary btn-xs" type="button" data-allowlist-remove="${esc(item.network)}">移除</button>` : ''}</td>
    </tr>`).join('');
  $('#allowlistEmpty').hidden = allowlist.length > 0;
}

function renderIntegrity() {
  const data = state.integrity;
  if (!data) return;
  const status = data.status || 'pending';
  const card = $('#integrityStatusCard');
  card.dataset.state = status;
  const headings = {
    clean: '文件完整', baseline: '完整性基线已建立', changed: '检测到文件变化', disabled: '完整性监控已关闭',
    not_configured: '尚未配置监控路径', pending: '等待首次检查',
  };
  const stamps = { clean: '正常', baseline: '就绪', changed: '需处理', disabled: '停用', not_configured: '待配置', pending: '待检' };
  const icons = { clean: '✓', baseline: '✓', changed: '!', disabled: '—', not_configured: '—', pending: '…' };
  $('#integrityHeadline').textContent = headings[status] || status;
  $('#integritySummary').textContent = data.summary || '尚未取得完整性状态。';
  $('#integrityStamp').textContent = stamps[status] || status;
  $('#integrityIcon').textContent = icons[status] || '…';
  $('#integrityFiles').textContent = fmtInt(data.files || 0);
  $('#integrityChecked').textContent = data.checked_at ? fmtIso(data.checked_at) : '—';
  const paths = data.watch_paths || [];
  $('#integrityPaths').textContent = paths.length ? paths.join(', ') : '—';
  for (const key of ['added', 'modified', 'removed']) {
    const list = data[key] || [];
    const host = $(`#integrity${key[0].toUpperCase()}${key.slice(1)}`);
    host.innerHTML = list.length ? list.map((path) => `<li>${esc(path)}</li>`).join('') : '<li class="empty-diff">没有变化</li>';
  }
}

function renderIntegrations() {
  const origin = window.location.origin;
  if ($('#ingestSnippet')) {
    $('#ingestSnippet').textContent = [
      `curl -X POST "${origin}/api/ingest/events" \\`,
      '  -H "Authorization: Bearer <INGEST_TOKEN>" \\',
      '  -H "Content-Type: application/json" \\',
      `  -d '{"source":"edr-agent-01","events":[{"type":"auth.failure","severity":"high",`,
      '    "ip":"203.0.113.77","message":"SSH brute force","details":{"user":"root"}}]}\'',
    ].join('\n');
  }
  $('#healthUrl').textContent = `${origin}/healthz`;
  $('#readyUrl').textContent = `${origin}/readyz`;
  $('#metricsUrl').textContent = `${origin}/metrics`;

  const tokens = state.tokens || [];
  $('#tokensBody').innerHTML = tokens.map((item) => `
    <tr>
      <td><strong>${esc(item.name)}</strong></td>
      <td><span class="badge badge-blue no-dot">${esc(item.role)}</span></td>
      <td class="cell-ip">${esc(item.prefix)}…</td>
      <td class="cell-time">${esc(item.last_used_time ? fmtIso(item.last_used_time) : '从未使用')}</td>
      <td>${item.active ? '<span class="badge badge-green">有效</span>' : '<span class="badge badge-neutral">已吊销</span>'}</td>
      <td class="align-right">${item.active ? `<button class="btn btn-secondary btn-xs" type="button" data-token-revoke="${item.id}">吊销</button>` : ''}</td>
    </tr>`).join('');
  $('#tokensEmpty').hidden = tokens.length > 0;
  const demoTools = $('#demoTools');
  if (demoTools) demoTools.hidden = !(state.overview && state.overview.demo);
}

function findAlert(id) {
  return state.alerts.find((item) => Number(item.id) === Number(id));
}

function openAlertDrawer(id) {
  const alert = findAlert(id);
  if (!alert) return;
  state.selectedAlertId = alert.id;
  $('#adId').textContent = alert.id;
  $('#adTitle').textContent = alert.title;
  $('#adSeverity').textContent = SEV_LABEL[alert.severity] || alert.severity;
  $('#adIp').textContent = alert.ip || '—';
  $('#adOccurrences').textContent = `×${fmtInt(alert.occurrences)}`;
  $('#adLastSeen').textContent = `${fmtDateTime(alert.last_seen)} (${ago(alert.last_seen)})`;
  $('#adType').textContent = alert.type;
  $('#adLayer').textContent = layerLabel(alert.layer);
  $('#adDescription').textContent = pretty(alert.description);
  $('#adStatusSelect').value = alert.status;
  $('#adAssigneeInput').value = alert.assignee || '';
  $('#adNoteInput').value = alert.note || '';
  $('#alertDrawerBackdrop').hidden = false;
  document.body.style.overflow = 'hidden';
}

function closeAlertDrawer() {
  const backdrop = $('#alertDrawerBackdrop');
  if (!backdrop) return;
  backdrop.hidden = true;
  document.body.style.overflow = '';
  state.selectedAlertId = null;
}

async function saveAlert() {
  const id = state.selectedAlertId;
  if (!id) return;
  const button = $('#alertSave');
  button.disabled = true;
  try {
    const response = await api('/api/alerts/update', {
      method: 'POST',
      body: {
        id,
        status: $('#adStatusSelect').value,
        assignee: $('#adAssigneeInput').value,
        note: $('#adNoteInput').value,
      },
    });
    closeAlertDrawer();
    toast(`告警 #${id} 已更新为「${STATUS_LABEL[response.alert.status] || response.alert.status}」`);
    await refresh();
  } catch (err) {
    if (!(err instanceof AuthError)) toast(err.message, true);
  } finally {
    button.disabled = false;
  }
}

async function copyText(text, successMessage) {
  try {
    await navigator.clipboard.writeText(text);
    toast(successMessage || '已复制');
  } catch (_err) {
    toast('浏览器不允许访问剪贴板，请手动选择复制。', true);
  }
}

function switchAlertFilter(value) {
  state.alertFilter = value;
  renderAlerts();
}

function switchEventFilter(value) {
  state.eventFilter = value;
  renderTraffic();
}

function switchBanFilter(value) {
  state.banFilter = value;
  renderBans();
}

async function runQuickAction(button, task, successMessage) {
  button.disabled = true;
  try {
    const result = await task();
    if (successMessage) toast(typeof successMessage === 'function' ? successMessage(result) : successMessage);
    await refresh();
    return result;
  } catch (err) {
    if (!(err instanceof AuthError)) toast(err.message || '操作失败', true);
    return null;
  } finally {
    button.disabled = false;
  }
}

async function syncIntelligence(button) {
  await runQuickAction(button, () => api('/api/sync', { method: 'POST', body: {} }), (result) => result.message || '情报同步完成');
}

async function handleUnban(ip) {
  if (!window.confirm(`确认解除 ${ip} 的封禁？`)) return;
  try {
    const result = await api('/api/unban', { method: 'POST', body: { ip } });
    toast(`已解除 ${ip} 的封禁`);
    await refresh();
  } catch (err) {
    if (!(err instanceof AuthError)) toast(err.message, true);
  }
}

async function handleEvidence(ip) {
  try {
    const payload = await api(`/api/evidence?ip=${encodeURIComponent(ip)}`);
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `citadel-evidence-${ip.replace(/[^a-zA-Z0-9._-]/g, '_')}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    toast(`已导出 ${ip} 的证据包`);
  } catch (err) {
    if (!(err instanceof AuthError)) toast(err.message, true);
  }
}

async function handleAllowlistRemove(network) {
  if (!window.confirm(`确认从白名单移除 ${network}？`)) return;
  try {
    await api('/api/allowlist/remove', { method: 'POST', body: { network } });
    toast(`已移除白名单 ${network}`);
    await refresh();
  } catch (err) {
    if (!(err instanceof AuthError)) toast(err.message, true);
  }
}

async function handleTokenRevoke(id) {
  if (!window.confirm('确认吊销这个 API 令牌？吊销后立即生效。')) return;
  try {
    await api('/api/tokens/revoke', { method: 'POST', body: { id: Number(id) } });
    toast('令牌已吊销');
    await refresh();
  } catch (err) {
    if (!(err instanceof AuthError)) toast(err.message, true);
  }
}

async function handleDrill(button, kind) {
  button.disabled = true;
  const result = $('#drillResult');
  try {
    const data = await api('/api/simulate', { method: 'POST', body: { kind } });
    const summary = data.summary || data.label || kind;
    if (result) result.textContent = data.ok ? `已发送测试信号：${data.label || kind} — ${summary}` : `发送失败：${data.error || '未知错误'}`;
    toast(data.ok ? `测试信号已发送：${data.label || kind}` : '测试信号发送失败', !data.ok);
    await refresh();
  } catch (err) {
    if (!(err instanceof AuthError)) toast(err.message, true);
  } finally {
    button.disabled = false;
  }
}

function updateClock() {
  const node = $('#liveClock');
  if (!node) return;
  const d = new Date();
  node.textContent = d.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

function bindEvents() {
  $('#loginForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector('button[type="submit"]');
    button.disabled = true;
    await loginWithToken($('#tokenInput').value);
    button.disabled = false;
  });
  $('#logoutBtn').addEventListener('click', () => {
    state.authenticated = false;
    state.token = '';
    state.me = null;
    sessionStorage.removeItem(TOKEN_KEY);
    showLogin('');
    $('#tokenInput').value = '';
  });

  document.addEventListener('click', (event) => {
    const nav = event.target.closest('.nav-item[data-view]');
    if (nav) { switchView(nav.dataset.view); return; }
    const goto = event.target.closest('[data-goto]');
    if (goto) { switchView(goto.dataset.goto); return; }
    const openAlert = event.target.closest('[data-open-alert]');
    if (openAlert) {
      switchView('alerts', false);
      openAlertDrawer(openAlert.dataset.openAlert);
      return;
    }
    const alertTab = event.target.closest('[data-alert-status]');
    if (alertTab) { switchAlertFilter(alertTab.dataset.alertStatus); return; }
    const eventChip = event.target.closest('[data-event-filter]');
    if (eventChip) { switchEventFilter(eventChip.dataset.eventFilter); return; }
    const banTab = event.target.closest('[data-ban-filter]');
    if (banTab) { switchBanFilter(banTab.dataset.banFilter); return; }
    const unban = event.target.closest('[data-unban]');
    if (unban) { handleUnban(unban.dataset.unban); return; }
    const evidence = event.target.closest('[data-evidence]');
    if (evidence) { handleEvidence(evidence.dataset.evidence); return; }
    const removeAllow = event.target.closest('[data-allowlist-remove]');
    if (removeAllow) { handleAllowlistRemove(removeAllow.dataset.allowlistRemove); return; }
    const revoke = event.target.closest('[data-token-revoke]');
    if (revoke) { handleTokenRevoke(revoke.dataset.tokenRevoke); return; }
    const drill = event.target.closest('[data-drill]');
    if (drill) { handleDrill(drill, drill.dataset.drill); return; }
    if (event.target.id === 'alertDrawerBackdrop') closeAlertDrawer();
    if (event.target.closest('#alertDrawerClose, #alertCancel')) closeAlertDrawer();
    if (event.target.closest('#alertSave')) saveAlert();
  });

  $('#alertSeverityFilter').addEventListener('change', (event) => {
    state.alertSeverity = event.target.value;
    renderAlerts();
  });
  $('#eventSearch').addEventListener('input', (event) => {
    state.eventSearch = event.target.value;
    renderTraffic();
  });
  $('#banSearch').addEventListener('input', (event) => {
    state.banSearch = event.target.value;
    renderBans();
  });
  $('#eventsRefresh').addEventListener('click', () => refresh().then(() => toast('日志已刷新')));
  $('#syncTop').addEventListener('click', () => syncIntelligence($('#syncTop')));
  $('#syncIntelBtn').addEventListener('click', () => syncIntelligence($('#syncIntelBtn')));
  $('#integrityCheckBtn').addEventListener('click', async (event) => {
    const button = event.currentTarget;
    await runQuickAction(button, () => api('/api/integrity/check', { method: 'POST', body: {} }), (result) => result.summary || '完整性巡检完成');
  });

  $('#banForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector('button[type="submit"]');
    button.disabled = true;
    try {
      const body = { ip: $('#banIp').value.trim(), minutes: Number($('#banMinutes').value || 60), reason: $('#banReason').value.trim() };
      await api('/api/ban', { method: 'POST', body });
      $('#banIp').value = '';
      toast(`已封禁 ${body.ip}`);
      await refresh();
    } catch (err) {
      if (!(err instanceof AuthError)) toast(err.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $('#allowlistForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector('button[type="submit"]');
    button.disabled = true;
    try {
      const result = await api('/api/allowlist', { method: 'POST', body: { network: $('#allowlistNetwork').value.trim(), note: $('#allowlistNote').value.trim() } });
      $('#allowlistNetwork').value = '';
      $('#allowlistNote').value = '';
      toast(result.revoked_bans && result.revoked_bans.length ? `白名单已添加，并解除 ${result.revoked_bans.length} 个封禁` : `白名单已添加：${result.network}`);
      await refresh();
    } catch (err) {
      if (!(err instanceof AuthError)) toast(err.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $('#tokenForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector('button[type="submit"]');
    button.disabled = true;
    try {
      const data = await api('/api/tokens', { method: 'POST', body: { name: $('#tokenName').value.trim(), role: $('#tokenRole').value } });
      $('#generatedToken').value = data.token;
      $('#generatedTokenWrap').hidden = false;
      $('#tokenName').value = '';
      toast('API 令牌已创建；请立即复制保存，令牌不会再显示。');
      await refresh();
    } catch (err) {
      if (!(err instanceof AuthError)) toast(err.message, true);
    } finally {
      button.disabled = false;
    }
  });

  $('#copyTokenBtn').addEventListener('click', () => copyText($('#generatedToken').value, '新令牌已复制'));
  $('#copyIngestBtn').addEventListener('click', () => copyText($('#ingestSnippet').textContent, '事件接入示例已复制'));

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !$('#alertDrawerBackdrop').hidden) closeAlertDrawer();
  });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && state.authenticated) refresh();
  });
  updateClock();
  window.setInterval(updateClock, 1000);
}

function boot() {
  bindEvents();
  const hash = window.location.hash || '';
  const match = hash.match(/[#&]token=([^&]+)/);
  if (match) {
    try { state.token = decodeURIComponent(match[1]); } catch (_err) { state.token = ''; }
    if (window.history && window.history.replaceState) window.history.replaceState(null, '', window.location.pathname);
  }
  if (!state.token) state.token = sessionStorage.getItem(TOKEN_KEY) || '';
  if (state.token) {
    loginWithToken(state.token);
  } else {
    showLogin('');
  }
}

document.addEventListener('DOMContentLoaded', boot);

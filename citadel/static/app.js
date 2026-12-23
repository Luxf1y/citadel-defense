(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const TOKEN_KEY = "citadel.console.token";
  const MAX_EVENTS = 200;

  const LAYER_LABEL = {
    outer_wall: "外墙",
    moat: "护城河",
    barbican: "瓮城",
    inner_wall: "内墙",
    beacon: "烽火台",
    keep: "帅帐",
    system: "系统",
  };
  const SEVERITY_LABEL = { critical: "危急", high: "高危", medium: "中危", low: "低", info: "提示" };
  const SOURCE_LABEL = { auto: "自动", manual: "手动", threat_feed: "情报" };
  const FIELD_LABEL = { path: "路径", query: "查询串", body: "请求体", user_agent: "UA", method: "方法" };
  const VIEW_META = {
    overview: { title: "城防总览", sub: "城防总览" },
    events: { title: "烽火事件流", sub: "烽火台 / 事件流" },
    bans: { title: "封禁名册", sub: "外墙 / 封禁名册" },
    intel: { title: "规则与情报", sub: "帅帐 / 规则与情报" },
    integrity: { title: "内墙体检", sub: "内墙 / 文件完整性" },
    drill: { title: "本地演练场", sub: "演练场 / 本机回环" },
  };
  const TRIGGER_LABEL = {
    startup: "启动时自动同步",
    schedule: "后台定时同步",
    dashboard: "控制台手动同步",
    cli: "命令行同步",
    test: "测试同步",
  };

  class AuthError extends Error {}

  const state = {
    token: "",
    authed: false,
    view: "overview",
    overview: null,
    events: [],
    bans: [],
    feed: null,
    integrity: null,
    eventFilter: "all",
    eventSearch: "",
    banFilter: "active",
    refreshBusy: false,
    refreshChain: Promise.resolve(),
    pollTimer: null,
    clockTimer: null,
    syncBusy: false,
    lastToastAt: 0,
    highlightedLayer: null,
  };

  const dom = {};

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;",
    }[ch]));
  }

  function num(value) {
    return Number(value || 0).toLocaleString("en-US");
  }

  function formatTime(ts) {
    if (ts === null || ts === undefined) return "—";
    const date = typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleTimeString("zh-CN", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function formatDateTime(ts) {
    if (ts === null || ts === undefined) return "—";
    const date = typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleString("zh-CN", {
      year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
    });
  }

  function timeAgo(ts) {
    const seconds = Math.max(0, Math.floor(Date.now() / 1000 - Number(ts)));
    if (seconds < 10) return "刚刚";
    if (seconds < 60) return `${seconds} 秒前`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`;
    return `${Math.floor(seconds / 86400)} 天前`;
  }

  function formatDuration(seconds) {
    const value = Math.max(0, Math.round(Number(seconds) || 0));
    if (value < 60) return `${value} 秒`;
    if (value < 3600) return `${Math.round(value / 60)} 分钟`;
    if (value < 86400) {
      const hours = Math.floor(value / 3600);
      const mins = Math.round((value % 3600) / 60);
      return mins ? `${hours} 小时 ${mins} 分` : `${hours} 小时`;
    }
    const days = Math.floor(value / 86400);
    const hours = Math.round((value % 86400) / 3600);
    return hours ? `${days} 天 ${hours} 小时` : `${days} 天`;
  }

  function remaining(expiresAt) {
    const seconds = Math.round(Number(expiresAt) - Date.now() / 1000);
    return seconds > 0 ? `还剩 ${formatDuration(seconds)}` : "已到期";
  }

  function severityBadge(severity) {
    const key = ["critical", "high", "medium", "low", "info"].includes(severity) ? severity : "info";
    return `<span class="sev-badge sev-${key}">${esc(SEVERITY_LABEL[key])}</span>`;
  }

  function emptyFeed(message) {
    return `<div class="feed-empty">${esc(message)}</div>`;
  }

  // ------------------------------------------------------------------ API layer
  async function api(path, options = {}) {
    const fetchOptions = { method: options.method || "GET", headers: new Headers(options.headers || {}), cache: "no-store" };
    if (options.body !== undefined) {
      fetchOptions.headers.set("Content-Type", "application/json");
      fetchOptions.body = JSON.stringify(options.body);
    }
    if (state.token) fetchOptions.headers.set("Authorization", `Bearer ${state.token}`);
    let response;
    try {
      response = await fetch(path, fetchOptions);
    } catch (_error) {
      throw new Error("无法连接本机控制台。请确认服务仍在运行。");
    }
    const text = await response.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (_error) { data = { error: text }; }
    }
    if (response.status === 401) {
      throw new AuthError(data?.message || "控制台令牌无效或已过期");
    }
    if (!response.ok) {
      throw new Error(data?.message || data?.error || `请求失败（HTTP ${response.status}）`);
    }
    return data;
  }

  function showToast(message, error = false) {
    if (!message) return;
    dom.toast.textContent = message;
    dom.toast.classList.toggle("is-error", error);
    dom.toast.classList.add("is-show");
    window.clearTimeout(showToast.timer);
    showToast.timer = window.setTimeout(() => dom.toast.classList.remove("is-show"), 3600);
  }

  function handleApiError(error, throttle = false) {
    if (error instanceof AuthError) {
      state.token = "";
      sessionStorage.removeItem(TOKEN_KEY);
      showLogin("令牌无效或已失效，请重新输入。");
      return;
    }
    if (throttle && Date.now() - state.lastToastAt < 12000) return;
    state.lastToastAt = Date.now();
    showToast(error?.message || String(error), true);
  }

  // ------------------------------------------------------------------ auth/session
  function showLogin(message = "") {
    state.authed = false;
    dom.app.hidden = true;
    dom.loginScreen.hidden = false;
    dom.loginError.textContent = message;
    dom.loginCard.hidden = false;
    if (state.pollTimer) {
      window.clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    window.setTimeout(() => dom.tokenInput.focus(), 60);
  }

  function enterApp() {
    state.authed = true;
    dom.loginScreen.hidden = true;
    dom.app.hidden = false;
    if (!state.pollTimer) {
      state.pollTimer = window.setInterval(() => {
        if (!document.hidden) refresh(false);
      }, 5000);
    }
    refresh(true);
  }

  async function startFromToken() {
    if (!state.token) {
      showLogin();
      return;
    }
    try {
      await api("/api/overview");
      enterApp();
    } catch (error) {
      if (error instanceof AuthError) {
        sessionStorage.removeItem(TOKEN_KEY);
        state.token = "";
        showLogin("令牌无效或已失效，请重新输入。");
      } else {
        showLogin(error.message || "无法连接本机控制台");
      }
    }
  }

  async function submitLogin(event) {
    event.preventDefault();
    const token = dom.tokenInput.value.trim();
    if (!token) {
      dom.loginError.textContent = "请输入控制台令牌。";
      return;
    }
    const button = $("button[type=submit]", dom.loginForm);
    button.disabled = true;
    dom.loginError.textContent = "";
    const previous = state.token;
    state.token = token;
    try {
      await api("/api/overview");
      sessionStorage.setItem(TOKEN_KEY, token);
      dom.tokenInput.value = "";
      enterApp();
    } catch (error) {
      state.token = previous;
      dom.loginError.textContent = error instanceof AuthError ? "令牌不正确，请重试。" : (error.message || "登录失败");
    } finally {
      button.disabled = false;
    }
  }

  function tokenFromHash() {
    const match = window.location.hash.match(/^#token=(.+)$/);
    if (!match) return;
    try {
      const token = decodeURIComponent(match[1]);
      if (token) {
        state.token = token;
        sessionStorage.setItem(TOKEN_KEY, token);
      }
    } catch (_error) { /* ignore malformed fragment */ }
    // Remove the credential from the address bar/history after capturing it.
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }

  // ------------------------------------------------------------------ refresh
  function refresh(force = false) {
    if (!state.authed) return Promise.resolve();
    if (state.refreshBusy) {
      if (!force) return state.refreshChain;
      return state.refreshChain.then(() => refresh(true));
    }
    state.refreshBusy = true;
    state.refreshChain = doRefresh()
      .catch((error) => handleApiError(error, !force))
      .finally(() => { state.refreshBusy = false; });
    return state.refreshChain;
  }

  async function doRefresh() {
    const view = state.view;
    const jobs = [api("/api/overview"), api(`/api/events?limit=${MAX_EVENTS}`)];
    if (view === "bans") jobs.push(api("/api/bans"));
    if (view === "intel") jobs.push(api("/api/feed"));
    if (view === "integrity") jobs.push(api("/api/integrity"));
    const results = await Promise.all(jobs);
    state.overview = results[0];
    state.events = results[1].events || [];
    if (view === "bans") {
      state.bans = results[2].bans || [];
      renderBans();
    } else if (view === "intel") {
      state.feed = results[2];
      renderIntel();
    } else if (view === "integrity") {
      state.integrity = results[2];
      renderIntegrity();
    }
    renderShell();
    renderOverview();
    renderEvents();
  }

  // ------------------------------------------------------------------ shell
  function renderShell() {
    const overview = state.overview;
    if (!overview) return;
    dom.modePill.textContent = overview.demo ? "演练模式" : "生产模式";
    dom.modePill.classList.toggle("pill-accent", overview.demo);
    dom.enforcementPill.textContent = overview.enforcement.label;
    dom.sideEnforcement.textContent = overview.enforcement.label;
    dom.sideVersion.textContent = `v${overview.version}`;
    dom.syncTop.querySelector("span").textContent = overview.demo ? "同步情报" : "同步情报";
    dom.topbarSubtitle.textContent = VIEW_META[state.view].sub;
    document.title = `${VIEW_META[state.view].title} · 城防 Citadel`;

    const noticeStrong = $("strong", dom.demoNotice);
    const noticeSigil = $(".notice-sigil", dom.demoNotice);
    if (overview.demo) {
      noticeSigil.textContent = "演";
      noticeStrong.textContent = "演练模式 · 仅本机回环地址";
      dom.enforcementNote.textContent = overview.enforcement.note;
      dom.noticeMono.textContent = "127.0.0.1";
    } else {
      const preflight = overview.enforcement.preflight || {};
      noticeSigil.textContent = preflight.ok ? "防" : "!";
      noticeStrong.textContent = preflight.ok ? "生产模式 · 守卫已上线" : "生产模式 · 内核驱动待检查";
      dom.enforcementNote.textContent = overview.enforcement.note + (preflight.ok ? "" : ` ${preflight.message || ""}`);
      dom.noticeMono.textContent = String(overview.enforcement.mode || "").toUpperCase();
    }
  }

  function renderOverview() {
    const overview = state.overview;
    if (!overview) return;
    const stats = overview.stats;
    const threat = overview.threat;

    dom.kpiRequests.textContent = num(stats.requests_24h);
    dom.kpiBlocked.textContent = num(stats.blocked_24h);
    dom.kpiBans.textContent = num(stats.active_bans);
    dom.kpiHigh.textContent = num(stats.high_events_24h);
    dom.kpiRequestsSub.textContent = stats.requests_24h ? `正常放行 ${num(stats.allowed_24h)} 次` : "等待本机演练流量";
    const rate = stats.requests_24h ? Math.round((stats.blocked_24h / stats.requests_24h) * 100) : 0;
    dom.kpiBlockedSub.textContent = `拦截率 ${rate}% · 由各层联防完成`;
    dom.kpiBansSub.textContent = `${overview.enforcement.label} · 近 24h 自动封禁 ${num(stats.auto_bans_24h)}`;
    dom.kpiHighSub.textContent = `活跃风险来源 ${num(stats.risk_sources)} 个`;

    dom.threatSeal.dataset.level = threat.level;
    dom.threatLabel.textContent = threat.label;
    dom.threatSummary.textContent = threat.detail;
    dom.threatDetail.textContent = threat.level === "alert"
      ? "多道烽火同时燃起，建议立即查看事件流。"
      : threat.level === "guarded"
        ? "城防已察觉异动，正在积累研判依据。"
        : "城防各层正在安静值守。";

    const layers = overview.layers || [];
    dom.fortressPill.textContent = layers.some((layer) => layer.tone === "alert")
      ? "有内墙告警"
      : layers.filter((layer) => layer.tone === "warn").length > 0
        ? "部分层待配置"
        : "六层在岗";

    // Map glow follows the same live layer state as the cards below.
    for (const group of $$(".fort-layer[data-layer-node]", dom.fortressSvg)) {
      const layer = layers.find((item) => item.id === group.dataset.layerNode);
      group.classList.toggle("is-alert", layer?.tone === "alert");
      group.classList.toggle("is-warn", layer?.tone === "warn");
    }

    dom.layerGrid.innerHTML = layers.map((layer) => `
      <div class="layer-card" data-layer-card="${esc(layer.id)}" data-tone="${esc(layer.tone)}">
        <div class="layer-card-top">
          <span class="layer-name">${esc(layer.name)}</span>
          <span class="layer-state">${esc(layer.status)}</span>
        </div>
        <div class="layer-metric">${esc(layer.metric)}</div>
        <div class="layer-detail">${esc(layer.detail)}</div>
      </div>
    `).join("");

    renderOverviewEvents();
    renderPulse();
  }

  function feedItem(event, count = 1) {
    const ip = event.ip || "无来源";
    const countBadge = count > 1 ? `<span class="feed-count" title="同一来源在 5 分钟内的同类事件">×${num(count)}</span>` : "";
    return `
      <div class="feed-item">
        <span class="feed-dot sev-${esc(event.severity)}"></span>
        <div>
          <div class="feed-message">${esc(event.message)}</div>
          <div class="feed-meta">
            <span>${esc(timeAgo(event.ts))}</span>
            <span class="meta-layer">${esc(LAYER_LABEL[event.layer] || event.layer)}</span>
            <span class="meta-ip">${esc(ip)}</span>
            ${countBadge}
          </div>
        </div>
      </div>
    `;
  }

  function renderOverviewEvents() {
    // The full event log keeps every request. For the overview only, group
    // identical events from the same source in the same five-minute bucket,
    // so a burst of blocked retries cannot bury the interesting signals.
    const groups = new Map();
    for (const event of state.events) {
      const bucket = Math.floor(Number(event.ts) / 300);
      const key = [bucket, event.layer, event.type, event.severity, event.ip || "", event.message].join("|");
      if (groups.has(key)) {
        groups.get(key).count += 1;
      } else {
        groups.set(key, { event, count: 1 });
      }
    }
    const recent = Array.from(groups.values()).slice(0, 6);
    dom.overviewEvents.innerHTML = recent.length
      ? recent.map(({ event, count }) => feedItem(event, count)).join("")
      : emptyFeed("还没有事件。去演练场发起一次本机训练流量吧。");
  }

  function renderPulse() {
    const overview = state.overview;
    if (!overview) return;
    const series = overview.timeline || [];
    const max = Math.max(1, ...series);
    dom.pulseBars.innerHTML = series
      .map((value) => `<span class="pulse-bar" title="${value} 次请求"></span>`)
      .join("");
    $$(".pulse-bar", dom.pulseBars).forEach((bar, index) => {
      bar.style.height = `${Math.max(7, Math.round((series[index] / max) * 94))}%`;
    });
    dom.pulseBars.setAttribute("aria-label", `近 20 分钟请求量柱状图，共 ${series.reduce((a, b) => a + b, 0)} 次请求`);

    const attackers = overview.top_attackers || [];
    const attackerMax = Math.max(1, ...attackers.map((item) => item.hits));
    dom.topAttackers.innerHTML = attackers.length
      ? attackers.map((item) => `
          <div class="attacker-row">
            <span class="attacker-ip" title="${esc(item.ip)}">${esc(item.ip)}</span>
            <span class="attacker-meter"><i data-width="${Math.round(item.hits / attackerMax * 100)}"></i></span>
            <span class="attacker-count">${num(item.hits)}</span>
          </div>
        `).join("")
      : '<div class="attacker-empty">目前没有异常来源，风平浪静。</div>';
    $$(".attacker-meter i", dom.topAttackers).forEach((meter) => {
      meter.style.width = `${meter.dataset.width}%`;
    });
  }

  // ------------------------------------------------------------------ events view
  function eventMatches(event) {
    const type = event.type || "";
    switch (state.eventFilter) {
      case "high":
        if (!["high", "critical"].includes(event.severity)) return false;
        break;
      case "request":
        if (!type.startsWith("request.")) return false;
        break;
      case "ban":
        if (!type.startsWith("ban.")) return false;
        break;
      case "system":
        if (!["feed", "integrity", "system", "simulation", "beacon", "upstream"].some((prefix) => type.startsWith(`${prefix}.`))) return false;
        break;
      default:
        break;
    }
    const needle = state.eventSearch.trim().toLowerCase();
    if (!needle) return true;
    const rules = Array.isArray(event.details?.rule_ids) ? event.details.rule_ids.join(" ") : "";
    const haystack = [
      event.ip || "", event.message || "", event.type || "", event.layer || "",
      LAYER_LABEL[event.layer] || "", rules,
    ].join(" ").toLowerCase();
    return haystack.includes(needle);
  }

  function renderEvents() {
    const filtered = state.events.filter(eventMatches);
    dom.eventsCount.textContent = num(filtered.length);
    dom.eventsEmpty.hidden = filtered.length !== 0;
    dom.eventsBody.innerHTML = filtered.map((event) => {
      const ids = Array.isArray(event.details?.rule_ids) ? event.details.rule_ids : [];
      const ruleHtml = ids.length
        ? `<div class="rule-chips">${ids.slice(0, 4).map((id) => `<span class="rule-chip">${esc(id)}</span>`).join("")}</div>`
        : "";
      return `
        <tr>
          <td class="cell-time" title="${esc(event.time || "")}">${esc(formatTime(event.ts))}<br><span class="cell-muted">${esc(timeAgo(event.ts))}</span></td>
          <td>${severityBadge(event.severity)}</td>
          <td><span class="layer-badge">${esc(LAYER_LABEL[event.layer] || event.layer)}</span></td>
          <td class="cell-ip">${esc(event.ip || "—")}</td>
          <td><div class="event-message">${esc(event.message)}</div>${ruleHtml}</td>
        </tr>
      `;
    }).join("");
    $$(".filter-chip[data-event-filter]").forEach((chip) => {
      chip.classList.toggle("is-active", chip.dataset.eventFilter === state.eventFilter);
    });
  }

  // -------------------------------------------------------------------- bans view
  function renderBans() {
    const active = state.bans.filter((ban) => ban.active);
    dom.bansActiveCount.textContent = num(active.length);
    const visible = state.bans
      .filter((ban) => state.banFilter === "all" || ban.active)
      .slice()
      .sort((a, b) => Number(b.active) - Number(a.active) || Number(b.expires_at) - Number(a.expires_at));
    dom.bansEmpty.hidden = visible.length !== 0;
    dom.bansBody.innerHTML = visible.map((ban) => {
      const source = SOURCE_LABEL[ban.source] || ban.source || "未知";
      const status = ban.active ? "" : ban.status === "revoked" ? "已解封" : "已过期";
      const timing = ban.active ? remaining(ban.expires_at) : status;
      const action = ban.active
        ? `<button class="unban-btn" type="button" data-unban="${esc(ban.ip)}">解封</button>`
        : '<span class="cell-muted">—</span>';
      return `
        <tr class="${ban.active ? "" : "ban-expired"}">
          <td class="cell-ip">${esc(ban.ip)}<span class="ban-sub">${esc(timing)}</span></td>
          <td><span class="source-tag source-${esc(ban.source)}">${esc(source)}</span><span class="ban-reason">${esc(ban.reason)}</span><span class="ban-sub">签发 ${esc(formatDateTime(ban.issued_at))}</span></td>
          <td class="cell-time">${esc(formatDateTime(ban.expires_at))}<span class="ban-sub">${esc(status || "到期自动解除")}</span></td>
          <td>${action}</td>
        </tr>
      `;
    }).join("");
    $$("[data-ban-filter]").forEach((button) => {
      button.classList.toggle("is-active", button.dataset.banFilter === state.banFilter);
    });
  }

  async function submitBan(event) {
    event.preventDefault();
    const ip = dom.banIp.value.trim();
    const minutes = Number(dom.banMinutes.value);
    const reason = dom.banReason.value.trim() || "管理员手动封禁";
    if (!ip) {
      showToast("请填写要封禁的 IP 地址。", true);
      dom.banIp.focus();
      return;
    }
    if (!Number.isFinite(minutes) || minutes < 1) {
      showToast("封禁时长至少为 1 分钟。", true);
      dom.banMinutes.focus();
      return;
    }
    const button = $("button[type=submit]", dom.banForm);
    button.disabled = true;
    try {
      const result = await api("/api/ban", { method: "POST", body: { ip, minutes, reason } });
      showToast(`已封禁 ${result.ban.ip}，到期时间 ${formatDateTime(result.ban.expires_at)}`);
      dom.banIp.value = "";
      dom.banMinutes.value = "60";
      dom.banReason.value = "管理员研判后手动封禁";
      state.bans = (await api("/api/bans")).bans || [];
      renderBans();
      refresh(true);
    } catch (error) {
      handleApiError(error);
    } finally {
      button.disabled = false;
    }
  }

  async function unban(ip) {
    const button = $(`[data-unban="${CSS.escape(ip)}"]`, dom.bansBody);
    if (button) button.disabled = true;
    try {
      const result = await api("/api/unban", { method: "POST", body: { ip } });
      showToast(`已解封 ${ip}`);
      state.bans = (await api("/api/bans")).bans || [];
      renderBans();
      refresh(true);
    } catch (error) {
      handleApiError(error);
      if (button) button.disabled = false;
    }
  }

  // ------------------------------------------------------------------- intel view
  function renderIntel() {
    const feed = state.feed;
    if (!feed) return;
    const last = feed.last;
    dom.rulesTotalView.textContent = num(feed.rules_total);
    dom.syncEveryPill.textContent = `每 ${formatDuration(feed.sync_seconds)}`;
    dom.ruleCounts.innerHTML = `
      <span class="rule-count-pill">核心 ${num(feed.rules_core)}</span>
      <span class="rule-count-pill">情报 ${num(feed.rules_custom)}</span>
      <span class="rule-count-pill">合计 ${num(feed.rules_total)}</span>
    `;
    if (last) {
      dom.feedHeadline.textContent = `v${last.version} · ${last.details?.feed || "签名情报"}`;
      dom.feedMeta.textContent = `应用于 ${formatDateTime(last.applied_at)}（${timeAgo(last.applied_at)}）· ${num(last.ips_active)} 条 IP · ${num(last.rules_count)} 条规则`;
      const stats = last.details?.ban_stats || {};
      dom.intelBadges.innerHTML = `
        <span class="intel-badge is-verified">✓ Ed25519 签名已验证</span>
        <span class="intel-badge">SHA-256 ${esc(String(last.manifest_sha256 || "").slice(0, 12))}…</span>
        <span class="intel-badge">来源 ${esc(last.details?.feed || "—")}</span>
        <span class="intel-badge">IP 新增 ${num(stats.added || 0)} / 续期 ${num(stats.refreshed || 0)} / 跳过 ${num(last.details?.skipped_policy || 0)}</span>
      `;
    } else {
      dom.feedHeadline.textContent = "等待首个情报包";
      dom.feedMeta.textContent = feed.enabled ? "尚未应用签名情报" : "情报订阅未启用";
      dom.intelBadges.innerHTML = '<span class="intel-badge">尚未验签</span>';
    }
    const history = feed.history || [];
    dom.feedHistory.innerHTML = history.length
      ? history.map((item) => {
          const details = item.details || {};
          const trig = TRIGGER_LABEL[details.trigger] || details.trigger || "同步";
          const stats = details.ban_stats || {};
          return `
            <div class="history-item">
              <strong>v${esc(item.version)} · 已验签</strong>
              <p>${esc(trig)} · ${esc(formatDateTime(item.applied_at))}<br>${num(item.ips_active)} 条 IP · ${num(item.rules_count)} 条规则 · 新封/续期 ${num(stats.added || 0)}/${num(stats.refreshed || 0)}</p>
              <small>manifest ${esc(String(item.manifest_sha256 || "").slice(0, 18))}…</small>
            </div>
          `;
        }).join("")
      : '<div class="history-empty">还没有成功应用的情报版本。点击“立即同步并验签”开始。</div>';
    const rules = (feed.rules || []).slice().sort((a, b) => Number(b.id.startsWith("core.")) - Number(a.id.startsWith("core.")));
    dom.ruleList.innerHTML = rules.map((rule) => `
      <details class="rule-item">
        <summary>
          <span class="rule-id">${esc(rule.id)}</span>
          <span class="rule-message">${esc(rule.message)}</span>
          <span class="rule-rule-meta">${esc(rule.score)} 分 · ${esc(SEVERITY_LABEL[rule.severity] || rule.severity)}</span>
        </summary>
        <div class="rule-detail">
          <p>检查字段：${esc((rule.fields || []).map((field) => FIELD_LABEL[field] || field).join(" / "))}。命中后按 ${esc(rule.score)} 风险分累计，并由外层城墙拦截。</p>
          <code class="rule-pattern">${esc(rule.pattern)}</code>
        </div>
      </details>
    `).join("");
  }

  async function syncFeed(button) {
    if (state.syncBusy) return;
    state.syncBusy = true;
    const original = button.querySelector("span")?.textContent;
    if (button === dom.syncTop) {
      button.disabled = true;
      button.querySelector("span").textContent = "验签中…";
    } else {
      button.disabled = true;
      button.textContent = "同步并验签中…";
    }
    try {
      const result = await api("/api/sync", { method: "POST" });
      if (result.ok) {
        showToast(result.message || `情报 v${result.version} 已通过验签并应用`);
      } else if (result.status === "disabled") {
        showToast(result.error || "情报订阅未启用", true);
      } else {
        showToast(result.error || "情报同步失败，旧版本保持不变", true);
      }
      refresh(true);
    } catch (error) {
      handleApiError(error);
    } finally {
      state.syncBusy = false;
      if (button === dom.syncTop) {
        button.disabled = false;
        button.querySelector("span").textContent = original || "同步情报";
      } else {
        button.disabled = false;
        button.textContent = "立即同步并验签";
      }
    }
  }

  // ------------------------------------------------------------------ integrity view
  function renderIntegrity() {
    const data = state.integrity;
    if (!data) return;
    const status = data.status || "pending";
    dom.integrityStatusCard.dataset.state = status;
    const clean = status === "clean" || status === "baseline";
    const changed = status === "changed";
    dom.integrityIcon.innerHTML = changed ? "<span>!</span>" : clean ? "<span>✓</span>" : "<span>…</span>";
    dom.integrityHeadline.textContent = changed
      ? "内墙告警：发现文件变化"
      : clean
        ? "内墙完整，未见篡改"
        : status === "disabled"
          ? "内墙完整性监控已关闭"
          : status === "not_configured"
            ? "尚未配置监控目录"
            : "等待首次完整性检查";
    dom.integritySummary.textContent = data.summary || "";
    dom.integrityFiles.textContent = num(data.files || 0);
    dom.integrityChecked.textContent = data.checked_at ? formatDateTime(data.checked_at) : "—";
    const paths = data.watch_paths || [];
    dom.integrityPaths.textContent = paths.length ? paths.join(" · ") : "未配置";
    dom.integrityStamp.textContent = changed ? "告警" : clean ? "完整" : "待检";
    const buckets = {
      added: data.added || [],
      modified: data.modified || [],
      removed: data.removed || [],
    };
    const targets = {
      added: dom.integrityAdded,
      modified: dom.integrityModified,
      removed: dom.integrityRemoved,
    };
    for (const key of ["added", "modified", "removed"]) {
      const items = buckets[key];
      targets[key].innerHTML = items.length
        ? items.map((item) => `<li>${esc(item)}</li>`).join("")
        : '<li class="empty-diff">无</li>';
    }
  }

  async function checkIntegrity() {
    const button = dom.integrityCheckBtn;
    button.disabled = true;
    const original = button.textContent;
    button.textContent = "巡检中…";
    try {
      const data = await api("/api/integrity/check", { method: "POST" });
      state.integrity = data;
      renderIntegrity();
      if (data.status === "changed") {
        showToast("内墙巡检发现变化，请查看下方新增 / 修改 / 删除清单。", true);
      } else if (data.status === "clean" || data.status === "baseline") {
        showToast("内墙巡检通过：文件指纹与基线一致。");
      } else {
        showToast(data.summary || "巡检完成");
      }
      refresh(true);
    } catch (error) {
      handleApiError(error);
    } finally {
      button.disabled = false;
      button.textContent = original;
    }
  }

  // ---------------------------------------------------------------------- drill
  async function runDrill(kind, button) {
    if (button.disabled) return;
    const original = button.textContent;
    button.disabled = true;
    button.textContent = kind === "rate" ? "连续发包中…" : "演练进行中…";
    try {
      const result = await api("/api/simulate", { method: "POST", body: { kind } });
      if (result.ok) {
        renderDrillResult(result);
        showToast(result.summary || "演练完成", false);
      } else {
        showToast(result.error || "演练失败", true);
      }
      refresh(true);
    } catch (error) {
      handleApiError(error);
    } finally {
      button.disabled = false;
      button.textContent = original;
    }
  }

  function renderDrillResult(result) {
    const counts = Object.entries(result.status_counts || {}).sort((a, b) => Number(a[0]) - Number(b[0]));
    const chips = counts.map(([code, count]) => {
      const cls = ["200", "403", "429"].includes(code) ? ` s${code}` : "";
      return `<span class="status-chip${cls}">HTTP ${esc(code)} × ${num(count)}</span>`;
    }).join("");
    dom.drillResult.className = "drill-result";
    dom.drillResult.innerHTML = `
      <div class="result-title"><span>${esc(result.label || "演练")}</span></div>
      <code class="result-ip">${esc(result.ip || "")}</code>
      <p class="result-summary">${esc(result.summary || "")}</p>
      <div class="result-chips">${chips}${result.active_ban ? '<span class="status-chip s403">已自动封禁</span>' : ""}</div>
      <p class="result-foot">已写入烽火事件流 · ${esc(formatTime(result.at ? Date.parse(result.at) / 1000 : Date.now() / 1000))}<br>请求仅送达本机 127.0.0.1 网关。</p>
    `;
  }

  // --------------------------------------------------------------- view switching
  function switchView(name) {
    if (!VIEW_META[name] || name === state.view) return;
    state.view = name;
    const panel = $(`[data-view-panel="${name}"]`);
    for (const view of $$(".view")) view.hidden = view !== panel;
    for (const button of $$(".nav-item[data-view]")) {
      const active = button.dataset.view === name;
      button.classList.toggle("is-active", active);
      if (active) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }
    dom.topbarSubtitle.textContent = VIEW_META[name].sub;
    document.title = `${VIEW_META[name].title} · 城防 Citadel`;
    window.scrollTo({ top: 0, behavior: "smooth" });
    refresh(true);
  }

  // --------------------------------------------------------------------- layer hover
  function setLayerHighlight(id, on) {
    if (!id) return;
    for (const element of $$(`[data-layer-card="${CSS.escape(id)}"], [data-layer-node="${CSS.escape(id)}"]`)) {
      element.classList.toggle("is-highlight", on);
    }
  }

  // ------------------------------------------------------------------------- setup
  function cacheDom() {
    const ids = [
      "loginScreen", "loginForm", "tokenInput", "loginError", "loginCard", "app", "topbarSubtitle",
      "modePill", "enforcementPill", "sideEnforcement", "sideVersion", "liveClock", "syncTop", "main",
      "demoNotice", "enforcementNote", "noticeMono", "threatSeal", "threatLabel", "threatSummary",
      "threatDetail", "kpiRequests", "kpiBlocked", "kpiBans", "kpiHigh", "kpiRequestsSub", "kpiBlockedSub",
      "kpiBansSub", "kpiHighSub", "fortressPill", "layerGrid", "overviewEvents", "pulseBars", "topAttackers",
      "eventsCount", "eventsEmpty", "eventsBody", "eventSearch", "eventsRefresh",
      "bansActiveCount", "banForm", "banIp", "banMinutes", "banReason", "bansBody", "bansEmpty",
      "rulesTotalView", "syncEveryPill", "feedHeadline", "feedMeta", "intelBadges", "syncIntelBtn",
      "feedHistory", "ruleCounts", "ruleList", "integrityCheckBtn", "integrityStatusCard", "integrityIcon",
      "integrityHeadline", "integritySummary", "integrityFiles", "integrityChecked", "integrityPaths",
      "integrityStamp", "integrityAdded", "integrityModified", "integrityRemoved",
      "drillGrid", "drillResult", "toast",
    ];
    for (const id of ids) dom[id] = document.getElementById(id);
    dom.fortressSvg = $(".fortress-svg");
    dom.loginCard = $(".login-card");
  }

  function bindEvents() {
    dom.loginForm.addEventListener("submit", submitLogin);
    for (const button of $$(".nav-item[data-view]")) {
      button.addEventListener("click", () => switchView(button.dataset.view));
    }
    document.addEventListener("click", (event) => {
      const jump = event.target.closest("[data-goto]");
      if (jump) switchView(jump.dataset.goto);
    });
    dom.syncTop.addEventListener("click", () => syncFeed(dom.syncTop));
    dom.syncIntelBtn.addEventListener("click", () => syncFeed(dom.syncIntelBtn));

    for (const chip of $$(".filter-chip[data-event-filter]")) {
      chip.addEventListener("click", () => {
        state.eventFilter = chip.dataset.eventFilter;
        renderEvents();
      });
    }
    dom.eventSearch.addEventListener("input", () => {
      state.eventSearch = dom.eventSearch.value;
      renderEvents();
    });
    dom.eventsRefresh.addEventListener("click", () => refresh(true));

    for (const button of $$("[data-ban-filter]")) {
      button.addEventListener("click", () => {
        state.banFilter = button.dataset.banFilter;
        renderBans();
      });
    }
    dom.banForm.addEventListener("submit", submitBan);
    dom.bansBody.addEventListener("click", (event) => {
      const button = event.target.closest("[data-unban]");
      if (button) unban(button.dataset.unban);
    });
    dom.integrityCheckBtn.addEventListener("click", checkIntegrity);

    for (const button of $$("[data-drill]")) {
      button.addEventListener("click", () => runDrill(button.dataset.drill, button));
    }

    // Keep the live map and layer cards in sync when either side is hovered.
    dom.layerGrid.addEventListener("pointerover", (event) => {
      const card = event.target.closest("[data-layer-card]");
      if (card) setLayerHighlight(card.dataset.layerCard, true);
    });
    dom.layerGrid.addEventListener("pointerout", (event) => {
      const card = event.target.closest("[data-layer-card]");
      if (card && !card.contains(event.relatedTarget)) setLayerHighlight(card.dataset.layerCard, false);
    });
    for (const group of $$(".fort-layer[data-layer-node]", dom.fortressSvg)) {
      group.addEventListener("pointerenter", () => setLayerHighlight(group.dataset.layerNode, true));
      group.addEventListener("pointerleave", () => setLayerHighlight(group.dataset.layerNode, false));
    }
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && state.authed) refresh(false);
    });
  }

  function updateClock() {
    if (!dom.liveClock) return;
    const text = new Intl.DateTimeFormat("zh-CN", {
      timeZone: "Asia/Shanghai", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
    }).format(new Date()).replace(/\//g, "-");
    dom.liveClock.textContent = `${text} CST`;
  }

  function boot() {
    cacheDom();
    bindEvents();
    state.token = sessionStorage.getItem(TOKEN_KEY) || "";
    tokenFromHash();
    updateClock();
    state.clockTimer = window.setInterval(updateClock, 1000);
    if (state.token) startFromToken();
    else showLogin();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();

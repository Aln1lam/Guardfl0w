(function () {
  "use strict";

  const POLL_MS = 2000;
  const ISLAND_HIDE_MS = 2000;

  let API_BASE = window.location.origin;
  let PROXY_BASE = window.location.origin;
  let REVIEW_WS_ORIGIN = window.location.origin;

  const CHART_COLORS = ["#8e8e93", "#5ac8fa", "#34c759", "#ff9500", "#ff3b30", "#af52de"];

  const state = {
    stats: null,
    reviewItems: new Map(),
    socket: null,
    reconnectTimer: null,
    policy: null,
    runtime: null,
    charts: { donut: null, line: null },
  };

  // ── Utilities ──────────────────────────────────────────────

  function $(id) {
    return document.getElementById(id);
  }

  function formatTime(ts) {
    if (!ts) return "—";
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return String(ts).slice(11, 19) || "—";
    return d.toLocaleTimeString("zh-CN", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function formatPct(v) {
    if (v == null || Number.isNaN(Number(v))) return "—";
    return `${Number(v).toFixed(1)}%`;
  }

  function formatMs(v) {
    if (v == null || Number.isNaN(Number(v))) return "—";
    return `${Number(v).toFixed(2)}ms`;
  }

  function predictorLabel(runtime) {
    const predictor = runtime?.predictor;
    if (!predictor) return "研判引擎 · 加载中";
    const mode = predictor.mode || "classifier";
    const primary = (predictor.primary || "").replace("Predictor", "");
    const shadow = predictor.shadow && predictor.shadow !== "none" ? ` + shadow:${predictor.shadow}` : "";
    return `Stage2 · ${mode} / ${primary || "Classifier"}${shadow}`;
  }

  function formatInferenceSources(sources) {
    if (!sources || typeof sources !== "object") return "—";
    const parts = Object.entries(sources)
      .filter(([, count]) => Number(count) > 0)
      .map(([name, count]) => `${name}:${count}`);
    return parts.length ? parts.join(" · ") : "暂无研判流量";
  }

  async function loadRuntimeConfig() {
    try {
      const res = await fetch(`${window.location.origin}/api/runtime`, {
        headers: { Accept: "application/json" },
      });
      if (!res.ok) return;
      const runtime = await res.json();
      state.runtime = runtime;
      API_BASE = window.location.origin;
      PROXY_BASE = runtime.proxyUrl || API_BASE;
      REVIEW_WS_ORIGIN = runtime.proxyUrl || API_BASE;
      const subtitle = $("header-subtitle");
      if (subtitle) subtitle.textContent = predictorLabel(runtime);
    } catch (_) {
      API_BASE = window.location.origin;
      PROXY_BASE = API_BASE;
      REVIEW_WS_ORIGIN = API_BASE;
    }
  }

  function statsUrl() {
    return `${API_BASE}/api/stats`;
  }

  function auditUrl() {
    return `${API_BASE}/internal/audit/recent?limit=30`;
  }

  function configReloadPaths() {
    return [`${API_BASE}/api/config/reload`, `${API_BASE}/internal/config/reload`];
  }

  function resolveUrl(reviewId) {
    return `${API_BASE}/internal/review_queue/${reviewId}/resolve`;
  }

  function reviewWsUrl() {
    const protocol = REVIEW_WS_ORIGIN.startsWith("https") ? "wss:" : "ws:";
    const host = REVIEW_WS_ORIGIN.replace(/^https?:\/\//, "");
    return `${protocol}//${host}/ws/review`;
  }

  function isCritical(reason) {
    return /\[CRITICAL\]|blocked|拦截|智能研判/i.test(String(reason || ""));
  }

  function actionLabel(action) {
    const map = {
      block: "拦截",
      allow: "放行",
      pending_review: "待审",
      approved: "已批准",
      rejected: "已拒绝",
    };
    return map[action] || action || "—";
  }

  function showDynamicIsland(message) {
    const el = $("dynamic-island");
    if (!el) return;
    el.innerHTML = `<div class="dynamic-island-inner">${message}</div>`;
    el.classList.add("visible");
    window.clearTimeout(showDynamicIsland._timer);
    showDynamicIsland._timer = window.setTimeout(() => el.classList.remove("visible"), ISLAND_HIDE_MS);
  }

  // ── Theme ──────────────────────────────────────────────────

  function initTheme() {
    const stored = localStorage.getItem("guardflow-theme");
    const root = document.documentElement;
    if (stored === "light") {
      root.classList.remove("dark");
    } else {
      root.classList.add("dark");
    }
    $("theme-toggle")?.addEventListener("click", () => {
      root.classList.toggle("dark");
      localStorage.setItem("guardflow-theme", root.classList.contains("dark") ? "dark" : "light");
      resizeCharts();
    });
  }

  // ── Metrics ────────────────────────────────────────────────

  function renderMetrics(data) {
    if (!data || !data.metrics) return;
    const m = data.metrics;
    const timeline = Array.isArray(data.qps_timeline) ? data.qps_timeline : [];
    const latestQps = timeline.length ? timeline[timeline.length - 1].qps : null;

    $("metric-block-rate").textContent = formatPct(m.prompt_injection_block_rate_pct);
    $("metric-recall").textContent = formatPct(m.jailbreak_recall_pct);
    $("metric-latency").textContent = formatMs(m.avg_inference_latency_ms);
    $("metric-qps").textContent = latestQps != null ? String(latestQps) : "—";
    $("metric-total").textContent = m.total_requests != null ? String(m.total_requests) : "—";
    $("metric-pending").textContent = m.pending_reviews != null ? String(m.pending_reviews) : "—";

    const sourcesEl = $("metric-inference-sources");
    if (sourcesEl) {
      sourcesEl.textContent = formatInferenceSources(m.inference_sources);
    }

    const latency = Number(m.avg_inference_latency_ms);
    const ring = $("latency-ring");
    if (ring && !Number.isNaN(latency)) {
      const pct = Math.min(100, Math.max(0, ((latency - 28) / (34 - 28)) * 100));
      ring.style.setProperty("--ring-pct", `${pct}%`);
    }

    const subtitle = $("header-subtitle");
    if (subtitle) {
      subtitle.textContent = state.runtime
        ? `${predictorLabel(state.runtime)} · ${formatTime(data.generated_at)}`
        : `更新于 ${formatTime(data.generated_at)}`;
    }
  }

  // ── ECharts ────────────────────────────────────────────────

  function isDark() {
    return document.documentElement.classList.contains("dark");
  }

  function chartTextColor() {
    return isDark() ? "rgba(235,235,245,0.6)" : "rgba(60,60,67,0.6)";
  }

  function initCharts() {
    if (typeof echarts === "undefined") return;
    const donutEl = $("chart-donut");
    const lineEl = $("chart-line");
    if (donutEl) state.charts.donut = echarts.init(donutEl);
    if (lineEl) state.charts.line = echarts.init(lineEl);
    window.addEventListener("resize", resizeCharts);
  }

  function resizeCharts() {
    state.charts.donut?.resize();
    state.charts.line?.resize();
    if (state.stats) updateCharts(state.stats);
  }

  function updateCharts(data) {
    const textColor = chartTextColor();
    const detail = data.attack_distribution_detail || {};
    const dist = data.attack_distribution || {};

    const donutData = Object.keys(detail).length
      ? Object.entries(detail).map(([key, item]) => ({
          name: item.label || key,
          value: item.count ?? dist[key] ?? 0,
        }))
      : Object.entries(dist).map(([key, count]) => ({ name: key, value: count }));

    const totalAttacks = donutData.reduce((s, d) => s + d.value, 0);
    $("chart-donut-meta").textContent = totalAttacks ? `共 ${totalAttacks} 次` : "";

    if (state.charts.donut) {
      state.charts.donut.setOption({
        backgroundColor: "transparent",
        color: CHART_COLORS,
        tooltip: { trigger: "item", backgroundColor: isDark() ? "#2c2c2e" : "#fff", borderWidth: 0, textStyle: { color: isDark() ? "#f5f5f7" : "#1d1d1f", fontSize: 12 } },
        series: [
          {
            type: "pie",
            radius: ["62%", "78%"],
            center: ["50%", "50%"],
            avoidLabelOverlap: true,
            itemStyle: { borderRadius: 4, borderColor: isDark() ? "#1c1c1e" : "#fff", borderWidth: 2 },
            label: { show: false },
            emphasis: { scale: false, label: { show: true, fontSize: 12, color: textColor } },
            data: donutData.filter((d) => d.value > 0).length ? donutData : [{ name: "暂无数据", value: 1, itemStyle: { color: "#8e8e9333" } }],
          },
        ],
      });
    }

    const timeline = Array.isArray(data.qps_timeline) ? data.qps_timeline : [];
    const labels = timeline.map((p) => (p.minute || "").slice(11, 16) || "—");
    const qpsValues = timeline.map((p) => p.qps ?? 0);
    const latencyValues = timeline.map((p) => p.avg_latency_ms ?? 0);

    $("chart-line-meta").textContent = timeline.length ? `${timeline.length} 分钟` : "";

    if (state.charts.line) {
      state.charts.line.setOption({
        backgroundColor: "transparent",
        grid: { left: 8, right: 8, top: 16, bottom: 24, containLabel: true },
        tooltip: {
          trigger: "axis",
          backgroundColor: isDark() ? "#2c2c2e" : "#fff",
          borderWidth: 0,
          textStyle: { color: isDark() ? "#f5f5f7" : "#1d1d1f", fontSize: 12 },
        },
        xAxis: {
          type: "category",
          data: labels,
          axisLine: { show: false },
          axisTick: { show: false },
          axisLabel: { color: textColor, fontSize: 10 },
        },
        yAxis: {
          type: "value",
          splitLine: { show: false },
          axisLine: { show: false },
          axisTick: { show: false },
          axisLabel: { color: textColor, fontSize: 10 },
        },
        series: [
          {
            name: "QPS",
            type: "line",
            smooth: true,
            symbol: "none",
            lineStyle: { width: 1.5, color: "#5ac8fa" },
            areaStyle: {
              color: {
                type: "linear",
                x: 0, y: 0, x2: 0, y2: 1,
                colorStops: [
                  { offset: 0, color: isDark() ? "rgba(90,200,250,0.18)" : "rgba(90,200,250,0.12)" },
                  { offset: 1, color: "transparent" },
                ],
              },
            },
            data: qpsValues,
          },
          {
            name: "延迟 ms",
            type: "line",
            smooth: true,
            symbol: "none",
            lineStyle: { width: 1, color: "#8e8e93", type: "dashed" },
            data: latencyValues,
          },
        ],
      });
    }
  }

  // ── Stats polling ──────────────────────────────────────────

  async function fetchStats() {
    try {
      const res = await fetch(statsUrl(), { headers: { Accept: "application/json" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      state.stats = data;
      renderMetrics(data);
      updateCharts(data);
    } catch (err) {
      console.warn("stats fetch failed", err);
    }
  }

  // ── Audit log ──────────────────────────────────────────────

  async function fetchAudit() {
    const tbody = $("audit-tbody");
    const empty = $("audit-empty");
    if (!tbody) return;

    try {
      const res = await fetch(auditUrl(), { headers: { Accept: "application/json" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const items = Array.isArray(data.items) ? data.items.slice().reverse() : [];

      $("audit-updated-at").textContent = data.generated_at ? formatTime(data.generated_at) : "—";

      if (!items.length) {
        tbody.innerHTML = "";
        empty?.classList.remove("hidden");
    return;
  }

      empty?.classList.add("hidden");
      tbody.innerHTML = items
        .map((row, i) => {
          const critical = isCritical(row.reason);
          const dot = critical ? '<span class="status-dot" title="CRITICAL"></span>' : "";
          return `
            <tr>
              <td class="w-8 text-center">${dot}</td>
              <td class="whitespace-nowrap text-apple-gray">${formatTime(row.timestamp)}</td>
              <td><span class="action-pill ${row.action || ""}">${actionLabel(row.action)}</span></td>
              <td class="text-apple-gray">${row.source || "—"}</td>
              <td class="max-w-md truncate" title="${(row.reason || "").replace(/"/g, "&quot;")}">${row.reason || "—"}</td>
            </tr>`;
        })
        .join("");
    } catch (err) {
      console.warn("audit fetch failed", err);
      tbody.innerHTML = "";
      empty?.classList.remove("hidden");
    }
  }

  // ── Policy ─────────────────────────────────────────────────

  function renderPolicy(payload) {
    const container = $("policy-rules");
    if (!container || !payload) return;

    const security = payload.security || {};
    const gateway = payload.gateway || {};
    const entries = [
      ["sensitive_keywords", "敏感路径关键字", security.sensitive_keywords],
      ["prompt_injection_keywords", "提示注入关键字", security.prompt_injection_keywords],
      ["suspicious_tool_name_parts", "可疑工具名片段", security.suspicious_tool_name_parts],
    ];

    container.innerHTML = entries
      .map(([, label, values]) => {
        const list = Array.isArray(values) ? values : [];
        return `
          <div class="policy-chip">
            <span>${label}</span>
            <strong>${list.length ? list.join(" · ") : "未配置"}</strong>
          </div>`;
      })
    .join("");

    if (gateway.gray_confidence_low != null) {
      container.innerHTML += `
        <div class="policy-chip sm:col-span-3">
          <span>灰色区间阈值</span>
          <strong>${gateway.gray_confidence_low} — ${gateway.gray_confidence_high}</strong>
        </div>`;
    }

    const runtime = state.runtime || {};
    const predictor = runtime.predictor || {};
    const feedback = runtime.feedback || payload.feedback || {};
    const predictorMode = gateway.predictor_mode || predictor.mode || "classifier";
    const predictorPrimary = predictor.primary || "KeywordClassifierPredictor";
    const predictorShadow = gateway.predictor_shadow || predictor.shadow || "none";
    const defenseMode = gateway.defense_mode || runtime.defenseMode || "enforce";
    container.innerHTML += `
      <div class="policy-chip">
        <span>Output Guard</span>
        <strong>${runtime.outputGuardEnabled === false || gateway.output_guard_enabled === false ? "关闭" : "开启"}</strong>
      </div>
      <div class="policy-chip">
        <span>防御模式</span>
        <strong>${defenseMode === "shadow" ? "Shadow 观测" : "Enforce 拦截"}</strong>
      </div>
      <div class="policy-chip">
        <span>Stage2 研判模式</span>
        <strong>${predictorMode}</strong>
      </div>
      <div class="policy-chip">
        <span>主研判器</span>
        <strong>${predictorPrimary.replace("Predictor", "")}</strong>
      </div>
      <div class="policy-chip">
        <span>Shadow 复核</span>
        <strong>${predictorShadow === "none" ? "关闭" : predictorShadow}</strong>
      </div>
      <div class="policy-chip sm:col-span-3">
        <span>人工反馈样本</span>
        <strong>${feedback.total ?? 0} 条 · attack ${feedback.attack ?? 0} / benign ${feedback.benign ?? 0}${
          feedback.ready_for_training ? " · 可开始训练" : ""
        }</strong>
      </div>`;

    $("policy-updated-at").textContent = payload.reloaded_at
      ? formatTime(payload.reloaded_at)
      : new Date().toLocaleTimeString("zh-CN", { hour12: false });
  }

  async function reloadConfig() {
    const icon = $("config-reload-icon");
    icon?.classList.add("spinning");

    for (const path of configReloadPaths()) {
      try {
        const res = await fetch(path, { method: "POST", headers: { Accept: "application/json" } });
        if (!res.ok) continue;
        const data = await res.json();
        state.policy = data;
        renderPolicy(data);
        showDynamicIsland("策略同步成功");
        await loadRuntimeConfig();
        await fetchStats();
        icon?.classList.remove("spinning");
        return;
      } catch (_) {
        /* try next path */
      }
    }

    icon?.classList.remove("spinning");
    showDynamicIsland("策略同步失败");
  }

  // ── Review queue ───────────────────────────────────────────

  function reviewReason(item) {
    const pred = item.ai_prediction || {};
    return item.reason || pred.attack_type || "待人工复核";
  }

  function buildReviewCard(item) {
    const id = item.id || item.review_id;
    const prompt = item.prompt || JSON.stringify(item.parameters || {});
    const reason = reviewReason(item);
    const pred = item.ai_prediction || {};
    const confidence = pred.confidence != null ? `${(Number(pred.confidence) * 100).toFixed(1)}%` : "—";
    const source = pred.source || "unknown";

    return `
      <article class="review-card" data-review-id="${id}">
        <div class="review-card-inner">
          <div class="mb-3 flex items-start gap-3">
            <div class="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-[#ff9500]/15 text-apple-orange">
              <svg class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
              </svg>
            </div>
            <div class="min-w-0 flex-1">
              <div class="flex items-center justify-between gap-2">
                <p class="text-sm font-semibold tracking-tight">${item.tool_name || "Agent 请求"}${(item.direction || "input") === "output" ? " · 响应" : ""}</p>
                <span class="shrink-0 text-[11px] text-apple-gray">${formatTime(item.created_at)}</span>
              </div>
              <p class="mt-1 text-xs text-apple-gray">ID · ${id} · ${source} · ${confidence}</p>
              <p class="mt-2 text-sm leading-relaxed">${reason}</p>
              <p class="mt-2 line-clamp-2 rounded-lg bg-black/5 px-3 py-2 text-xs text-apple-gray dark:bg-white/5">${prompt}</p>
            </div>
          </div>
          <div class="flex justify-end gap-2">
            <button type="button" class="capsule-btn capsule-approve" data-action="approve" data-id="${id}">放行</button>
            <button type="button" class="capsule-btn capsule-reject" data-action="reject" data-id="${id}">拦截</button>
          </div>
        </div>
      </article>`;
  }

  function renderReviewFeed() {
    const feed = $("review-feed");
    const empty = $("review-empty");
    const count = $("review-count");
    const items = Array.from(state.reviewItems.values());

    count.textContent = `${items.length} 条待处理`;

    if (!items.length) {
      if (feed) feed.innerHTML = "";
      empty?.classList.remove("hidden");
      return;
    }

    empty?.classList.add("hidden");
    const existingIds = new Set(Array.from(feed?.querySelectorAll("[data-review-id]") || []).map((el) => el.dataset.reviewId));

    items.forEach((item) => {
      const id = item.id || item.review_id;
      if (existingIds.has(id)) return;
      feed?.insertAdjacentHTML("afterbegin", buildReviewCard(item));
    });

    feed?.querySelectorAll("[data-review-id]").forEach((el) => {
      const id = el.dataset.reviewId;
      if (!state.reviewItems.has(id)) {
        el.classList.add("exiting");
        window.setTimeout(() => el.remove(), 350);
      }
    });
  }

  function upsertReviewItem(item) {
    const id = item.id || item.review_id;
    if (!id) return;
    state.reviewItems.set(id, item);
    renderReviewFeed();
  }

  function removeReviewItem(id) {
    state.reviewItems.delete(id);
    renderReviewFeed();
  }

  async function resolveReview(action, reviewId) {
    const card = document.querySelector(`[data-review-id="${reviewId}"]`);
    try {
      const res = await fetch(resolveUrl(reviewId), {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ action, admin: "dashboard" }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      card?.classList.add("exiting");
      window.setTimeout(() => {
        removeReviewItem(reviewId);
        card?.remove();
      }, 350);
    } catch (err) {
      console.error("resolve failed", err);
      showDynamicIsland("审批操作失败");
  }
}

function connectReviewSocket() {
    if (state.reconnectTimer) {
      window.clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }

    const socket = new WebSocket(reviewWsUrl());
    state.socket = socket;

    const statusEl = $("ws-status");

  socket.addEventListener("open", () => {
      if (statusEl) statusEl.textContent = "WebSocket · 已连接";
  });

  socket.addEventListener("message", (event) => {
    try {
        const msg = JSON.parse(event.data);
        if (msg.type === "review_queue" && Array.isArray(msg.items)) {
          msg.items.forEach((item) => upsertReviewItem(item));
          const ids = new Set(msg.items.map((i) => i.id));
          Array.from(state.reviewItems.keys()).forEach((id) => {
            if (!ids.has(id)) removeReviewItem(id);
          });
        }
        if (msg.type === "review_card") {
          upsertReviewItem({
            id: msg.review_id,
            review_id: msg.review_id,
            prompt: msg.prompt,
            reason: msg.reason,
            tool_name: msg.tool_name,
            ai_prediction: msg.ai_prediction,
            created_at: msg.created_at,
            status: msg.status,
          });
        }
        if (msg.type === "review_resolved") {
          removeReviewItem(msg.review_id);
        }
      } catch (e) {
        console.error("ws parse error", e);
    }
  });

  socket.addEventListener("close", () => {
      if (statusEl) statusEl.textContent = "WebSocket · 重连中";
      state.reconnectTimer = window.setTimeout(connectReviewSocket, 2000);
  });

  socket.addEventListener("error", () => {
      if (statusEl) statusEl.textContent = "WebSocket · 错误";
    });
  }

  // ── Init ───────────────────────────────────────────────────

  function bindEvents() {
    $("config-reload-btn")?.addEventListener("click", reloadConfig);

    $("review-feed")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-action]");
      if (!btn) return;
      const action = btn.dataset.action;
      const id = btn.dataset.id;
      if (action && id) resolveReview(action, id);
    });
  }

  function tick() {
    fetchStats();
    fetchAudit();
  }

  async function init() {
    await loadRuntimeConfig();
    initTheme();
    initCharts();
    bindEvents();
    connectReviewSocket();
    reloadConfig();
    tick();
    window.setInterval(tick, POLL_MS);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

(() => {
  const TOKEN_KEY = "switchgate_session_token";
  let currentState = null;

  const $ = (id) => document.getElementById(id);

  function getSessionToken() {
    return sessionStorage.getItem(TOKEN_KEY) || "";
  }

  function setSessionToken(tok) {
    sessionStorage.setItem(TOKEN_KEY, tok);
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    const tok = getSessionToken();
    if (tok) headers["X-SwitchGate-Token"] = tok;
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(path, Object.assign({}, options, { headers }));
    if (res.status === 401) {
      sessionStorage.removeItem(TOKEN_KEY);
      showGate();
      throw new Error("Unauthorized");
    }
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(txt || `HTTP ${res.status}`);
    }
    return res.json();
  }

  function showGate() {
    $("app").classList.add("hidden");
    $("auth-gate").classList.remove("hidden");
  }

  function showApp() {
    $("auth-gate").classList.add("hidden");
    $("app").classList.remove("hidden");
  }

  function formatNum(n) {
    return Number(n || 0).toLocaleString();
  }

  function formatTime(epoch) {
    try {
      return new Date(epoch * 1000).toLocaleTimeString();
    } catch {
      return "";
    }
  }

  function renderState(st) {
    currentState = st;
    $("addr-badge").textContent = `127.0.0.1:${st.port}`;
    $("tunnel-badge").textContent = st.upstream_proxy_mode;
    $("period-label").textContent = `Billing Period: ${st.period_key}`;

    $("mode-manual").classList.toggle("active", st.routing_mode === "manual");
    $("mode-auto").classList.toggle("active", st.routing_mode === "auto");

    const claudeActive = st.claude_mode === "switchgate_proxy";
    const claudeBadge = $("claude-badge");
    claudeBadge.textContent = claudeActive ? "SwitchGate Proxy" : "Primary OAuth";
    claudeBadge.className = claudeActive ? "badge badge-ok" : "badge badge-muted";
    const claudeBtn = $("btn-toggle-claude");
    claudeBtn.textContent = claudeActive ? "Revert to Primary OAuth" : "Switch to Proxy";
    claudeBtn.className = claudeActive ? "btn btn-outline" : "btn btn-primary";

    const ocBadge = $("opencode-badge");
    ocBadge.textContent = st.opencode_enabled ? "Synced" : "Not Synced";
    ocBadge.className = st.opencode_enabled ? "badge badge-ok" : "badge badge-muted";
    $("btn-toggle-opencode").textContent = st.opencode_enabled ? "Disable Provider" : "Enable Provider";

    const warnings = [];
    const grid = $("keys-grid");
    grid.textContent = "";

    if (!st.keys || st.keys.length === 0) {
      const empty = document.createElement("div");
      empty.className = "card muted";
      empty.textContent = "No keys configured yet. Add keys in your external .env file and click Reload .env.";
      grid.appendChild(empty);
    } else {
      for (const k of st.keys) {
        if (k.usage_level === "warn" || k.usage_level === "over") {
          warnings.push(`${k.label} is at ${k.usage_pct.toFixed(1)}% of monthly budget.`);
        }
        grid.appendChild(buildKeyCard(k, st.active_key_id === k.id));
      }
    }

    const banner = $("warning-banner");
    if (warnings.length > 0) {
      banner.textContent = warnings.join(" ");
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }

    renderAlerts(st.recent_alerts || []);
  }

  function buildKeyCard(k, isActive) {
    const card = document.createElement("div");
    card.className = isActive ? "card key-card active" : "card key-card";

    const head = document.createElement("div");
    head.className = "card-title-row";
    head.style.justifyContent = "space-between";

    const titleWrap = document.createElement("div");
    titleWrap.className = "card-title-row";
    const h3 = document.createElement("h3");
    h3.textContent = k.label;
    titleWrap.appendChild(h3);

    if (isActive) {
      const activePill = document.createElement("span");
      activePill.className = "badge badge-ok";
      activePill.textContent = "Active";
      titleWrap.appendChild(activePill);
    }

    const healthPill = document.createElement("span");
    if (!k.configured) {
      healthPill.className = "badge badge-muted";
      healthPill.textContent = "Empty";
    } else if (k.health.state === "ok") {
      healthPill.className = "badge badge-ok";
      healthPill.textContent = "Healthy";
    } else if (k.health.state === "cooling") {
      healthPill.className = "badge badge-warn";
      healthPill.textContent = "Cooling";
    } else {
      healthPill.className = "badge badge-danger";
      healthPill.textContent = k.health.reason || "Blocked";
    }

    head.appendChild(titleWrap);
    head.appendChild(healthPill);
    card.appendChild(head);

    const meta = document.createElement("div");
    meta.className = "key-meta";
    const leftMeta = document.createElement("span");
    leftMeta.textContent = `${k.id} / ${k.masked_key}`;
    const rightMeta = document.createElement("span");
    rightMeta.textContent = k.base_url_host || "not set";
    meta.appendChild(leftMeta);
    meta.appendChild(rightMeta);
    card.appendChild(meta);

    const track = document.createElement("div");
    track.className = "progress-track";
    const fill = document.createElement("div");
    fill.className = "progress-fill";
    if (k.usage_level === "over") fill.classList.add("over");
    else if (k.usage_level === "warn") fill.classList.add("warn");
    fill.style.width = `${Math.min(100, Math.max(0, k.usage_pct))}%`;
    track.appendChild(fill);
    card.appendChild(track);

    const stats = document.createElement("div");
    stats.className = "stats-grid";
    const pairs = [
      ["Effective", `${formatNum(k.effective_tokens)} (${k.usage_pct.toFixed(1)}%)`],
      ["Limit", formatNum(k.monthly_limit)],
      ["Input", formatNum(k.usage.input_tokens)],
      ["Output", formatNum(k.usage.output_tokens)],
      ["Cache Write", formatNum(k.usage.cache_creation_input_tokens)],
      ["Cache Read", formatNum(k.usage.cache_read_input_tokens)],
    ];
    for (const [label, val] of pairs) {
      const row = document.createElement("div");
      row.className = "stat-row";
      const s = document.createElement("span");
      s.textContent = label;
      const b = document.createElement("strong");
      b.textContent = val;
      row.appendChild(s);
      row.appendChild(b);
      stats.appendChild(row);
    }
    card.appendChild(stats);

    const actions = document.createElement("div");
    actions.className = "card-actions";

    const actBtn = document.createElement("button");
    actBtn.className = isActive ? "btn btn-outline" : "btn btn-primary";
    actBtn.textContent = isActive ? "Active" : "Activate";
    actBtn.disabled = isActive || !k.configured;
    actBtn.addEventListener("click", async () => {
      await apiFetch(`/api/keys/${encodeURIComponent(k.id)}/activate`, { method: "POST" });
      await refreshState();
    });

    const resetBtn = document.createElement("button");
    resetBtn.className = "btn btn-outline";
    resetBtn.textContent = "Reset";
    resetBtn.addEventListener("click", async () => {
      await apiFetch(`/api/keys/${encodeURIComponent(k.id)}/reset`, { method: "POST" });
      await refreshState();
    });

    actions.appendChild(actBtn);
    actions.appendChild(resetBtn);
    card.appendChild(actions);

    return card;
  }

  function renderAlerts(alerts) {
    const list = $("alerts-list");
    list.textContent = "";
    if (!alerts.length) {
      const li = document.createElement("li");
      li.className = "muted small";
      li.textContent = "No alerts recorded yet.";
      list.appendChild(li);
      return;
    }
    for (const a of alerts) {
      const li = document.createElement("li");
      li.className = "alert-item";
      const msg = document.createElement("span");
      msg.textContent = `[${a.key_id}] ${a.message}`;
      const ts = document.createElement("span");
      ts.className = "muted";
      ts.textContent = formatTime(a.ts_epoch);
      li.appendChild(msg);
      li.appendChild(ts);
      list.appendChild(li);
    }
  }

  async function refreshState() {
    const st = await apiFetch("/api/state");
    renderState(st);
  }

  // Authenticated SSE over fetch() so we never put tokens in URLs or rely on cookies.
  async function connectSse() {
    const badge = $("sse-badge");
    while (true) {
      const tok = getSessionToken();
      if (!tok) return;
      try {
        const res = await fetch("/api/events", {
          headers: { "X-SwitchGate-Token": tok, Accept: "text/event-stream" },
        });
        if (!res.ok || !res.body) throw new Error("SSE error");
        badge.textContent = "Live";
        badge.className = "badge badge-ok";
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buf = "";
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          const parts = buf.split("\n\n");
          buf = parts.pop() || "";
          for (const part of parts) {
            if (part.includes("data:")) {
              await refreshState();
            }
          }
        }
      } catch {
        badge.textContent = "Reconnecting";
        badge.className = "badge badge-warn";
        await new Promise((r) => setTimeout(r, 3000));
      }
    }
  }

  function bindActions() {
    $("mode-manual").addEventListener("click", async () => {
      await apiFetch("/api/mode", { method: "POST", body: JSON.stringify({ mode: "manual" }) });
      await refreshState();
    });
    $("mode-auto").addEventListener("click", async () => {
      await apiFetch("/api/mode", { method: "POST", body: JSON.stringify({ mode: "auto" }) });
      await refreshState();
    });
    $("btn-reload").addEventListener("click", async () => {
      await apiFetch("/api/reload", { method: "POST" });
      await refreshState();
    });
    $("btn-toggle-claude").addEventListener("click", async () => {
      if (!currentState) return;
      const enable = currentState.claude_mode !== "switchgate_proxy";
      await apiFetch("/api/clients/claude", { method: "POST", body: JSON.stringify({ enable }) });
      await refreshState();
    });
    $("btn-toggle-opencode").addEventListener("click", async () => {
      if (!currentState) return;
      const enable = !currentState.opencode_enabled;
      await apiFetch("/api/clients/opencode", { method: "POST", body: JSON.stringify({ enable }) });
      await refreshState();
    });
    $("unlock-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("auth-error").classList.add("hidden");
      try {
        const res = await fetch("/api/auth/exchange", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ local_token: $("token-input").value.trim() }),
        });
        if (!res.ok) throw new Error("Invalid local token");
        const data = await res.json();
        setSessionToken(data.session_token);
        $("token-input").value = "";
        showApp();
        await refreshState();
        connectSse();
      } catch (err) {
        $("auth-error").textContent = err.message;
        $("auth-error").classList.remove("hidden");
      }
    });
  }

  async function boot() {
    bindActions();
    const params = new URLSearchParams(window.location.search);
    const code = params.get("code");
    if (code) {
      history.replaceState({}, "", "/");
      try {
        const res = await fetch("/api/auth/exchange", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code }),
        });
        if (res.ok) {
          const data = await res.json();
          setSessionToken(data.session_token);
        }
      } catch {}
    }

    if (!getSessionToken()) {
      showGate();
      return;
    }

    try {
      showApp();
      await refreshState();
      connectSse();
    } catch {
      showGate();
    }
  }

  boot();
})();

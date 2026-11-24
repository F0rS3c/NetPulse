(() => {
  const expandedApps = new Set();
  let latestSnapshot = null;
  let searchQuery = "";
  let protoFilter = "ALL";
  let toastTimer = null;
  let rulesConfig = null;
  let activeTab = "network";

  const el = {
    wsDot: document.getElementById("ws-dot"),
    wsLabel: document.getElementById("ws-label"),
    etwMini: document.getElementById("etw-mini"),
    pillRam: document.getElementById("pill-ram"),
    pillCpu: document.getElementById("pill-cpu"),
    pillGpu: document.getElementById("pill-gpu"),
    pillThroughput: document.getElementById("pill-throughput"),
    pillConns: document.getElementById("pill-conns"),
    cardDown: document.getElementById("card-down"),
    cardUp: document.getElementById("card-up"),
    cardApps: document.getElementById("card-apps"),
    cardEvents: document.getElementById("card-events"),
    banners: document.getElementById("banners"),
    appsTbody: document.getElementById("apps-tbody"),
    searchInput: document.getElementById("search-input"),
    protoFilter: document.getElementById("proto-filter"),
    btnBoost: document.getElementById("btn-boost"),
    btnAntilag: document.getElementById("btn-antilag"),
    toast: document.getElementById("toast"),
    rulesTbody: document.getElementById("rules-tbody"),
    ruleForm: document.getElementById("rule-form"),
    ruleName: document.getElementById("rule-name"),
    ruleAction: document.getElementById("rule-action"),
    ruleApp: document.getElementById("rule-app"),
    ruleIp: document.getElementById("rule-ip"),
    rulePort: document.getElementById("rule-port"),
    btnSaveRules: document.getElementById("btn-save-rules"),
    protectedInput: document.getElementById("protected-input"),
    btnAddProtected: document.getElementById("btn-add-protected"),
    protectedList: document.getElementById("protected-list"),
    bloatInput: document.getElementById("bloat-input"),
    btnAddBloat: document.getElementById("btn-add-bloat"),
    bloatList: document.getElementById("bloat-list"),
    thresholdInput: document.getElementById("threshold-input"),
    btnToggleMap: document.getElementById("btn-toggle-map"),
    mapPanel: document.getElementById("map-panel"),
    worldMap: document.getElementById("world-map"),
    mapNote: document.getElementById("map-note"),
    ramSummaryText: document.getElementById("ram-summary-text"),
    ramSegInuse: document.getElementById("ram-seg-inuse"),
    ramSegStandby: document.getElementById("ram-seg-standby"),
    ramSegFree: document.getElementById("ram-seg-free"),
    ramInuseVal: document.getElementById("ram-inuse-val"),
    ramStandbyVal: document.getElementById("ram-standby-val"),
    ramFreeVal: document.getElementById("ram-free-val"),
    btnPurgeRam: document.getElementById("btn-purge-ram"),
    procSearch: document.getElementById("proc-search"),
    procSort: document.getElementById("proc-sort"),
    procTbody: document.getElementById("proc-tbody"),
    btnRunSpeedtest: document.getElementById("btn-run-speedtest"),
    stDown: document.getElementById("st-down"),
    stUp: document.getElementById("st-up"),
    stIdle: document.getElementById("st-idle"),
    stLoaded: document.getElementById("st-loaded"),
    speedHistoryTbody: document.getElementById("speed-history-tbody"),
  };

  // Tab navigation
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const target = btn.dataset.tab;
      activeTab = target;
      document.querySelectorAll("main.content").forEach((m) => m.classList.add("hidden"));
      const tabEl = document.getElementById("tab-" + target);
      if (tabEl) tabEl.classList.remove("hidden");
      if (target === "processes") loadProcesses();
      if (target === "speed") loadSpeedHistory();
    });
  });

  el.searchInput.addEventListener("input", (e) => {
    searchQuery = e.target.value.trim().toLowerCase();
    if (latestSnapshot) renderApps(latestSnapshot);
  });

  el.protoFilter.addEventListener("change", (e) => {
    protoFilter = e.target.value;
    if (latestSnapshot) renderApps(latestSnapshot);
  });

  el.btnBoost.addEventListener("click", async () => {
    try {
      const res = await fetch("/api/boost", { method: "POST" });
      const data = await res.json();
      showToast(data.message || "Boost triggered");
    } catch {
      showToast("Failed to reach NetPulse daemon.");
    }
  });

  el.btnAntilag.addEventListener("click", async () => {
    const nextEnabled = !(latestSnapshot && latestSnapshot.anti_lag_enabled);
    try {
      const res = await fetch("/api/antilag", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: nextEnabled }),
      });
      const data = await res.json();
      el.btnAntilag.classList.toggle("active", Boolean(data.enabled));
      showToast(data.message || "Anti-Lag updated");
    } catch {
      showToast("Failed to toggle Anti-Lag Mode.");
    }
  });

  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.remove("show"), 4200);
  }

  function connectWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws`);

    ws.onopen = () => {
      el.wsDot.className = "status-dot online";
      el.wsLabel.textContent = "Daemon Connected";
    };

    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "snapshot") {
          latestSnapshot = msg.data;
          renderSnapshot(msg.data);
        } else if (msg.type === "notice") {
          showToast(msg.message);
        }
      } catch {
        // ignore malformed frame
      }
    };

    ws.onclose = () => {
      el.wsDot.className = "status-dot offline";
      el.wsLabel.textContent = "Reconnecting...";
      setTimeout(connectWs, 1500);
    };
  }

  function renderSnapshot(snap) {
    const sys = snap.system;
    el.pillRam.textContent = `${sys.ram_percent}% (${sys.ram_used_gb.toFixed(1)}/${sys.ram_total_gb.toFixed(0)} GB)`;
    el.pillCpu.textContent = `${sys.cpu_percent.toFixed(1)}%`;
    if (sys.gpu_percent != null) {
      el.pillGpu.textContent = `${sys.gpu_percent.toFixed(1)}%`;
      el.pillGpu.classList.remove("muted");
      el.pillGpu.parentElement.title = "Live GPU Engine utilization (PDH)";
    } else {
      el.pillGpu.textContent = "—";
      el.pillGpu.classList.add("muted");
      el.pillGpu.parentElement.title = sys.gpu_error || "GPU telemetry unavailable";
    }
    el.pillThroughput.textContent = `${fmtRate(sys.down_kbps)} / ${fmtRate(sys.up_kbps)}`;
    el.pillConns.textContent = String(sys.active_connections);

    el.cardDown.textContent = fmtRate(sys.down_kbps);
    el.cardUp.textContent = fmtRate(sys.up_kbps);
    el.cardApps.textContent = String(snap.apps.length);
    el.cardEvents.textContent = snap.etw.events_received.toLocaleString();

    el.etwMini.textContent = snap.etw.active
      ? `ETW: Active (${snap.etw.events_received.toLocaleString()} events)`
      : "ETW: Inactive";

    el.btnAntilag.classList.toggle("active", Boolean(snap.anti_lag_enabled));

    renderBanners(snap);
    renderApps(snap);
    if (!el.mapPanel.classList.contains("hidden")) {
      drawWorldMap(snap);
    }
  }

  function renderBanners(snap) {
    const list = [];
    if (!snap.is_elevated) {
      list.push({
        cls: "error",
        text: "Not running as Administrator: ETW kernel network tracing cannot start. Right-click netpulse.exe and Run as Administrator.",
      });
    } else if (!snap.etw.active) {
      list.push({
        cls: "warn",
        text: snap.etw.error
          ? `ETW Watcher error: ${snap.etw.error}`
          : "ETW session is starting or not delivering events yet.",
      });
    }
    if (!snap.geoip.loaded) {
      list.push({
        cls: "info",
        text: snap.geoip.message,
      });
    }
    if (snap.system && snap.system.gpu_error) {
      list.push({
        cls: "warn",
        text: `GPU Telemetry error: ${snap.system.gpu_error}`,
      });
    }

    el.banners.innerHTML = "";
    for (const b of list) {
      const div = document.createElement("div");
      div.className = `banner ${b.cls}`;
      div.textContent = b.text;
      el.banners.appendChild(div);
    }
  }

  function renderApps(snap) {
    const filtered = [];
    for (const app of snap.apps) {
      const conns = app.connections.filter((c) => {
        if (protoFilter !== "ALL" && c.protocol !== protoFilter) return false;
        if (!searchQuery) return true;
        return (
          app.name.toLowerCase().includes(searchQuery) ||
          c.remote_ip.toLowerCase().includes(searchQuery) ||
          (c.domain && c.domain.toLowerCase().includes(searchQuery))
        );
      });

      if (conns.length === 0 && searchQuery && !app.name.toLowerCase().includes(searchQuery)) {
        continue;
      }
      if (protoFilter !== "ALL" && conns.length === 0) {
        continue;
      }
      filtered.push({ ...app, connections: conns });
    }

    if (filtered.length === 0) {
      el.appsTbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${
        snap.etw.active
          ? "No matching network activity yet. Browse or transfer data to see live apps."
          : "ETW watcher is not active."
      }</td></tr>`;
      return;
    }

    const frag = document.createDocumentFragment();
    for (const app of filtered) {
      const tr = document.createElement("tr");
      tr.className = "app-row";
      tr.dataset.appKey = app.app_key;

      const initials = app.name.slice(0, 2).toUpperCase();
      const pidsText = app.pids.slice(0, 4).join(", ") + (app.pids.length > 4 ? "…" : "");

      let badges = "";
      if (app.blocked_dynamic) badges += `<span class="pill-tag blocked">BLOCKED</span>`;
      else if (app.is_hog) badges += `<span class="pill-tag hog">HOG</span>`;
      if (app.is_protected) badges += `<span class="pill-tag protected">PROTECTED</span>`;

      let actionBtn = "";
      if (app.blocked_dynamic) {
        actionBtn = `<button class="btn-unblock" type="button">Unblock</button>`;
      } else if (app.is_protected || !app.exe_path) {
        actionBtn = `<button class="btn-cut" type="button" disabled style="opacity:0.45;cursor:not-allowed;" title="System/Protected or missing path">Locked</button>`;
      } else {
        actionBtn = `<button class="btn-cut" type="button">Cut &amp; Block</button>`;
      }

      const iconHtml = app.exe_path
        ? `<img class="app-icon-img" src="/api/icon?path=${encodeURIComponent(app.exe_path)}" alt="" onload="this.nextElementSibling.style.display='none'" onerror="this.remove()"><span>${escapeHtml(initials)}</span>`
        : `<span>${escapeHtml(initials)}</span>`;

      tr.innerHTML = `
        <td>
          <div class="app-cell" title="${escapeHtml(app.exe_path || app.name)}">
            <div class="app-badge">${iconHtml}</div>
            <div class="app-meta">
              <div class="app-name">${escapeHtml(app.name)}${badges}</div>
              <div class="app-pids">PID ${escapeHtml(pidsText)}</div>
            </div>
          </div>
        </td>
        <td class="num">${app.connections.length}</td>
        <td class="hide-sm"><canvas class="spark" width="110" height="26"></canvas></td>
        <td class="num rate-down">${fmtRate(app.down_kbps)}</td>
        <td class="num rate-up">${fmtRate(app.up_kbps)}</td>
        <td class="num hide-sm">${fmtBytes(app.bytes_recv_total + app.bytes_sent_total)}</td>
        <td class="num">${actionBtn}</td>
      `;

      const actBtn = tr.querySelector("td:last-child button");
      if (actBtn && !actBtn.disabled) {
        actBtn.addEventListener("click", async (e) => {
          e.stopPropagation();
          if (app.blocked_dynamic) {
            const res = await fetch("/api/firewall/unblock", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ app_key: app.app_key }),
            });
            const data = await res.json();
            showToast(data.message);
          } else {
            const res = await fetch("/api/firewall/cut", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                app_key: app.app_key,
                exe_path: app.exe_path,
                pids: app.pids,
              }),
            });
            const data = await res.json();
            showToast(data.message);
          }
        });
      }

      const canvas = tr.querySelector("canvas.spark");
      if (canvas) drawSparkline(canvas, app.sparkline);

      tr.addEventListener("click", (e) => {
        if (e.target.closest("button")) return;
        if (expandedApps.has(app.app_key)) {
          expandedApps.delete(app.app_key);
        } else {
          expandedApps.add(app.app_key);
        }
        renderApps(snap);
      });

      frag.appendChild(tr);

      if (expandedApps.has(app.app_key)) {
        const drawer = document.createElement("tr");
        drawer.className = "conn-drawer";
        const td = document.createElement("td");
        td.colSpan = 7;

        const list = document.createElement("div");
        list.className = "conn-list";

        for (const c of app.connections) {
          const item = document.createElement("div");
          item.className = "conn-item";

          const domainText = c.domain ? c.domain : "— (no DNS cached)";
          let geoHtml = escapeHtml("No GeoIP DB");
          if (c.is_local) {
            geoHtml = escapeHtml("Local / Private");
          } else if (c.geo) {
            const parts = [];
            if (c.geo.city) parts.push(c.geo.city);
            if (c.geo.country_code) parts.push(c.geo.country_code);
            const loc = parts.join(", ");
            const text = c.geo.asn_org ? `${loc} · ${c.geo.asn_org}` : loc || "Unknown";
            const cc = c.geo.country_code ? c.geo.country_code.toLowerCase() : "";
            const flagImg = cc
              ? `<img class="flag-img" src="/flags/${escapeHtml(cc)}.svg" alt="" onerror="this.style.display='none'">`
              : "";
            geoHtml = `${flagImg}${escapeHtml(text)}`;
          }

          item.innerHTML = `
            <span class="conn-domain" title="${escapeHtml(domainText)}">${escapeHtml(domainText)}</span>
            <span class="conn-ip">${escapeHtml(c.remote_ip)}:${c.remote_port}</span>
            <span class="conn-geo">${geoHtml}</span>
            <span class="proto-badge">${escapeHtml(c.protocol)}</span>
            <span class="conn-rates">
              <span class="rate-down">&#8595; ${fmtRate(c.down_kbps)}</span>
              &nbsp;
              <span class="rate-up">&#8593; ${fmtRate(c.up_kbps)}</span>
            </span>
          `;
          list.appendChild(item);
        }

        td.appendChild(list);
        drawer.appendChild(td);
        frag.appendChild(drawer);
      }
    }

    el.appsTbody.innerHTML = "";
    el.appsTbody.appendChild(frag);
  }

  function drawSparkline(canvas, values) {
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    if (!values || values.length < 2) return;

    const max = Math.max(...values, 1);
    ctx.strokeStyle = "#22d3ee";
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    values.forEach((v, i) => {
      const x = (i / (values.length - 1)) * (w - 4) + 2;
      const y = h - 3 - (v / max) * (h - 6);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
  }

  // World Map View
  el.btnToggleMap.addEventListener("click", () => {
    el.mapPanel.classList.toggle("hidden");
    el.btnToggleMap.classList.toggle("active", !el.mapPanel.classList.contains("hidden"));
    if (!el.mapPanel.classList.contains("hidden") && latestSnapshot) {
      drawWorldMap(latestSnapshot);
    }
  });

  function drawWorldMap(snap) {
    const canvas = el.worldMap;
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = "#162033";
    ctx.lineWidth = 1;
    for (let x = 0; x <= w; x += w / 12) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }
    for (let y = 0; y <= h; y += h / 6) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const continents = [
      [[-168,71],[-140,70],[-125,60],[-95,62],[-80,45],[-75,35],[-82,25],[-95,28],[-105,20],[-85,10],[-78,8],[-92,15],[-115,30],[-125,48],[-155,60]],
      [[-80,10],[-60,10],[-35,-5],[-40,-22],[-58,-38],[-68,-54],[-74,-45],[-78,-15],[-80,0]],
      [[-10,36],[5,44],[15,54],[30,60],[40,70],[60,70],[60,50],[42,42],[28,38],[10,38],[-8,36]],
      [[-17,15],[10,35],[32,31],[44,12],[50,10],[40,-10],[32,-26],[18,-34],[12,-15],[8,4],[-15,10]],
      [[42,42],[60,68],[105,73],[145,68],[170,65],[140,52],[130,35],[120,22],[105,10],[98,16],[80,8],[72,20],[55,24]],
      [[114,-22],[128,-14],[142,-11],[153,-26],[148,-38],[135,-35],[115,-34]]
    ];

    const proj = (lon, lat) => [((lon + 180) / 360) * w, ((90 - lat) / 180) * h];
    ctx.fillStyle = "#111b2e";
    ctx.strokeStyle = "#1e2e4a";
    ctx.lineWidth = 1;
    for (const poly of continents) {
      ctx.beginPath();
      poly.forEach(([lon, lat], i) => {
        const [x, y] = proj(lon, lat);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    }

    const [ox, oy] = proj(0, 35);
    let plotted = 0;
    for (const app of snap.apps) {
      for (const c of app.connections) {
        if (!c.is_local && c.geo && c.geo.latitude != null && c.geo.longitude != null) {
          const [dx, dy] = proj(c.geo.longitude, c.geo.latitude);
          ctx.strokeStyle = app.blocked_dynamic ? "rgba(248, 113, 113, 0.75)" : "rgba(34, 211, 238, 0.65)";
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.moveTo(ox, oy);
          ctx.quadraticCurveTo((ox + dx) / 2, Math.min(oy, dy) - 36, dx, dy);
          ctx.stroke();

          ctx.fillStyle = app.blocked_dynamic ? "#f87171" : "#22d3ee";
          ctx.beginPath();
          ctx.arc(dx, dy, 3.5, 0, Math.PI * 2);
          ctx.fill();
          plotted++;
        }
      }
    }

    el.mapNote.textContent = snap.geoip.loaded
      ? `${plotted} geolocated connections plotted`
      : "Load a Country or City .mmdb file in %APPDATA%\\NetPulse\\ to plot connections";
  }

  // Processes & RAM
  let lastProcessesData = null;
  let procSortKey = "ram";
  let procSortDir = "desc";

  async function loadProcesses() {
    try {
      const res = await fetch("/api/processes");
      lastProcessesData = await res.json();
      renderProcesses();
    } catch {
      // ignore
    }
  }

  setInterval(() => {
    if (activeTab === "processes") loadProcesses();
  }, 2000);

  el.procSearch.addEventListener("input", renderProcesses);
  el.procSort.addEventListener("change", () => {
    procSortKey = el.procSort.value;
    procSortDir = (procSortKey === "name" || procSortKey === "safety") ? "asc" : "desc";
    updateSortHeaders();
    renderProcesses();
  });

  document.querySelectorAll("#proc-table th.sortable").forEach((th) => {
    th.addEventListener("click", () => {
      const key = th.dataset.sort;
      if (procSortKey === key) {
        procSortDir = procSortDir === "desc" ? "asc" : "desc";
      } else {
        procSortKey = key;
        procSortDir = (key === "name" || key === "safety") ? "asc" : "desc";
      }
      el.procSort.value = key;
      updateSortHeaders();
      renderProcesses();
    });
  });

  function updateSortHeaders() {
    document.querySelectorAll("#proc-table th.sortable").forEach((th) => {
      const isMatch = th.dataset.sort === procSortKey;
      th.classList.toggle("active-sort", isMatch);
      const ind = th.querySelector(".sort-ind");
      if (ind) {
        ind.textContent = isMatch ? (procSortDir === "asc" ? "▲" : "▼") : "";
      }
    });
  }

  el.btnPurgeRam.addEventListener("click", async () => {
    el.btnPurgeRam.disabled = true;
    try {
      const res = await fetch("/api/ram/purge", { method: "POST" });
      const data = await res.json();
      showToast(data.message || "RAM purged");
      loadProcesses();
    } finally {
      el.btnPurgeRam.disabled = false;
    }
  });

  function renderProcesses() {
    if (!lastProcessesData) return;
    const { processes, ram } = lastProcessesData;
    if (ram && ram.total_gb > 0) {
      el.ramSummaryText.textContent = `${ram.load_percent}% used of ${ram.total_gb.toFixed(1)} GB physical RAM`;
      el.ramSegInuse.style.width = `${(ram.in_use_gb / ram.total_gb) * 100}%`;
      el.ramSegStandby.style.width = `${(ram.standby_gb / ram.total_gb) * 100}%`;
      el.ramSegFree.style.width = `${(ram.free_gb / ram.total_gb) * 100}%`;
      el.ramInuseVal.textContent = `${ram.in_use_gb.toFixed(2)} GB`;
      el.ramStandbyVal.textContent = `${ram.standby_gb.toFixed(2)} GB`;
      el.ramFreeVal.textContent = `${ram.free_gb.toFixed(2)} GB`;
    }

    const q = el.procSearch.value.trim().toLowerCase();
    const filtered = processes.filter((p) => !q || p.name.toLowerCase().includes(q) || String(p.pid).includes(q));
    const dir = procSortDir === "asc" ? 1 : -1;
    filtered.sort((a, b) => {
      let cmp = 0;
      if (procSortKey === "cpu") cmp = a.cpu_percent - b.cpu_percent;
      else if (procSortKey === "gpu") cmp = a.gpu_percent - b.gpu_percent;
      else if (procSortKey === "pid") cmp = a.pid - b.pid;
      else if (procSortKey === "name") cmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      else if (procSortKey === "safety") cmp = a.safety.localeCompare(b.safety);
      else cmp = a.ram_mb - b.ram_mb;
      return cmp * dir;
    });

    el.procTbody.innerHTML = "";
    const frag = document.createDocumentFragment();
    for (const p of filtered.slice(0, 150)) {
      const tr = document.createElement("tr");
      let actionsHtml = `<span class="app-pids">Locked</span>`;
      if (p.safety !== "system") {
        const freezeBtn = p.frozen
          ? `<button class="btn-mini" data-act="resume">Resume</button>`
          : `<button class="btn-mini" data-act="freeze">Freeze</button>`;
        actionsHtml = `
          <div class="proc-actions">
            ${freezeBtn}
            <button class="btn-mini danger" data-act="kill">Kill</button>
            <button class="btn-mini" data-act="bloat">+ Bloat</button>
          </div>
        `;
      }

      tr.innerHTML = `
        <td><strong>${escapeHtml(p.name)}</strong>${p.frozen ? ' <span class="pill-tag hog">FROZEN</span>' : ""}</td>
        <td class="num">${p.pid}</td>
        <td class="num">${p.cpu_percent.toFixed(1)}%</td>
        <td class="num">${p.gpu_percent.toFixed(1)}%</td>
        <td class="num">${p.ram_mb.toFixed(1)} MB</td>
        <td><span class="safety-badge ${escapeHtml(p.safety)}">${escapeHtml(p.safety)}</span></td>
        <td class="num">${actionsHtml}</td>
      `;

      tr.querySelectorAll("button[data-act]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const act = btn.dataset.act;
          if ((act === "kill" || act === "freeze") && p.safety === "warning") {
            if (!confirm(`${act.toUpperCase()} "${p.name}" (PID ${p.pid})?`)) return;
          }
          if (act === "bloat" && rulesConfig) {
            if (!rulesConfig.bloat_list.includes(p.name)) {
              rulesConfig.bloat_list.push(p.name);
              await fetch("/api/rules", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(rulesConfig),
              });
              renderRules();
              showToast(`Added ${p.name} to Boost PC Bloat List`);
              loadProcesses();
            }
            return;
          }
          const res = await fetch(`/api/processes/${act}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ pid: p.pid, name: p.name }),
          });
          const data = await res.json();
          showToast(data.message);
          loadProcesses();
        });
      });

      frag.appendChild(tr);
    }
    el.procTbody.appendChild(frag);
  }

  // Speed Test
  async function loadSpeedHistory() {
    try {
      const res = await fetch("/api/speedtest/history");
      const data = await res.json();
      renderSpeedHistory(data.history || []);
    } catch {
      // ignore
    }
  }

  function renderSpeedHistory(list) {
    if (list.length > 0) {
      const latest = list[0];
      el.stDown.textContent = `${latest.download_mbps.toFixed(1)} Mbps`;
      el.stUp.textContent = `${latest.upload_mbps.toFixed(1)} Mbps`;
      el.stIdle.textContent = `${latest.idle_ping_ms.toFixed(1)} ms / ${latest.jitter_ms.toFixed(1)} ms`;
      el.stLoaded.textContent = `↓ ${latest.loaded_down_ping_ms.toFixed(1)} ms · ↑ ${latest.loaded_up_ping_ms.toFixed(1)} ms`;
    }
    if (list.length === 0) {
      el.speedHistoryTbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No speed tests recorded yet.</td></tr>`;
      return;
    }
    el.speedHistoryTbody.innerHTML = "";
    for (const item of list) {
      const tr = document.createElement("tr");
      const dt = new Date(item.timestamp_ms).toLocaleString();
      tr.innerHTML = `
        <td>${escapeHtml(dt)}</td>
        <td class="num rate-down">${item.download_mbps.toFixed(1)} Mbps</td>
        <td class="num rate-up">${item.upload_mbps.toFixed(1)} Mbps</td>
        <td class="num">${item.idle_ping_ms.toFixed(1)} ms</td>
        <td class="num">${item.jitter_ms.toFixed(1)} ms</td>
        <td class="num">${item.loaded_down_ping_ms.toFixed(1)} / ${item.loaded_up_ping_ms.toFixed(1)} ms</td>
      `;
      el.speedHistoryTbody.appendChild(tr);
    }
  }

  el.btnRunSpeedtest.addEventListener("click", async () => {
    el.btnRunSpeedtest.disabled = true;
    el.btnRunSpeedtest.textContent = "Testing...";
    try {
      const res = await fetch("/api/speedtest/run", { method: "POST" });
      const data = await res.json();
      if (data.ok) {
        renderSpeedHistory(data.history || [data.result]);
        showToast("Speed test complete!");
      } else {
        showToast(data.message || "Speed test failed");
      }
    } catch {
      showToast("Speed test request failed");
    } finally {
      el.btnRunSpeedtest.disabled = false;
      el.btnRunSpeedtest.textContent = "Run Speed Test";
    }
  });

  // Rules & Profiles
  async function loadRules() {
    try {
      const res = await fetch("/api/rules");
      const data = await res.json();
      rulesConfig = data.config;
      renderRules();
    } catch {
      // ignore
    }
  }

  function renderRules() {
    if (!rulesConfig) return;
    el.thresholdInput.value = rulesConfig.anti_lag_threshold_kbps;

    if (rulesConfig.persistent_rules.length === 0) {
      el.rulesTbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No persistent rules configured.</td></tr>`;
    } else {
      el.rulesTbody.innerHTML = "";
      rulesConfig.persistent_rules.forEach((r, idx) => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td>${escapeHtml(r.name)}</td>
          <td><span class="proto-badge">${escapeHtml(r.action.toUpperCase())}</span></td>
          <td class="conn-ip">${escapeHtml(r.app_path || "—")}</td>
          <td class="conn-ip">${escapeHtml(r.remote_ip || "—")}</td>
          <td class="conn-ip">${r.remote_port != null ? r.remote_port : "—"}</td>
          <td class="num">
            <button class="btn-cut" type="button" data-del="${idx}">Delete</button>
          </td>
        `;
        tr.querySelector("[data-del]").addEventListener("click", () => {
          rulesConfig.persistent_rules.splice(idx, 1);
          renderRules();
        });
        el.rulesTbody.appendChild(tr);
      });
    }

    renderTagList(el.protectedList, rulesConfig.protected_apps, (idx) => {
      rulesConfig.protected_apps.splice(idx, 1);
      renderRules();
    });
    renderTagList(el.bloatList, rulesConfig.bloat_list, (idx) => {
      rulesConfig.bloat_list.splice(idx, 1);
      renderRules();
    });
  }

  function renderTagList(container, items, onRemove) {
    container.innerHTML = "";
    items.forEach((item, idx) => {
      const chip = document.createElement("span");
      chip.className = "tag-chip";
      chip.innerHTML = `${escapeHtml(item)} <button type="button" aria-label="Remove">&times;</button>`;
      chip.querySelector("button").addEventListener("click", () => onRemove(idx));
      container.appendChild(chip);
    });
  }

  el.ruleForm.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!rulesConfig) return;
    const portVal = el.rulePort.value.trim();
    rulesConfig.persistent_rules.push({
      id: "rule-" + Date.now(),
      name: el.ruleName.value.trim(),
      action: el.ruleAction.value,
      app_path: el.ruleApp.value.trim() || null,
      remote_ip: el.ruleIp.value.trim() || null,
      remote_port: portVal ? Number(portVal) : null,
      enabled: true,
    });
    el.ruleForm.reset();
    renderRules();
  });

  el.btnAddProtected.addEventListener("click", () => {
    if (!rulesConfig) return;
    const val = el.protectedInput.value.trim();
    if (val && !rulesConfig.protected_apps.includes(val)) {
      rulesConfig.protected_apps.push(val);
      el.protectedInput.value = "";
      renderRules();
    }
  });

  el.btnAddBloat.addEventListener("click", () => {
    if (!rulesConfig) return;
    const val = el.bloatInput.value.trim();
    if (val && !rulesConfig.bloat_list.includes(val)) {
      rulesConfig.bloat_list.push(val);
      el.bloatInput.value = "";
      renderRules();
    }
  });

  el.btnSaveRules.addEventListener("click", async () => {
    if (!rulesConfig) return;
    rulesConfig.anti_lag_threshold_kbps = Number(el.thresholdInput.value) || 300;
    try {
      const res = await fetch("/api/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(rulesConfig),
      });
      const data = await res.json();
      showToast(data.message || "Saved");
    } catch {
      showToast("Failed to save rules.");
    }
  });

  function fmtRate(kbps) {
    if (kbps >= 1024) return `${(kbps / 1024).toFixed(2)} MB/s`;
    return `${kbps.toFixed(1)} KB/s`;
  }

  function fmtBytes(bytes) {
    if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${bytes} B`;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  connectWs();
  loadRules();
})();

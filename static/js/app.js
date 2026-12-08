/* Shared client utilities for the IoT Device Security & Network Monitoring System */

window.IoTSec = (() => {
  function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 3600);
  }

  async function apiRequest(url, options = {}) {
    const config = {
      headers: { "Content-Type": "application/json" },
      ...options,
    };
    const res = await fetch(url, config);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = value == null ? "" : String(value);
    return div.innerHTML;
  }

  function statusBadge(value) {
    const v = String(value || "").toUpperCase();
    const clsMap = {
      ONLINE: "badge-online",
      NORMAL: "badge-normal",
      RESOLVED: "badge-resolved",
      LOW: "badge-low",
      INFO: "badge-info",
      SIMULATED: "badge-simulated",
      WARNING: "badge-warning",
      MEDIUM: "badge-medium",
      OFFLINE: "badge-offline",
      SUSPICIOUS: "badge-suspicious",
      FAILED: "badge-failed",
      HIGH: "badge-high",
      CRITICAL: "badge-critical",
      OPEN: "badge-open",
    };
    const cls = clsMap[v] || "badge-info";
    return `<span class="badge ${cls}">${escapeHtml(v)}</span>`;
  }

  function updateSimulatorUI(sim) {
    if (!sim) return;
    const pill = document.getElementById("sidebar-sim-pill");
    const text = document.getElementById("sidebar-sim-text");
    const modeLabel = document.getElementById("sidebar-sim-mode");
    if (pill && text) {
      pill.className = `sim-pill ${sim.running ? "running" : "stopped"}`;
      text.innerHTML = `<span class="dot ${sim.running ? "dot-green" : "dot-gray"}"></span> ${sim.running ? "SIMULATOR RUNNING" : "SIMULATOR STOPPED"}`;
    }
    if (modeLabel) {
      modeLabel.textContent = `Mode: ${sim.mode} | Ticks: ${sim.ticks_completed}`;
    }
  }

  function updateRealMonitorUI(rm) {
    if (!rm) return;
    const pill = document.getElementById("sidebar-real-pill");
    const text = document.getElementById("sidebar-real-text");
    const meta = document.getElementById("sidebar-real-meta");
    if (pill && text) {
      pill.className = `sim-pill ${rm.running ? "running" : "stopped"}`;
      text.innerHTML = `<span class="dot ${rm.running ? "dot-green" : "dot-gray"}"></span> ${rm.running ? "REAL MONITOR ACTIVE" : "REAL MONITOR STOPPED"}`;
    }
    if (meta) {
      meta.textContent = `Devices: ${rm.real_device_count} | Cycles: ${rm.cycles_completed}`;
    }
  }

  function updateAlertBadge(openAlerts) {
    const badge = document.getElementById("nav-open-alerts");
    if (!badge) return;
    if (openAlerts > 0) {
      badge.textContent = String(openAlerts);
      badge.style.display = "inline-block";
    } else {
      badge.style.display = "none";
    }
  }

  function toggleThreatBanner(suspiciousDevices, openAlerts) {
    const banner = document.getElementById("global-threat-banner");
    const text = document.getElementById("global-threat-text");
    if (!banner || !text) return;
    if (suspiciousDevices > 0 || openAlerts > 0) {
      banner.classList.remove("hidden");
      text.textContent = `Security Warning: ${suspiciousDevices} device(s) flagged with anomalous activity and ${openAlerts} open security alert(s) require attention.`;
    } else {
      banner.classList.add("hidden");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const menuBtn = document.getElementById("mobile-menu-btn");
    const sidebar = document.getElementById("app-sidebar");
    if (menuBtn && sidebar) {
      menuBtn.addEventListener("click", () => {
        sidebar.classList.toggle("open");
      });
    }

    const scopeSelect = document.getElementById("global-scope-select");
    if (scopeSelect) {
      scopeSelect.addEventListener("change", async () => {
        try {
          const targetScope = scopeSelect.value;
          const res = await apiRequest("/api/scope", {
            method: "POST",
            body: JSON.stringify({ scope: targetScope }),
          });
          if (targetScope === "REAL_ONLY" || targetScope === "ALL") {
            await apiRequest("/api/real/monitor/start", { method: "POST", body: JSON.stringify({}) }).catch(() => {});
          }
          if (targetScope === "VIRTUAL_ONLY") {
            await apiRequest("/api/simulator/start", { method: "POST", body: JSON.stringify({}) }).catch(() => {});
          }
          showToast(res.message, "success");
          setTimeout(() => window.location.reload(), 300);
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    }

    const clockEl = document.getElementById("live-system-clock");
    if (clockEl) {
      const updateClock = () => {
        const now = new Date();
        clockEl.textContent = now.toLocaleTimeString([], { hour12: false });
      };
      updateClock();
      setInterval(updateClock, 1000);
    }
  });

  function subscribeLiveUpdates(callback, fallbackMs = 10000) {
    if (typeof callback !== "function") return null;
    let timer = null;
    let inFlight = false;
    let pending = false;

    const trigger = async () => {
      if (inFlight) {
        pending = true;
        return;
      }
      inFlight = true;
      try {
        await callback();
      } finally {
        inFlight = false;
        if (pending) {
          pending = false;
          trigger();
        }
      }
    };

    const schedule = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(trigger, 100);
    };

    let source = null;
    if (typeof EventSource !== "undefined") {
      source = new EventSource("/api/stream");
      source.addEventListener("open", () => {
        const badge = document.getElementById("dash-last-updated");
        if (badge) badge.textContent = "Live Real-Time (SSE)";
      });
      source.addEventListener("update", schedule);
      window.addEventListener("beforeunload", () => source && source.close());
    }

    const fallbackTimer = setInterval(trigger, fallbackMs);
    return { source, fallbackTimer };
  }

  return {
    showToast,
    apiRequest,
    escapeHtml,
    statusBadge,
    updateSimulatorUI,
    updateRealMonitorUI,
    updateAlertBadge,
    toggleThreatBanner,
    subscribeLiveUpdates,
  };
})();

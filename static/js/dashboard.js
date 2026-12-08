(() => {
  const { apiRequest, showToast, escapeHtml, statusBadge, updateSimulatorUI, updateAlertBadge, toggleThreatBanner } = window.IoTSec;

  let activityChart = null;
  let severityChart = null;

  function initCharts(data) {
    if (typeof Chart === "undefined") return;

    const actCtx = document.getElementById("networkActivityChart");
    if (actCtx) {
      activityChart = new Chart(actCtx, {
        type: "line",
        data: {
          labels: (data.activity_series || []).map((p) => p.time_bucket),
          datasets: [
            {
              label: "Total Events",
              data: (data.activity_series || []).map((p) => p.total_events),
              borderColor: "#38bdf8",
              backgroundColor: "rgba(56, 189, 248, 0.14)",
              borderWidth: 2,
              tension: 0.3,
              fill: true,
            },
            {
              label: "Anomalous Events",
              data: (data.activity_series || []).map((p) => p.anomalous_events),
              borderColor: "#ef4444",
              backgroundColor: "rgba(239, 68, 68, 0.16)",
              borderWidth: 2,
              tension: 0.3,
              fill: true,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          plugins: {
            legend: { labels: { color: "#cbd5e1" } },
          },
          scales: {
            x: { ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
            y: { beginAtZero: true, ticks: { color: "#94a3b8", precision: 0 }, grid: { color: "rgba(148,163,184,0.1)" } },
          },
        },
      });
    }

    const sevCtx = document.getElementById("severityChart");
    if (sevCtx) {
      const sb = data.severity_breakdown || {};
      severityChart = new Chart(sevCtx, {
        type: "doughnut",
        data: {
          labels: ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
          datasets: [
            {
              data: [sb.LOW || 0, sb.MEDIUM || 0, sb.HIGH || 0, sb.CRITICAL || 0],
              backgroundColor: ["#38bdf8", "#f59e0b", "#ef4444", "#991b1b"],
              borderColor: "#0c1526",
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          cutout: "62%",
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: "#cbd5e1", padding: 10, boxWidth: 12, font: { size: 11 } },
            },
          },
        },
      });
    }
  }

  function renderDashboard(data) {
    const kpis = data.kpis || {};
    document.getElementById("kpi-total-devices").textContent = kpis.total_devices ?? 0;
    document.getElementById("kpi-online-devices").textContent = kpis.online_devices ?? 0;
    document.getElementById("kpi-offline-devices").textContent = kpis.offline_devices ?? 0;
    document.getElementById("kpi-suspicious-devices").textContent = kpis.suspicious_devices ?? 0;
    document.getElementById("kpi-total-alerts").textContent = kpis.total_alerts ?? 0;
    document.getElementById("kpi-open-alerts").textContent = kpis.open_alerts ?? 0;

    updateAlertBadge(kpis.open_alerts || 0);
    toggleThreatBanner(kpis.suspicious_devices || 0, kpis.open_alerts || 0);
    if (data.simulator) {
      updateSimulatorUI(data.simulator);
      const modeSelect = document.getElementById("dash-sim-mode");
      if (modeSelect && document.activeElement !== modeSelect) {
        modeSelect.value = data.simulator.mode;
      }
    }
    if (data.real_monitor && window.IoTSec.updateRealMonitorUI) {
      window.IoTSec.updateRealMonitorUI(data.real_monitor);
    }

    if (activityChart) {
      activityChart.data.labels = (data.activity_series || []).map((p) => p.time_bucket);
      activityChart.data.datasets[0].data = (data.activity_series || []).map((p) => p.total_events);
      activityChart.data.datasets[1].data = (data.activity_series || []).map((p) => p.anomalous_events);
      activityChart.update("none");
    }

    if (severityChart) {
      const sb = data.severity_breakdown || {};
      severityChart.data.datasets[0].data = [sb.LOW || 0, sb.MEDIUM || 0, sb.HIGH || 0, sb.CRITICAL || 0];
      severityChart.update("none");
    }

    const alertBody = document.getElementById("dash-recent-alerts");
    const alerts = data.recent_alerts || [];
    if (alertBody) {
      if (!alerts.length) {
        alertBody.innerHTML = '<tr><td colspan="5" class="empty-state">No security alerts recorded yet.</td></tr>';
      } else {
        alertBody.innerHTML = alerts
          .map(
            (a) => `
          <tr>
            <td>
              <a href="/devices/${encodeURIComponent(a.device_id)}" class="mono">${escapeHtml(a.device_id)}</a>
              <div style="font-size:11.5px; color:var(--text-muted);">${escapeHtml(a.device_name)}</div>
            </td>
            <td class="mono">${escapeHtml(a.alert_type)}</td>
            <td>${statusBadge(a.severity)}</td>
            <td>${statusBadge(a.status)}</td>
            <td class="mono" style="font-size:12px;">${escapeHtml(a.created_at)}</td>
          </tr>`
          )
          .join("");
      }
    }

    const devBody = document.getElementById("dash-device-overview");
    const devices = data.devices || [];
    if (devBody) {
      if (!devices.length) {
        devBody.innerHTML = '<tr><td colspan="5" class="empty-state">No registered devices.</td></tr>';
      } else {
        devBody.innerHTML = devices
          .map(
            (d) => `
          <tr>
            <td>
              <a href="/devices/${encodeURIComponent(d.device_id)}" style="font-weight:600;">${escapeHtml(d.device_name)}</a>
              <div class="mono" style="font-size:11.5px; color:var(--text-muted);">${escapeHtml(d.device_id)} • ${escapeHtml(d.device_type)}</div>
            </td>
            <td class="mono">${escapeHtml(d.ip_address)}</td>
            <td>${statusBadge(d.status)}</td>
            <td>${statusBadge(d.security_status)}</td>
            <td class="mono">${Number(d.connection_frequency || 0).toFixed(1)}</td>
          </tr>`
          )
          .join("");
      }
    }
  }

  async function refreshDashboard() {
    try {
      const data = await apiRequest("/api/dashboard");
      renderDashboard(data);
    } catch (err) {
      // silent background polling error handling
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const initial = { ...(window.INITIAL_DASHBOARD || {}), simulator: window.INITIAL_SIMULATOR, real_monitor: window.INITIAL_REAL_MONITOR };
    initCharts(initial);
    renderDashboard(initial);

    const modeSelect = document.getElementById("dash-sim-mode");
    const btnStart = document.getElementById("btn-sim-start");
    const btnStop = document.getElementById("btn-sim-stop");
    const btnBurst = document.getElementById("btn-sim-burst");

    btnStart?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/simulator/start", {
          method: "POST",
          body: JSON.stringify({ mode: modeSelect?.value || "NORMAL" }),
        });
        updateSimulatorUI(res.simulator);
        showToast(res.message, "success");
        await refreshDashboard();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    btnStop?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/simulator/stop", { method: "POST" });
        updateSimulatorUI(res.simulator);
        showToast(res.message, "info");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    modeSelect?.addEventListener("change", async () => {
      try {
        const res = await apiRequest("/api/simulator/mode", {
          method: "POST",
          body: JSON.stringify({ mode: modeSelect.value }),
        });
        updateSimulatorUI(res.simulator);
        showToast(`Simulation mode switched to ${res.mode}`, "info");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    btnBurst?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/simulator/burst", { method: "POST", body: JSON.stringify({}) });
        showToast(`Simulated burst on ${res.result.device_id}: ${res.result.alerts_triggered} new alert(s)`, "warning");
        await refreshDashboard();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-real-start")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/real/monitor/start", { method: "POST", body: JSON.stringify({}) });
        showToast(res.message, "success");
        await refreshDashboard();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-real-stop")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/real/monitor/stop", { method: "POST" });
        showToast(res.message, "info");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-real-step")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/real/monitor/step", { method: "POST" });
        showToast(`Probed ${res.result.probed_devices} real device(s)`, "success");
        await refreshDashboard();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    window.IoTSec.subscribeLiveUpdates(refreshDashboard, 8000);
  });
})();

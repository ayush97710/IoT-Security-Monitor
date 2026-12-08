(() => {
  const { apiRequest, showToast, escapeHtml, statusBadge, updateSimulatorUI } = window.IoTSec;

  let protocolChart = null;

  function initProtocolChart(breakdown) {
    if (typeof Chart === "undefined") return;
    const ctx = document.getElementById("protocolChart");
    if (!ctx) return;
    const labels = Object.keys(breakdown || {});
    const values = Object.values(breakdown || {});
    protocolChart = new Chart(ctx, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: "Events",
            data: values,
            backgroundColor: ["#38bdf8", "#10b981", "#f59e0b", "#ef4444", "#818cf8", "#2dd4bf"],
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
          y: { beginAtZero: true, ticks: { color: "#94a3b8", precision: 0 }, grid: { color: "rgba(148,163,184,0.1)" } },
        },
      },
    });
  }

  function renderMonitoring(data) {
    const a = data.analytics || {};
    document.getElementById("mon-total-events").textContent = a.total_recent_events ?? 0;
    document.getElementById("mon-anomalous-pct").textContent = `${a.anomalous_rate_pct ?? 0}%`;
    document.getElementById("mon-avg-bytes").textContent = `${a.avg_bytes_per_event ?? 0} B`;
    document.getElementById("mon-p95-bytes").textContent = `${a.p95_bytes ?? 0} B`;

    if (data.simulator) {
      updateSimulatorUI(data.simulator);
      const stateBadge = document.getElementById("mon-sim-state");
      if (stateBadge) {
        stateBadge.textContent = `${data.simulator.running ? "Running" : "Stopped"} (${data.simulator.mode})`;
      }
      const modeSelect = document.getElementById("mon-sim-mode");
      if (modeSelect && document.activeElement !== modeSelect) {
        modeSelect.value = data.simulator.mode;
      }
    }

    if (data.real_monitor) {
      const rm = data.real_monitor;
      const realBadge = document.getElementById("mon-real-state");
      if (realBadge) {
        realBadge.className = `badge ${rm.running ? "badge-online" : "badge-info"}`;
        realBadge.textContent = `${rm.running ? "Real Monitor Running" : "Real Monitor Stopped"} (${rm.real_device_count} real device(s))`;
      }
    }

    if (protocolChart && a.protocol_breakdown) {
      protocolChart.data.labels = Object.keys(a.protocol_breakdown);
      protocolChart.data.datasets[0].data = Object.values(a.protocol_breakdown);
      protocolChart.update("none");
    }

    const topBody = document.getElementById("mon-top-devices");
    const topDevices = a.top_active_devices || [];
    if (topBody) {
      if (!topDevices.length) {
        topBody.innerHTML = '<tr><td colspan="5" class="empty-state">No recent activity recorded.</td></tr>';
      } else {
        topBody.innerHTML = topDevices
          .map(
            (d) => `
          <tr>
            <td>
              <a href="/devices/${encodeURIComponent(d.device_id)}" class="mono">${escapeHtml(d.device_id)}</a>
              <div style="font-size:11.5px; color:var(--text-muted);">${escapeHtml(d.device_name)}</div>
            </td>
            <td class="mono">${d.events}</td>
            <td class="mono">${d.packets}</td>
            <td class="mono">${d.bytes_total.toLocaleString()} B</td>
            <td>${d.anomalies > 0 ? `<span class="badge badge-red">${d.anomalies}</span>` : '<span class="badge badge-green">0</span>'}</td>
          </tr>`
          )
          .join("");
      }
    }

    const logsBody = document.getElementById("mon-live-logs");
    const logs = data.recent_logs || [];
    if (logsBody) {
      if (!logs.length) {
        logsBody.innerHTML = '<tr><td colspan="7" class="empty-state">No logs available.</td></tr>';
      } else {
        logsBody.innerHTML = logs
          .map(
            (l) => `
          <tr>
            <td class="mono" style="font-size:12px;">${escapeHtml(l.timestamp)}</td>
            <td class="mono"><a href="/devices/${encodeURIComponent(l.device_id)}">${escapeHtml(l.device_id)}</a></td>
            <td class="mono">${escapeHtml(l.ip_address)}</td>
            <td><span class="badge badge-info">${escapeHtml(l.connection_type)}</span></td>
            <td>${statusBadge(l.activity_status)}</td>
            <td class="mono">${l.packet_count} / ${l.bytes_transferred}B</td>
            <td>${escapeHtml(l.event_description)}</td>
          </tr>`
          )
          .join("");
      }
    }
  }

  async function refreshMonitoring() {
    try {
      const data = await apiRequest("/api/monitoring");
      renderMonitoring(data);
    } catch (_) {}
  }

  document.addEventListener("DOMContentLoaded", () => {
    const initial = window.INITIAL_MONITORING || {};
    initProtocolChart(initial.analytics?.protocol_breakdown || {});
    renderMonitoring(initial);

    const modeSelect = document.getElementById("mon-sim-mode");

    document.getElementById("mon-sim-start")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/simulator/start", {
          method: "POST",
          body: JSON.stringify({ mode: modeSelect?.value || "NORMAL" }),
        });
        showToast(res.message, "success");
        await refreshMonitoring();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("mon-sim-stop")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/simulator/stop", { method: "POST" });
        showToast(res.message, "info");
        await refreshMonitoring();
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
        showToast(`Simulation mode set to ${res.mode}`, "info");
        await refreshMonitoring();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("mon-sim-step")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/simulator/step", {
          method: "POST",
          body: JSON.stringify({ mode: modeSelect?.value || "NORMAL" }),
        });
        showToast(`Tick complete: ${res.result.generated_logs} log(s) generated`, "success");
        await refreshMonitoring();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("mon-sim-burst")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/simulator/burst", { method: "POST", body: JSON.stringify({}) });
        showToast(`Burst injected on ${res.result.device_id} (${res.result.alerts_triggered} new alert(s))`, "warning");
        await refreshMonitoring();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("mon-real-start")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/real/monitor/start", { method: "POST", body: JSON.stringify({}) });
        showToast(res.message, "success");
        await refreshMonitoring();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("mon-real-stop")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/real/monitor/stop", { method: "POST" });
        showToast(res.message, "info");
        await refreshMonitoring();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("mon-real-step")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/real/monitor/step", { method: "POST" });
        showToast(`Probed ${res.result.probed_devices} real device(s)`, "success");
        await refreshMonitoring();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    window.IoTSec.subscribeLiveUpdates(refreshMonitoring, 8000);
  });
})();

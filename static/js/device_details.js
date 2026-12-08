(() => {
  const { apiRequest, showToast, escapeHtml, statusBadge } = window.IoTSec;
  const init = window.DEVICE_DETAIL_INIT || {};
  const deviceId = init.device?.device_id;

  let metricsChart = null;

  function initChart(metrics) {
    if (typeof Chart === "undefined") return;
    const ctx = document.getElementById("deviceMetricsChart");
    if (!ctx) return;

    metricsChart = new Chart(ctx, {
      type: "line",
      data: {
        labels: (metrics || []).map((m) => String(m.recorded_at).slice(11, 19)),
        datasets: [
          {
            label: "Connections / min",
            data: (metrics || []).map((m) => m.connections_per_min),
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56, 189, 248, 0.14)",
            borderWidth: 2,
            tension: 0.3,
            fill: true,
          },
          {
            label: "Anomaly Score (0-100)",
            data: (metrics || []).map((m) => m.anomaly_score),
            borderColor: "#ef4444",
            backgroundColor: "rgba(239, 68, 68, 0.12)",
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
        plugins: { legend: { labels: { color: "#cbd5e1" } } },
        scales: {
          x: { ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
          y: { beginAtZero: true, ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
        },
      },
    });
  }

  function renderDetails(data) {
    const d = data.device;
    if (!d) return;

    document.getElementById("detail-status-badge").innerHTML = statusBadge(d.status);
    document.getElementById("detail-security-badge").innerHTML = statusBadge(d.security_status);
    document.getElementById("detail-last-seen").textContent = d.last_seen;
    document.getElementById("detail-conn-freq").textContent = Number(d.connection_frequency || 0).toFixed(1);
    document.getElementById("detail-alert-count").textContent = (data.alerts || []).length;

    if (metricsChart && data.metrics) {
      metricsChart.data.labels = data.metrics.map((m) => String(m.recorded_at).slice(11, 19));
      metricsChart.data.datasets[0].data = data.metrics.map((m) => m.connections_per_min);
      metricsChart.data.datasets[1].data = data.metrics.map((m) => m.anomaly_score);
      metricsChart.update("none");
    }

    const alertsBody = document.getElementById("detail-alerts-body");
    const alerts = data.alerts || [];
    if (alertsBody) {
      if (!alerts.length) {
        alertsBody.innerHTML = '<tr><td colspan="5" class="empty-state">No alerts for this device.</td></tr>';
      } else {
        alertsBody.innerHTML = alerts
          .map(
            (a) => `
          <tr>
            <td class="mono">${escapeHtml(a.alert_type)}</td>
            <td>${statusBadge(a.severity)}</td>
            <td>${statusBadge(a.status)}</td>
            <td class="mono" style="font-size:12px;">${escapeHtml(a.created_at)}</td>
            <td>
              ${
                a.status === "OPEN"
                  ? `<button type="button" class="btn btn-success btn-sm btn-resolve-dev-alert" data-id="${a.id}">Resolve</button>`
                  : '<span style="color:var(--text-muted); font-size:12px;">Resolved</span>'
              }
            </td>
          </tr>`
          )
          .join("");
      }
    }

    const logsBody = document.getElementById("detail-logs-body");
    const logs = data.logs || [];
    if (logsBody) {
      if (!logs.length) {
        logsBody.innerHTML = '<tr><td colspan="4" class="empty-state">No activity logs yet.</td></tr>';
      } else {
        logsBody.innerHTML = logs
          .map(
            (l) => `
          <tr>
            <td class="mono" style="font-size:12px;">${escapeHtml(l.timestamp)}</td>
            <td><span class="badge badge-info">${escapeHtml(l.connection_type)}</span></td>
            <td>${statusBadge(l.activity_status)}</td>
            <td>${escapeHtml(l.event_description)}</td>
          </tr>`
          )
          .join("");
      }
    }
  }

  async function refreshDetails() {
    if (!deviceId) return;
    try {
      const data = await apiRequest(`/api/devices/${encodeURIComponent(deviceId)}`);
      renderDetails(data);
    } catch (_) {}
  }

  document.addEventListener("DOMContentLoaded", () => {
    initChart(init.metrics || []);
    renderDetails(init);

    document.getElementById("btn-probe-real-host")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest(`/api/real/probe/${encodeURIComponent(deviceId)}`, { method: "POST" });
        const r = res.result;
        showToast(
          `Real probe: ${r.reachable ? "ONLINE" : "OFFLINE"} | Open ports: ${(r.open_ports || []).length} | Score: ${r.analysis?.anomaly_score ?? 0}`,
          r.reachable ? "success" : "warning"
        );
        await refreshDetails();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-scan-device")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest(`/api/devices/${encodeURIComponent(deviceId)}/analyze`, { method: "POST" });
        showToast(`Scan complete: anomaly score ${res.anomaly_score}, findings: ${res.findings.length}`, "info");
        await refreshDetails();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-device-burst")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/simulator/burst", {
          method: "POST",
          body: JSON.stringify({ device_id: deviceId }),
        });
        showToast(`Injected burst on ${deviceId}: ${res.result.alerts_triggered} new alert(s)`, "warning");
        await refreshDetails();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("detail-alerts-body")?.addEventListener("click", async (e) => {
      const btn = e.target.closest(".btn-resolve-dev-alert");
      if (!btn) return;
      try {
        const res = await apiRequest(`/api/alerts/${btn.dataset.id}/resolve`, { method: "POST" });
        showToast(res.message, "success");
        await refreshDetails();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    window.IoTSec.subscribeLiveUpdates(refreshDetails, 8000);
  });
})();

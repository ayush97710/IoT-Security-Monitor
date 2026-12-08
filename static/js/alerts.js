(() => {
  const { apiRequest, showToast, escapeHtml, statusBadge, updateAlertBadge } = window.IoTSec;

  function renderAlerts(alerts) {
    const tbody = document.getElementById("alerts-table-body");
    const badge = document.getElementById("alerts-count-badge");
    if (badge) badge.textContent = `${alerts.length} alert(s)`;
    const openCount = alerts.filter((a) => a.status === "OPEN").length;
    updateAlertBadge(openCount);
    if (!tbody) return;

    if (!alerts.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No alerts match your filters.</td></tr>';
      return;
    }

    tbody.innerHTML = alerts
      .map(
        (a) => `
      <tr>
        <td class="mono">#${a.id}</td>
        <td>
          <a href="/devices/${encodeURIComponent(a.device_id)}" class="mono">${escapeHtml(a.device_id)}</a>
          <div style="font-size:11.5px; color:var(--text-muted);">${escapeHtml(a.device_name)}</div>
        </td>
        <td class="mono">${escapeHtml(a.alert_type)}</td>
        <td>${statusBadge(a.severity)}</td>
        <td style="max-width: 340px;">${escapeHtml(a.description)}</td>
        <td>${statusBadge(a.status)}</td>
        <td class="mono" style="font-size:12px;">${escapeHtml(a.created_at)}</td>
        <td class="mono" style="font-size:12px;">${a.resolved_at ? escapeHtml(a.resolved_at) : "—"}</td>
        <td>
          ${
            a.status === "OPEN"
              ? `<button type="button" class="btn btn-success btn-sm btn-resolve-alert" data-id="${a.id}">Resolve</button>`
              : '<span style="color:var(--text-muted); font-size:12px;">Closed</span>'
          }
        </td>
      </tr>`
      )
      .join("");
  }

  async function loadAlerts() {
    const search = document.getElementById("filter-alert-search")?.value || "";
    const status = document.getElementById("filter-alert-status")?.value || "";
    const severity = document.getElementById("filter-alert-severity")?.value || "";
    const qs = new URLSearchParams({ search, status, severity }).toString();
    try {
      const data = await apiRequest(`/api/alerts?${qs}`);
      renderAlerts(data.alerts || []);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    renderAlerts(window.INITIAL_ALERTS || []);

    document.getElementById("btn-refresh-alerts")?.addEventListener("click", loadAlerts);
    ["filter-alert-search", "filter-alert-status", "filter-alert-severity"].forEach((id) => {
      const el = document.getElementById(id);
      el?.addEventListener(id === "filter-alert-search" ? "input" : "change", loadAlerts);
    });

    document.getElementById("alerts-table-body")?.addEventListener("click", async (e) => {
      const btn = e.target.closest(".btn-resolve-alert");
      if (!btn) return;
      try {
        const res = await apiRequest(`/api/alerts/${btn.dataset.id}/resolve`, { method: "POST" });
        showToast(res.message, "success");
        await loadAlerts();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-resolve-all-alerts")?.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/alerts/resolve-all", { method: "POST" });
        showToast(res.message, "success");
        await loadAlerts();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    window.IoTSec.subscribeLiveUpdates(loadAlerts, 8000);
  });
})();

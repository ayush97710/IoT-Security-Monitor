(() => {
  const { apiRequest, showToast, escapeHtml, statusBadge } = window.IoTSec;

  let currentPage = 1;
  let totalPages = 1;

  function renderLogs(data) {
    currentPage = data.page || 1;
    totalPages = data.total_pages || 1;
    const total = data.total || 0;

    document.getElementById("logs-total-badge").textContent = `${total} record(s)`;
    document.getElementById("logs-page-info").textContent = `Page ${currentPage} of ${totalPages} (${total} total)`;

    const prevBtn = document.getElementById("btn-logs-prev");
    const nextBtn = document.getElementById("btn-logs-next");
    if (prevBtn) prevBtn.disabled = currentPage <= 1;
    if (nextBtn) nextBtn.disabled = currentPage >= totalPages;

    const tbody = document.getElementById("logs-table-body");
    const logs = data.logs || [];
    if (!tbody) return;

    if (!logs.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No network logs match your filters.</td></tr>';
      return;
    }

    tbody.innerHTML = logs
      .map(
        (l) => `
      <tr>
        <td class="mono" style="font-size:12px;">${escapeHtml(l.timestamp)}</td>
        <td class="mono"><a href="/devices/${encodeURIComponent(l.device_id)}">${escapeHtml(l.device_id)}</a></td>
        <td class="mono">${escapeHtml(l.ip_address)}</td>
        <td><span class="badge badge-info">${escapeHtml(l.connection_type)}</span></td>
        <td>${statusBadge(l.activity_status)}</td>
        <td>${escapeHtml(l.event_description)}</td>
      </tr>`
      )
      .join("");
  }

  async function loadLogs(page = 1) {
    const search = document.getElementById("filter-log-search")?.value || "";
    const device_id = document.getElementById("filter-log-device")?.value || "";
    const connection_type = document.getElementById("filter-log-protocol")?.value || "";
    const activity_status = document.getElementById("filter-log-status")?.value || "";

    const qs = new URLSearchParams({
      search,
      device_id,
      connection_type,
      activity_status,
      page: String(page),
      per_page: "20",
    }).toString();

    try {
      const data = await apiRequest(`/api/logs?${qs}`);
      renderLogs(data);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    renderLogs(window.INITIAL_LOGS || {});

    document.getElementById("btn-refresh-logs")?.addEventListener("click", () => loadLogs(currentPage));
    document.getElementById("btn-logs-prev")?.addEventListener("click", () => {
      if (currentPage > 1) loadLogs(currentPage - 1);
    });
    document.getElementById("btn-logs-next")?.addEventListener("click", () => {
      if (currentPage < totalPages) loadLogs(currentPage + 1);
    });

    ["filter-log-search", "filter-log-device", "filter-log-protocol", "filter-log-status"].forEach((id) => {
      const el = document.getElementById(id);
      el?.addEventListener(id === "filter-log-search" ? "input" : "change", () => loadLogs(1));
    });

    window.IoTSec.subscribeLiveUpdates(() => {
      if (currentPage === 1) return loadLogs(1);
    }, 8000);
  });
})();

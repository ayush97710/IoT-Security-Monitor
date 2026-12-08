(() => {
  const { apiRequest, showToast, escapeHtml, statusBadge } = window.IoTSec;

  let currentDevices = window.INITIAL_DEVICES || [];

  function validateForm(payload, isCreate) {
    const idRe = /^[A-Za-z0-9_-]{3,32}$/;
    const ipv4Re = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    if (isCreate && !idRe.test(payload.device_id)) {
      return "Device ID must be 3-32 characters (letters, numbers, '-' or '_').";
    }
    if (!payload.device_name || payload.device_name.length < 2) {
      return "Device name must be at least 2 characters.";
    }
    if (!ipv4Re.test(payload.ip_address) && !payload.ip_address.includes(":")) {
      return "Please enter a valid IPv4 address (e.g. 192.168.10.45).";
    }
    if (!payload.device_type) {
      return "Please select a device type.";
    }
    return "";
  }

  function renderTable(devices) {
    const tbody = document.getElementById("devices-table-body");
    const badge = document.getElementById("device-count-badge");
    if (badge) badge.textContent = `${devices.length} device(s)`;
    if (!tbody) return;

    if (!devices.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No devices match your filters.</td></tr>';
      return;
    }

    tbody.innerHTML = devices
      .map(
        (d) => `
      <tr>
        <td class="mono"><a href="/devices/${encodeURIComponent(d.device_id)}">${escapeHtml(d.device_id)}</a></td>
        <td>
          <strong>${escapeHtml(d.device_name)}</strong>
          ${d.is_simulated ? '<span class="badge badge-simulated" style="margin-left:6px;">SIM</span>' : '<span class="badge badge-online" style="margin-left:6px;">REAL</span>'}
        </td>
        <td class="mono">${escapeHtml(d.ip_address)}</td>
        <td>${escapeHtml(d.device_type)}</td>
        <td>${statusBadge(d.status)}</td>
        <td>${statusBadge(d.security_status)}</td>
        <td class="mono">${Number(d.connection_frequency || 0).toFixed(1)}</td>
        <td class="mono" style="font-size:12px;">${escapeHtml(d.last_seen)}</td>
        <td style="white-space:nowrap;">
          <a href="/devices/${encodeURIComponent(d.device_id)}" class="btn btn-outline-blue btn-sm">Details</a>
          ${!d.is_simulated ? `<button type="button" class="btn btn-success btn-sm btn-probe-device" data-id="${escapeHtml(d.device_id)}">Probe</button>` : ""}
          <button type="button" class="btn btn-secondary btn-sm btn-edit-device" data-id="${escapeHtml(d.device_id)}">Edit</button>
          <button type="button" class="btn btn-danger btn-sm btn-delete-device" data-id="${escapeHtml(d.device_id)}">Delete</button>
        </td>
      </tr>`
      )
      .join("");
  }

  async function loadDevices() {
    const search = document.getElementById("filter-device-search")?.value || "";
    const status = document.getElementById("filter-device-status")?.value || "";
    const security = document.getElementById("filter-device-security")?.value || "";
    const qs = new URLSearchParams({ search, status, security_status: security }).toString();
    try {
      const data = await apiRequest(`/api/devices?${qs}`);
      currentDevices = data.devices || [];
      renderTable(currentDevices);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function openModal(mode, device = null) {
    const backdrop = document.getElementById("device-modal-backdrop");
    const title = document.getElementById("device-modal-title");
    const formMode = document.getElementById("form-mode");
    const idInput = document.getElementById("input-device-id");
    const nameInput = document.getElementById("input-device-name");
    const ipInput = document.getElementById("input-ip-address");
    const typeSelect = document.getElementById("input-device-type");
    const statusSelect = document.getElementById("input-device-status");
    const sourceSelect = document.getElementById("input-device-source");
    const errBox = document.getElementById("device-form-error");

    errBox.style.display = "none";
    formMode.value = mode;

    if (mode === "edit" && device) {
      title.textContent = `Edit Device: ${device.device_id}`;
      idInput.value = device.device_id;
      idInput.disabled = true;
      nameInput.value = device.device_name;
      ipInput.value = device.ip_address;
      typeSelect.value = device.device_type;
      statusSelect.value = device.status;
      if (sourceSelect) {
        sourceSelect.value = String(device.is_simulated ? 1 : 0);
        sourceSelect.disabled = true;
      }
    } else {
      title.textContent = "Register IoT Device (Real or Simulated)";
      idInput.value = "";
      idInput.disabled = false;
      nameInput.value = "";
      ipInput.value = "192.168.";
      statusSelect.value = "ONLINE";
      if (sourceSelect) {
        sourceSelect.value = "0";
        sourceSelect.disabled = false;
      }
    }
    backdrop.classList.add("open");
  }

  function closeModal() {
    document.getElementById("device-modal-backdrop")?.classList.remove("open");
  }

  document.addEventListener("DOMContentLoaded", () => {
    renderTable(currentDevices);

    document.getElementById("btn-open-register")?.addEventListener("click", () => openModal("create"));
    document.getElementById("btn-close-modal")?.addEventListener("click", closeModal);
    document.getElementById("btn-cancel-modal")?.addEventListener("click", closeModal);
    document.getElementById("btn-refresh-devices")?.addEventListener("click", loadDevices);

    async function runLanScan() {
      const backdrop = document.getElementById("lan-modal-backdrop");
      const summaryEl = document.getElementById("lan-scan-summary");
      const tbody = document.getElementById("lan-discovered-body");
      backdrop.classList.add("open");
      summaryEl.textContent = "Scanning your local Wi-Fi / LAN subnet (takes ~2-3s)...";
      tbody.innerHTML = '<tr><td colspan="4" class="empty-state">Probing local network hosts...</td></tr>';
      try {
        const res = await apiRequest("/api/real/discover", { method: "POST", body: JSON.stringify({ ping_sweep: true }) });
        summaryEl.textContent = `Host LAN IP: ${res.local_ip}${res.subnet ? " (" + res.subnet + ")" : ""} — Found ${res.count} device(s)`;
        const items = res.devices || [];
        if (!items.length) {
          tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No external LAN devices discovered. Ensure you are connected to Wi-Fi/LAN or register a real device IP manually.</td></tr>';
          return;
        }
        tbody.innerHTML = items
          .map((item) => {
            const safeId = `REAL-${item.ip_address.replaceAll(".", "-")}`;
            return `
            <tr>
              <td class="mono">${escapeHtml(item.ip_address)}</td>
              <td class="mono">${escapeHtml(item.mac_address)}</td>
              <td>${escapeHtml(item.hostname || "Unknown Host")}</td>
              <td>
                ${
                  item.already_registered
                    ? `<span class="badge badge-online">Registered (${escapeHtml(item.registered_device_id)})</span>`
                    : `<button type="button" class="btn btn-success btn-sm btn-import-lan"
                        data-id="${escapeHtml(safeId)}"
                        data-ip="${escapeHtml(item.ip_address)}"
                        data-name="${escapeHtml(item.hostname || "Real LAN Device " + item.ip_address)}"
                        data-type="${escapeHtml(item.suggested_type)}">Add as Real Device</button>`
                }
              </td>
            </tr>`;
          })
          .join("");
      } catch (err) {
        summaryEl.textContent = "Scan failed.";
        showToast(err.message, "error");
      }
    }

    document.getElementById("btn-scan-lan")?.addEventListener("click", runLanScan);
    document.getElementById("btn-rescan-lan")?.addEventListener("click", runLanScan);
    document.getElementById("btn-close-lan-modal")?.addEventListener("click", () => {
      document.getElementById("lan-modal-backdrop")?.classList.remove("open");
    });
    document.getElementById("btn-done-lan-modal")?.addEventListener("click", () => {
      document.getElementById("lan-modal-backdrop")?.classList.remove("open");
    });

    document.getElementById("lan-discovered-body")?.addEventListener("click", async (e) => {
      const btn = e.target.closest(".btn-import-lan");
      if (!btn) return;
      try {
        const res = await apiRequest("/api/devices", {
          method: "POST",
          body: JSON.stringify({
            device_id: btn.dataset.id,
            device_name: btn.dataset.name,
            ip_address: btn.dataset.ip,
            device_type: btn.dataset.type,
            status: "ONLINE",
            is_simulated: 0,
          }),
        });
        showToast(`Added real device ${res.device.device_id}`, "success");
        await apiRequest(`/api/real/probe/${encodeURIComponent(res.device.device_id)}`, { method: "POST" });
        btn.outerHTML = `<span class="badge badge-online">Registered</span>`;
        await loadDevices();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    ["filter-device-search", "filter-device-status", "filter-device-security"].forEach((id) => {
      const el = document.getElementById(id);
      el?.addEventListener(id === "filter-device-search" ? "input" : "change", loadDevices);
    });

    document.getElementById("devices-table-body")?.addEventListener("click", async (e) => {
      const probeBtn = e.target.closest(".btn-probe-device");
      const editBtn = e.target.closest(".btn-edit-device");
      const delBtn = e.target.closest(".btn-delete-device");
      if (probeBtn) {
        const devId = probeBtn.dataset.id;
        try {
          const res = await apiRequest(`/api/real/probe/${encodeURIComponent(devId)}`, { method: "POST" });
          const r = res.result;
          showToast(
            `${devId}: ${r.reachable ? "ONLINE" : "OFFLINE"} | Open ports: ${(r.open_ports || []).length} | Score: ${r.analysis?.anomaly_score ?? 0}`,
            r.reachable ? "success" : "warning"
          );
          await loadDevices();
        } catch (err) {
          showToast(err.message, "error");
        }
      } else if (editBtn) {
        const dev = currentDevices.find((d) => d.device_id === editBtn.dataset.id);
        if (dev) openModal("edit", dev);
      } else if (delBtn) {
        const devId = delBtn.dataset.id;
        if (!window.confirm(`Delete device "${devId}" and all its logs/alerts?`)) return;
        try {
          const res = await apiRequest(`/api/devices/${encodeURIComponent(devId)}`, { method: "DELETE" });
          showToast(res.message, "success");
          await loadDevices();
        } catch (err) {
          showToast(err.message, "error");
        }
      }
    });

    document.getElementById("device-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const mode = document.getElementById("form-mode").value;
      const errBox = document.getElementById("device-form-error");
      const payload = {
        device_id: document.getElementById("input-device-id").value.trim(),
        device_name: document.getElementById("input-device-name").value.trim(),
        ip_address: document.getElementById("input-ip-address").value.trim(),
        device_type: document.getElementById("input-device-type").value.trim(),
        status: document.getElementById("input-device-status").value,
        is_simulated: Number(document.getElementById("input-device-source")?.value ?? 1),
      };

      const clientErr = validateForm(payload, mode === "create");
      if (clientErr) {
        errBox.textContent = clientErr;
        errBox.style.display = "block";
        return;
      }

      try {
        if (mode === "create") {
          const res = await apiRequest("/api/devices", { method: "POST", body: JSON.stringify(payload) });
          showToast(res.message, "success");
        } else {
          const res = await apiRequest(`/api/devices/${encodeURIComponent(payload.device_id)}`, {
            method: "PUT",
            body: JSON.stringify(payload),
          });
          showToast(res.message, "success");
        }
        closeModal();
        await loadDevices();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = "block";
      }
    });

    window.IoTSec.subscribeLiveUpdates(loadDevices, 8000);
  });
})();

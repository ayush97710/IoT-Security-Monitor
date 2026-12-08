(() => {
  const { apiRequest, showToast, updateSimulatorUI } = window.IoTSec;

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("settings-form");
    const errBox = document.getElementById("settings-error");

    form?.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox.style.display = "none";

      const payload = {
        freq_threshold_per_min: Number(document.getElementById("set-freq").value),
        failed_attempts_threshold: Number(document.getElementById("set-failed").value),
        spike_multiplier: Number(document.getElementById("set-spike").value),
        flapping_threshold: Number(document.getElementById("set-flap").value),
        simulation_interval_sec: Number(document.getElementById("set-interval").value),
        auto_discover_lan: document.getElementById("set-auto-discover")?.value === "true",
      };

      if (
        Number.isNaN(payload.freq_threshold_per_min) ||
        payload.freq_threshold_per_min < 2 ||
        payload.failed_attempts_threshold < 2 ||
        payload.spike_multiplier < 1.2 ||
        payload.flapping_threshold < 2 ||
        payload.simulation_interval_sec < 1
      ) {
        errBox.textContent = "Please ensure all numeric thresholds are within valid ranges.";
        errBox.style.display = "block";
        return;
      }

      try {
        const res = await apiRequest("/api/settings", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        showToast(res.message, "success");
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = "block";
      }
    });

    document.getElementById("btn-reset-demo")?.addEventListener("click", async () => {
      if (!window.confirm("Reset the SQLite database to the default virtual demo devices, logs, and alerts?")) {
        return;
      }
      try {
        const res = await apiRequest("/api/demo/reset", { method: "POST" });
        updateSimulatorUI(res.simulator);
        showToast(res.message, "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
})();

/* PhishGuard SOC Dashboard — safe client-side helpers (no network requests to scanned URLs). */

document.addEventListener("DOMContentLoaded", () => {
  // 1. One-click safe example fillers on the dashboard
  const urlInput = document.getElementById("id_url");
  document.querySelectorAll("[data-sample-url]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!urlInput) return;
      urlInput.value = btn.getAttribute("data-sample-url") || "";
      urlInput.focus();
      urlInput.dispatchEvent(new Event("input"));
    });
  });

  // 2. Client-side pre-validation helper (server always re-validates authoritatively)
  const scanForm = document.getElementById("url-scan-form");
  const clientFeedback = document.getElementById("client-url-feedback");
  if (scanForm && urlInput) {
    scanForm.addEventListener("submit", (event) => {
      const value = urlInput.value.trim();
      let errorMsg = "";

      if (!value) {
        errorMsg = "Please enter a URL to analyze.";
      } else if (/\s/.test(value)) {
        errorMsg = "URL must not contain spaces.";
      } else if (!/^https?:\/\//i.test(value)) {
        errorMsg = "Include the full scheme: http:// or https:// (dangerous schemes are rejected).";
      }

      if (errorMsg) {
        event.preventDefault();
        if (clientFeedback) {
          clientFeedback.textContent = errorMsg;
          clientFeedback.classList.remove("d-none");
        }
        urlInput.classList.add("is-invalid");
      } else {
        if (clientFeedback) clientFeedback.classList.add("d-none");
        urlInput.classList.remove("is-invalid");
        const submitBtn = scanForm.querySelector("button[type='submit']");
        if (submitBtn) {
          submitBtn.disabled = true;
          submitBtn.textContent = "Analyzing...";
        }
      }
    });

    urlInput.addEventListener("input", () => {
      urlInput.classList.remove("is-invalid");
      if (clientFeedback) clientFeedback.classList.add("d-none");
    });
  }

  // 3. Copy inert URL text button on scan result page
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = targetId ? document.getElementById(targetId) : null;
      if (!el || !navigator.clipboard) return;
      try {
        await navigator.clipboard.writeText(el.textContent.trim());
        const original = btn.innerHTML;
        btn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied';
        setTimeout(() => {
          btn.innerHTML = original;
        }, 1500);
      } catch {
        // Ignore clipboard errors in restricted browsers.
      }
    });
  });

  // 4. Confirm deletion of scan history records
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const msg = form.getAttribute("data-confirm") || "Are you sure?";
      if (!window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });

  // 5. Render real SQLite charts using Chart.js when present
  const distDataEl = document.getElementById("chart-distribution-data");
  const distCanvas = document.getElementById("classificationChart");
  if (distDataEl && distCanvas && typeof Chart !== "undefined") {
    const dist = JSON.parse(distDataEl.textContent);
    const total = dist.legitimate + dist.suspicious + dist.high_risk;
    if (total > 0) {
      new Chart(distCanvas, {
        type: "doughnut",
        data: {
          labels: ["Legitimate", "Suspicious", "High Risk"],
          datasets: [
            {
              data: [dist.legitimate, dist.suspicious, dist.high_risk],
              backgroundColor: ["#10b981", "#f59e0b", "#ef4444"],
              borderColor: "#0f182a",
              borderWidth: 3,
              hoverOffset: 6,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "68%",
          plugins: {
            legend: {
              position: "bottom",
              labels: {
                color: "#cbd5e1",
                padding: 14,
                usePointStyle: true,
                pointStyle: "circle",
                font: { size: 12 },
              },
            },
          },
        },
      });
    }
  }

  const rulesDataEl = document.getElementById("chart-rules-data");
  const rulesCanvas = document.getElementById("topRulesChart");
  if (rulesDataEl && rulesCanvas && typeof Chart !== "undefined") {
    const rules = JSON.parse(rulesDataEl.textContent);
    if (Array.isArray(rules) && rules.length > 0) {
      new Chart(rulesCanvas, {
        type: "bar",
        data: {
          labels: rules.map((r) => r.name),
          datasets: [
            {
              label: "Times Triggered",
              data: rules.map((r) => r.count),
              backgroundColor: "rgba(34, 211, 238, 0.55)",
              borderColor: "#22d3ee",
              borderWidth: 1,
              borderRadius: 6,
            },
          ],
        },
        options: {
          indexAxis: "y",
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: {
              beginAtZero: true,
              ticks: { color: "#94a3b8", precision: 0 },
              grid: { color: "rgba(148, 163, 184, 0.1)" },
            },
            y: {
              ticks: { color: "#cbd5e1", font: { size: 11 } },
              grid: { display: false },
            },
          },
          plugins: {
            legend: { display: false },
          },
        },
      });
    }
  }
});

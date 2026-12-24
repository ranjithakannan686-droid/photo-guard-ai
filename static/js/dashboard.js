/* ============================================================================
   PHOTO GUARD AI — Dashboard Chart.js Analytics (100% Real SQLite Data)
   ============================================================================ */

document.addEventListener("DOMContentLoaded", () => {
  const weeklyCanvas = document.getElementById("pgWeeklyChart");
  const distCanvas = document.getElementById("pgDistributionChart");
  const classCanvas = document.getElementById("pgClassificationChart");

  if (!weeklyCanvas && !distCanvas && !classCanvas) return;
  if (typeof Chart === "undefined") return;

  Chart.defaults.color = "#8ea0c0";
  Chart.defaults.font.family = "'Inter', sans-serif";
  Chart.defaults.borderColor = "rgba(96, 165, 250, 0.12)";

  fetch("/api/dashboard/stats", { headers: { Accept: "application/json" } })
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (!data) return;

      // 1. Weekly Scan Activity (Area Line Chart)
      if (weeklyCanvas) {
        const ctx = weeklyCanvas.getContext("2d");
        const gradScans = ctx.createLinearGradient(0, 0, 0, 260);
        gradScans.addColorStop(0, "rgba(0, 212, 255, 0.35)");
        gradScans.addColorStop(1, "rgba(0, 212, 255, 0.0)");

        const gradMatches = ctx.createLinearGradient(0, 0, 0, 260);
        gradMatches.addColorStop(0, "rgba(168, 85, 247, 0.34)");
        gradMatches.addColorStop(1, "rgba(168, 85, 247, 0.0)");

        new Chart(ctx, {
          type: "line",
          data: {
            labels: data.weekly.labels,
            datasets: [
              {
                label: "Total Scans",
                data: data.weekly.scans,
                borderColor: "#00d4ff",
                backgroundColor: gradScans,
                borderWidth: 2.5,
                tension: 0.38,
                fill: true,
                pointBackgroundColor: "#00d4ff",
                pointBorderColor: "#060e23",
                pointBorderWidth: 2,
                pointRadius: 4,
              },
              {
                label: "Possible Matches",
                data: data.weekly.matches,
                borderColor: "#a855f7",
                backgroundColor: gradMatches,
                borderWidth: 2.5,
                tension: 0.38,
                fill: true,
                pointBackgroundColor: "#a855f7",
                pointBorderColor: "#060e23",
                pointBorderWidth: 2,
                pointRadius: 4,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: "index", intersect: false },
            plugins: {
              legend: {
                position: "top",
                align: "end",
                labels: { boxWidth: 10, usePointStyle: true, padding: 16 },
              },
              tooltip: {
                backgroundColor: "rgba(9, 17, 40, 0.96)",
                borderColor: "rgba(0, 212, 255, 0.35)",
                borderWidth: 1,
                padding: 12,
                cornerRadius: 10,
              },
            },
            scales: {
              y: {
                beginAtZero: true,
                ticks: { precision: 0 },
                grid: { color: "rgba(96, 165, 250, 0.09)" },
              },
              x: {
                grid: { display: false },
              },
            },
          },
        });
      }

      // 2. Detection Statistics Doughnut
      if (classCanvas) {
        const total = data.classification.data.reduce((a, b) => a + b, 0);
        new Chart(classCanvas.getContext("2d"), {
          type: "doughnut",
          data: {
            labels: total > 0 ? data.classification.labels : ["No Scans Yet"],
            datasets: [
              {
                data: total > 0 ? data.classification.data : [1],
                backgroundColor:
                  total > 0
                    ? ["#10b981", "#f59e0b", "#475569"]
                    : ["rgba(71, 85, 105, 0.35)"],
                borderColor: "#09122b",
                borderWidth: 3,
                hoverOffset: 6,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "70%",
            plugins: {
              legend: {
                position: "bottom",
                labels: { usePointStyle: true, padding: 14, font: { size: 12 } },
              },
              tooltip: {
                enabled: total > 0,
                backgroundColor: "rgba(9, 17, 40, 0.96)",
                borderColor: "rgba(0, 212, 255, 0.35)",
                borderWidth: 1,
                padding: 10,
              },
            },
          },
        });
      }

      // 3. Similarity Distribution Bar Chart
      if (distCanvas) {
        new Chart(distCanvas.getContext("2d"), {
          type: "bar",
          data: {
            labels: data.distribution.labels,
            datasets: [
              {
                label: "Comparisons",
                data: data.distribution.data,
                backgroundColor: [
                  "rgba(100, 116, 139, 0.65)",
                  "rgba(71, 85, 105, 0.72)",
                  "rgba(245, 158, 11, 0.68)",
                  "rgba(251, 191, 36, 0.78)",
                  "rgba(59, 130, 246, 0.8)",
                  "rgba(16, 185, 129, 0.85)",
                ],
                borderRadius: 8,
                borderSkipped: false,
                maxBarThickness: 42,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
              legend: { display: false },
              tooltip: {
                backgroundColor: "rgba(9, 17, 40, 0.96)",
                borderColor: "rgba(124, 58, 237, 0.45)",
                borderWidth: 1,
                padding: 10,
              },
            },
            scales: {
              y: {
                beginAtZero: true,
                ticks: { precision: 0 },
                grid: { color: "rgba(96, 165, 250, 0.09)" },
              },
              x: {
                grid: { display: false },
              },
            },
          },
        });
      }
    })
    .catch(() => {});
});

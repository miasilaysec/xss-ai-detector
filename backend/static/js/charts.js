document.addEventListener("DOMContentLoaded", function () {
  const ctx = document.getElementById("scanChart");
  if (!ctx) return;

  const chart = new Chart(ctx.getContext("2d"), {
    type: "line",
    data: {
      labels: ["Toplam", "XSS", "SQLi", "Son 7 gün"],
      datasets: [
        {
          label: "Tarama Sayıları",
          data: [0, 0, 0, 0],
          borderColor: "#38bdf8",
          backgroundColor: "rgba(56,189,248,0.08)",
          fill: true,
          tension: 0.4,
          pointRadius: 6,
          pointHoverRadius: 8,
          pointBackgroundColor: ["#3b82f6", "#f97316", "#ef4444", "#10b981"],
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      elements: {
        line: {
          tension: 0.4,
        },
      },
      scales: {
        y: {
          beginAtZero: true,
          ticks: { precision: 0 },
        },
      },
      plugins: {
        legend: {
          display: false,
        },
      },
    },
  });

  async function updateChart() {
    try {
      const res = await fetch("/api/stats");
      if (!res.ok) return;
      const data = await res.json();
      const labels = ["Toplam", "XSS", "SQLi", "Son 7 gün"];
      const values = [data.total ?? 0, data.xss ?? 0, data.sqli ?? 0, data.last7 ?? 0];
      const colors = ["#3b82f6", "#f97316", "#ef4444", "#10b981"];

      // Combine and sort descending by value
      const combined = labels.map((label, i) => ({ label, value: values[i], color: colors[i] }));
      combined.sort((a, b) => b.value - a.value);

      chart.data.labels = combined.map((c) => c.label);
      chart.data.datasets[0].data = combined.map((c) => c.value);
      chart.data.datasets[0].backgroundColor = combined.map((c) => c.color);
      chart.update();
    } catch (e) {
      // ignore
    }
  }

  updateChart();
  setInterval(updateChart, 10000);
});


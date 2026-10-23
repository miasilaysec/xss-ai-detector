document.addEventListener("DOMContentLoaded", function () {
  const totalEl = document.getElementById("stat-total");
  const xssEl = document.getElementById("stat-xss");
  const sqliEl = document.getElementById("stat-sqli");
  const last7El = document.getElementById("stat-last7");

  async function fetchStats() {
    try {
      const res = await fetch("/api/stats");
      if (!res.ok) return;
      const data = await res.json();
      if (totalEl) totalEl.textContent = data.total ?? 0;
      if (xssEl) xssEl.textContent = data.xss ?? 0;
      if (sqliEl) sqliEl.textContent = data.sqli ?? 0;
      if (last7El) last7El.textContent = data.last7 ?? 0;
    } catch (e) {
      // ignore
    }
  }

  fetchStats();
  setInterval(fetchStats, 10000);
});

